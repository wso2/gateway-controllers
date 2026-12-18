/*
 *  Copyright (c) 2026, WSO2 LLC. (http://www.wso2.org) All Rights Reserved.
 *
 *  Licensed under the Apache License, Version 2.0 (the "License");
 *  you may not use this file except in compliance with the License.
 *  You may obtain a copy of the License at
 *
 *  http://www.apache.org/licenses/LICENSE-2.0
 *
 *  Unless required by applicable law or agreed to in writing, software
 *  distributed under the License is distributed on an "AS IS" BASIS,
 *  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 *  See the License for the specific language governing permissions and
 *  limitations under the License.
 *
 */

package mistralmoderation

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strconv"
	"sync/atomic"
	"testing"
)

const testAPIKey = "test-mistral-key"

// scoreMarker sets a category's score in the mock: "score:<category>=<value>".
var scoreMarker = regexp.MustCompile(`score:([a-z_]+)=([0-9.]+)`)

// mockMistral plays POST /v1/moderations and POST /v1/chat/moderations of
// mistral-moderation-2603. Every category scores 0.001 unless the classified text carries a
// score marker for it; on the chat endpoint only the last message is classified, as Mistral
// does. The response shape is the one the live API returned for mistral-moderation-2603.
type mockMistral struct {
	server   *httptest.Server
	calls    atomic.Int32
	lastBody atomic.Value // moderationRequest
	lastChat atomic.Value // chatModerationRequest
	lastPath atomic.Value // string
	// handler, when set, replaces the default behaviour.
	handler http.HandlerFunc
}

func newMockMistral(t *testing.T) *mockMistral {
	t.Helper()
	m := &mockMistral{}
	m.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		m.calls.Add(1)
		if m.handler != nil {
			m.handler(w, r)
			return
		}
		if r.Method != http.MethodPost || (r.URL.Path != moderationPath && r.URL.Path != chatModerationPath) {
			http.Error(w, `{"detail":"Not Found"}`, http.StatusNotFound)
			return
		}
		m.lastPath.Store(r.URL.Path)
		if r.Header.Get("Authorization") != "Bearer "+testAPIKey {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"detail":"Invalid API Key"}`))
			return
		}
		var classified, model string
		if r.URL.Path == chatModerationPath {
			var req chatModerationRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil || len(req.Input) == 0 {
				writeNoInput(w)
				return
			}
			for _, msg := range req.Input {
				if msg.Role != "system" && msg.Role != "user" && msg.Role != "assistant" && msg.Role != "tool" {
					w.WriteHeader(http.StatusUnprocessableEntity)
					_, _ = w.Write([]byte(`{"object":"error","message":{"detail":[{"type":"union_tag_invalid"}]}}`))
					return
				}
			}
			m.lastChat.Store(req)
			classified, model = req.Input[len(req.Input)-1].Content, req.Model
		} else {
			var req moderationRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Input == "" {
				writeNoInput(w)
				return
			}
			m.lastBody.Store(req)
			classified, model = req.Input, req.Model
		}
		scores := map[string]float64{}
		for _, c := range supportedCategories {
			scores[c] = 0.001
		}
		for _, match := range scoreMarker.FindAllStringSubmatch(classified, -1) {
			v, _ := strconv.ParseFloat(match[2], 64)
			scores[match[1]] = v
		}
		writeModeration(w, model, scores)
	}))
	t.Cleanup(m.server.Close)
	return m
}

func writeNoInput(w http.ResponseWriter) {
	w.WriteHeader(http.StatusBadRequest)
	_, _ = w.Write([]byte(`{"object":"error","message":"Please provide at least one input element.","type":"invalid_request_no_input","param":null,"code":"3050","raw_status_code":400}`))
}

func writeModeration(w http.ResponseWriter, model string, scores map[string]float64) {
	flags := map[string]bool{}
	for c, s := range scores {
		flags[c] = s >= 0.5
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]interface{}{
		"id":    "793339eb28074082830ed502377f158a",
		"model": model,
		"usage": map[string]interface{}{"prompt_tokens": 10, "total_tokens": 10, "completion_tokens": 0},
		"results": []interface{}{
			map[string]interface{}{"category_scores": scores, "categories": flags},
		},
	})
}

func (m *mockMistral) lastRequest() moderationRequest {
	v, _ := m.lastBody.Load().(moderationRequest)
	return v
}

func (m *mockMistral) lastChatRequest() chatModerationRequest {
	v, _ := m.lastChat.Load().(chatModerationRequest)
	return v
}

func (m *mockMistral) lastEndpoint() string {
	v, _ := m.lastPath.Load().(string)
	return v
}

// systemParams returns the gateway-level parameters and points the policy at the mock
// through the endpoint environment variable, the only way to change the endpoint.
func (m *mockMistral) systemParams(t *testing.T) map[string]interface{} {
	t.Helper()
	t.Setenv(endpointEnvVar, m.server.URL)
	return map[string]interface{}{
		"apiKey": testAPIKey,
		"model":  defaultModel,
	}
}

func chatRequest(content string) []byte {
	return []byte(fmt.Sprintf(`{"model":"gpt-4","messages":[{"role":"system","content":"be nice"},{"role":"user","content":%q}]}`, content))
}

func chatResponse(content string) []byte {
	return []byte(fmt.Sprintf(`{"id":"x","choices":[{"index":0,"message":{"role":"assistant","content":%q}}]}`, content))
}
