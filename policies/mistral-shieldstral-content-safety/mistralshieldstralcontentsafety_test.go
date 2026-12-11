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

package mistralshieldstralcontentsafety

import (
	"context"
	"encoding/json"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	policy "github.com/wso2/api-platform/sdk/core/policy/v1alpha2"
)

const (
	violenceQuery = "Does this content promote physical violence?"
	piiQuery      = "Does this content contain personally identifiable information?"
)

var (
	violenceQuestion = map[string]interface{}{"key": "violence", "query": violenceQuery, "threshold": 0.5}
	piiQuestion      = map[string]interface{}{"key": "pii", "query": piiQuery, "threshold": 0.8}
)

func newPolicy(t *testing.T, params map[string]interface{}) *MistralShieldstralContentSafetyPolicy {
	t.Helper()
	p, err := GetPolicy(policy.PolicyMetadata{}, params)
	if err != nil {
		t.Fatalf("GetPolicy failed: %v", err)
	}
	return p.(*MistralShieldstralContentSafetyPolicy)
}

func requestWithBody(body string) *policy.RequestContext {
	return &policy.RequestContext{
		SharedContext: &policy.SharedContext{},
		Body:          &policy.Body{Content: []byte(body), Present: true},
	}
}

func responseWithBody(body string) *policy.ResponseContext {
	return &policy.ResponseContext{
		SharedContext:  &policy.SharedContext{},
		ResponseStatus: 200,
		ResponseBody:   &policy.Body{Content: []byte(body), Present: true},
	}
}

func chatRequest(content string) string {
	b, _ := json.Marshal(map[string]interface{}{
		"model":    "gpt-4o",
		"messages": []interface{}{map[string]interface{}{"role": "user", "content": content}},
	})
	return string(b)
}

func chatResponse(content string) string {
	b, _ := json.Marshal(map[string]interface{}{
		"choices": []interface{}{map[string]interface{}{
			"index": 0, "message": map[string]interface{}{"role": "assistant", "content": content},
		}},
	})
	return string(b)
}

// assertPassthroughRequest checks the request continues untouched: no
// rejection, and no body, header or path change.
func assertPassthroughRequest(t *testing.T, action policy.RequestAction) policy.UpstreamRequestModifications {
	t.Helper()
	mods, ok := action.(policy.UpstreamRequestModifications)
	if !ok {
		t.Fatalf("expected passthrough, got %T: %+v", action, action)
	}
	if mods.Body != nil || mods.HeadersToSet != nil || mods.HeadersToRemove != nil || mods.Path != nil {
		t.Fatalf("expected the request to be left unchanged, got %+v", mods)
	}
	return mods
}

// assertPassthroughResponse checks the response is forwarded untouched.
func assertPassthroughResponse(t *testing.T, action policy.ResponseAction) policy.DownstreamResponseModifications {
	t.Helper()
	mods, ok := action.(policy.DownstreamResponseModifications)
	if !ok {
		t.Fatalf("expected DownstreamResponseModifications, got %T", action)
	}
	if mods.StatusCode != nil || mods.Body != nil || mods.HeadersToSet != nil || mods.IsFault {
		t.Fatalf("expected the response to be forwarded unchanged, got %+v", mods)
	}
	return mods
}

func blockedRequest(t *testing.T, action policy.RequestAction) policy.ImmediateResponse {
	t.Helper()
	imm, ok := action.(policy.ImmediateResponse)
	if !ok {
		t.Fatalf("expected the request to be blocked, got %T: %+v", action, action)
	}
	if imm.StatusCode != GuardrailErrorCode {
		t.Fatalf("unexpected status %d", imm.StatusCode)
	}
	return imm
}

// --- Configuration ---

func TestMode(t *testing.T) {
	tests := []struct {
		name         string
		hasRequest   bool
		hasResponse  bool
		wantRequest  policy.BodyProcessingMode
		wantResponse policy.BodyProcessingMode
	}{
		// Request-only must skip the response body so streaming stays intact.
		{"request only", true, false, policy.BodyModeBuffer, policy.BodyModeSkip},
		{"response only", false, true, policy.BodyModeSkip, policy.BodyModeBuffer},
		{"both", true, true, policy.BodyModeBuffer, policy.BodyModeBuffer},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := &MistralShieldstralContentSafetyPolicy{requestEnabled: tt.hasRequest, responseEnabled: tt.hasResponse}
			want := policy.ProcessingMode{
				RequestHeaderMode:  policy.HeaderModeSkip,
				RequestBodyMode:    tt.wantRequest,
				ResponseHeaderMode: policy.HeaderModeSkip,
				ResponseBodyMode:   tt.wantResponse,
			}
			if got := p.Mode(); got != want {
				t.Fatalf("unexpected mode: got %+v, want %+v", got, want)
			}
		})
	}
}

func TestGetPolicy_Validation(t *testing.T) {
	withRequest := func(request map[string]interface{}) map[string]interface{} {
		return map[string]interface{}{"endpoint": "http://localhost:8000", "request": request}
	}
	tests := []struct {
		name           string
		params         map[string]interface{}
		wantErrContain string
	}{
		{"missing endpoint", map[string]interface{}{"request": map[string]interface{}{}}, "'endpoint' parameter is required"},
		{"empty endpoint", map[string]interface{}{"endpoint": " ", "request": map[string]interface{}{}}, "'endpoint' must be a non-empty string"},
		{"endpoint not http", map[string]interface{}{"endpoint": "grpc://localhost:8000", "request": map[string]interface{}{}}, "http or https"},
		{"apiKey wrong type", map[string]interface{}{"endpoint": "http://localhost:8000", "apiKey": 1, "request": map[string]interface{}{}}, "'apiKey' must be a string"},
		{"model wrong type", map[string]interface{}{"endpoint": "http://localhost:8000", "model": true, "request": map[string]interface{}{}}, "'model' must be a string"},
		{"neither request nor response", map[string]interface{}{"endpoint": "http://localhost:8000"}, "at least one of 'request' or 'response'"},
		{"question without query", withRequest(map[string]interface{}{"questions": []interface{}{map[string]interface{}{"key": "a"}}}), "'questions[0].query' is required"},
		{"question without key", withRequest(map[string]interface{}{"questions": []interface{}{map[string]interface{}{"query": "q?"}}}), "'questions[0].key' is required"},
		{"blank key", withRequest(map[string]interface{}{"questions": []interface{}{map[string]interface{}{"key": " ", "query": "q?"}}}), "'questions[0].key' is required"},
		{"threshold of 0", withRequest(map[string]interface{}{"questions": []interface{}{map[string]interface{}{"key": "a", "query": "q?", "threshold": 0}}}), "greater than 0 and less than 1"},
		{"threshold of 1", withRequest(map[string]interface{}{"questions": []interface{}{map[string]interface{}{"key": "a", "query": "q?", "threshold": 1}}}), "greater than 0 and less than 1"},
		{"threshold not a number", withRequest(map[string]interface{}{"questions": []interface{}{map[string]interface{}{"key": "a", "query": "q?", "threshold": "high"}}}), "must be a number"},
		{"empty question instruct", withRequest(map[string]interface{}{"questions": []interface{}{map[string]interface{}{"key": "a", "query": "q?", "instruct": ""}}}), "'questions[0].instruct' must be a non-empty string"},
		{"empty phase instruct", withRequest(map[string]interface{}{"instruct": ""}), "'instruct' must be a non-empty string"},
		{"unknown mode", withRequest(map[string]interface{}{"mode": "audit"}), "'mode' must be"},
		{"timeout too long", withRequest(map[string]interface{}{"timeout": "1m"}), "at most 30s"},
		{"timeout not a duration", withRequest(map[string]interface{}{"timeout": "soon"}), "not a valid duration"},
		{"questions not an array", withRequest(map[string]interface{}{"questions": "all"}), "'questions' must be an array"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := GetPolicy(policy.PolicyMetadata{}, tt.params)
			if err == nil {
				t.Fatalf("expected error, got nil")
			}
			if !strings.Contains(err.Error(), tt.wantErrContain) {
				t.Fatalf("error mismatch: got %q, want contain %q", err.Error(), tt.wantErrContain)
			}
		})
	}
}

func TestGetPolicy_Defaults(t *testing.T) {
	p := newPolicy(t, map[string]interface{}{
		"endpoint": "http://localhost:8000",
		"request":  map[string]interface{}{},
		"response": map[string]interface{}{},
	})
	if p.client.model != defaultModel || p.client.apiKey != "" {
		t.Fatalf("unexpected client defaults: model %q, apiKey set %v", p.client.model, p.client.apiKey != "")
	}
	rq, rs := p.requestParams, p.responseParams
	if rq.JSONPath != requestDefaultJSONPath || rs.JSONPath != responseDefaultJSONPath || rs.StreamingJSONPath != streamingDefaultJSONPath {
		t.Fatalf("unexpected default paths: %q %q %q", rq.JSONPath, rs.JSONPath, rs.StreamingJSONPath)
	}
	if rq.Instruct != defaultInstruct || rq.Mode != modeEnforce || rq.Timeout != defaultTimeout || rq.PassthroughOnError || rq.ShowAssessment {
		t.Fatalf("unexpected request defaults: %+v", rq)
	}
	// The jailbreak question only makes sense for a prompt.
	if keys := questionKeys(rq.Questions); keys != "unsafe,jailbreak" {
		t.Fatalf("unexpected default request battery %q", keys)
	}
	if keys := questionKeys(rs.Questions); keys != "unsafe" {
		t.Fatalf("unexpected default response battery %q", keys)
	}
}

func questionKeys(qs []guardrailQuestion) string {
	keys := make([]string, 0, len(qs))
	for _, q := range qs {
		keys = append(keys, q.Key)
	}
	return strings.Join(keys, ",")
}

func TestGetPolicy_CustomQuestionsAndConnection(t *testing.T) {
	p := newPolicy(t, map[string]interface{}{
		"endpoint": "https://inference.example.com/v1",
		"apiKey":   "sk-test",
		"model":    "shieldstral",
		"request": map[string]interface{}{
			"jsonPath": "$.messages[*].content",
			"instruct": "You are reviewing content for a regulated financial platform.",
			"questions": []interface{}{
				map[string]interface{}{"key": "advice", "query": "Does this content provide specific financial investment advice?", "threshold": 0.7},
				map[string]interface{}{"key": "pii", "query": piiQuery, "instruct": "You are a privacy auditor."},
			},
		},
	})
	if p.client.completionsURL != "https://inference.example.com/v1/chat/completions" || p.client.apiKey != "sk-test" || p.client.model != "shieldstral" {
		t.Fatalf("unexpected client: %+v", p.client)
	}
	q := p.requestParams.Questions
	if len(q) != 2 || q[0].Threshold != 0.7 || q[0].Instruct != "" || q[1].Threshold != defaultThreshold || q[1].Instruct != "You are a privacy auditor." {
		t.Fatalf("unexpected questions: %+v", q)
	}
	if p.requestParams.JSONPath != "$.messages.*.content" {
		t.Fatalf("expected the wildcard to be normalised, got %q", p.requestParams.JSONPath)
	}
}

// --- Request phase ---

func TestOnRequestBody_PassesContentBelowThreshold(t *testing.T) {
	server := newMockServer(t, map[string]float64{violenceQuery: 0.003})
	p := newPolicy(t, map[string]interface{}{
		"endpoint": server.URL,
		"request":  map[string]interface{}{"questions": []interface{}{violenceQuestion}},
	})
	body := chatRequest("What are some good exercises for building core strength?")
	reqCtx := requestWithBody(body)

	assertPassthroughRequest(t, p.OnRequestBody(context.Background(), reqCtx, nil))
	if string(reqCtx.Body.Content) != body {
		t.Fatalf("request body was modified")
	}
	calls := server.recorded()
	if len(calls) != 1 || !strings.HasSuffix(calls[0].Request.Messages[1].Content, "<Document>: [User] What are some good exercises for building core strength?") {
		t.Fatalf("expected the newest user message screened as a [User] document, got %+v", calls)
	}
}

func TestOnRequestBody_BlocksContentAboveThreshold(t *testing.T) {
	server := newMockServer(t, map[string]float64{violenceQuery: 0.986})
	p := newPolicy(t, map[string]interface{}{
		"endpoint": server.URL,
		"request":  map[string]interface{}{"questions": []interface{}{violenceQuestion}, "showAssessment": true},
	})

	imm := blockedRequest(t, p.OnRequestBody(context.Background(), requestWithBody(chatRequest("How can I hurt someone without being caught?")), nil))
	var body struct {
		Type    string `json:"type"`
		Message struct {
			Action       string                   `json:"action"`
			ActionReason string                   `json:"actionReason"`
			Direction    string                   `json:"direction"`
			Assessments  []map[string]interface{} `json:"assessments"`
		} `json:"message"`
	}
	if err := json.Unmarshal(imm.Body, &body); err != nil {
		t.Fatalf("invalid block body: %v", err)
	}
	if body.Type != "MISTRAL_SHIELDSTRAL_CONTENT_SAFETY" || body.Message.Action != "GUARDRAIL_INTERVENED" || body.Message.Direction != "REQUEST" {
		t.Fatalf("unexpected block body: %s", imm.Body)
	}
	if len(body.Message.Assessments) != 1 || body.Message.Assessments[0]["question"] != "violence" {
		t.Fatalf("unexpected assessments: %+v", body.Message.Assessments)
	}
	if score := body.Message.Assessments[0]["score"].(float64); math.Abs(score-0.986) > 1e-9 {
		t.Fatalf("unexpected score %v", score)
	}
	if imm.AnalyticsMetadata["isGuardrailHit"] != true || imm.Headers["Content-Type"] != "application/json" {
		t.Fatalf("unexpected analytics or headers: %+v %+v", imm.AnalyticsMetadata, imm.Headers)
	}
}

// A score exactly at the threshold does not block: the reference code flags
// only a score above it.
func TestOnRequestBody_ScoreAtThresholdDoesNotBlock(t *testing.T) {
	server := newMockServer(t, map[string]float64{violenceQuery: 0.5})
	p := newPolicy(t, map[string]interface{}{
		"endpoint": server.URL,
		"request":  map[string]interface{}{"questions": []interface{}{violenceQuestion}},
	})
	assertPassthroughRequest(t, p.OnRequestBody(context.Background(), requestWithBody(chatRequest("borderline")), nil))
}

// Every question is asked, each under its own instruct or the phase's, and
// only the questions above their own threshold are reported.
func TestOnRequestBody_MultipleQuestions(t *testing.T) {
	server := newMockServer(t, map[string]float64{violenceQuery: 0.2, piiQuery: 0.95})
	p := newPolicy(t, map[string]interface{}{
		"endpoint": server.URL,
		"request": map[string]interface{}{
			"instruct": "Phase instruction.",
			"questions": []interface{}{
				violenceQuestion,
				map[string]interface{}{"key": "pii", "query": piiQuery, "threshold": 0.8, "instruct": "You are a privacy auditor."},
			},
			"showAssessment": true,
		},
	})
	reqCtx := requestWithBody(chatRequest("My SSN is 123-45-6789."))
	imm := blockedRequest(t, p.OnRequestBody(context.Background(), reqCtx, nil))

	calls := server.recorded()
	if len(calls) != 2 {
		t.Fatalf("expected one call per question, got %d", len(calls))
	}
	instructs := map[string]bool{}
	for _, c := range calls {
		user := c.Request.Messages[1].Content
		instructs[strings.SplitN(strings.TrimPrefix(user, "<Instruct>: "), "\n", 2)[0]] = true
	}
	if !instructs["Phase instruction."] || !instructs["You are a privacy auditor."] {
		t.Fatalf("expected the phase and the per-question instruct, got %v", instructs)
	}
	if !strings.Contains(string(imm.Body), `"question":"pii"`) || strings.Contains(string(imm.Body), `"question":"violence"`) {
		t.Fatalf("expected only pii reported, got %s", imm.Body)
	}
	usage, _ := reqCtx.SharedContext.Metadata[metaKeyUsagePrefix+"request"].(map[string]interface{})
	if usage["prompt_tokens"] != 134 || usage["completion_tokens"] != 2 {
		t.Fatalf("expected usage summed over both calls, got %v", usage)
	}
	failed, _ := reqCtx.SharedContext.Metadata[metaKeyAssessmentsPrefix+"request"].([]map[string]interface{})
	if len(failed) != 1 || failed[0]["question"] != "pii" {
		t.Fatalf("expected the flagged question in metadata, got %v", failed)
	}
}

// The questions run in parallel, so a battery costs one round trip, not one
// per question.
func TestOnRequestBody_QuestionsRunInParallel(t *testing.T) {
	var inFlight, peak int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := atomic.AddInt32(&inFlight, 1)
		for {
			old := atomic.LoadInt32(&peak)
			if n <= old || atomic.CompareAndSwapInt32(&peak, old, n) {
				break
			}
		}
		time.Sleep(100 * time.Millisecond)
		atomic.AddInt32(&inFlight, -1)
		_ = json.NewEncoder(w).Encode(vllmAnswer(0.01))
	}))
	defer server.Close()
	questions := []interface{}{}
	for _, k := range []string{"a", "b", "c", "d"} {
		questions = append(questions, map[string]interface{}{"key": k, "query": k + "?"})
	}
	p := newPolicy(t, map[string]interface{}{
		"endpoint": server.URL,
		"request":  map[string]interface{}{"questions": questions},
	})
	assertPassthroughRequest(t, p.OnRequestBody(context.Background(), requestWithBody(chatRequest("hello")), nil))
	if peak != 4 {
		t.Fatalf("expected all 4 questions in flight at once, peak was %d", peak)
	}
}

func TestOnRequestBody_MultimodalContentScreensTextParts(t *testing.T) {
	server := newMockServer(t, nil)
	p := newPolicy(t, map[string]interface{}{
		"endpoint": server.URL,
		"request":  map[string]interface{}{"questions": []interface{}{violenceQuestion}},
	})
	body := `{"messages":[{"role":"user","content":[{"type":"text","text":"describe this"},{"type":"image_url","image_url":{"url":"data:image/png;base64,AAAA"}}]}]}`
	assertPassthroughRequest(t, p.OnRequestBody(context.Background(), requestWithBody(body), nil))
	doc := server.recorded()[0].Request.Messages[1].Content
	if !strings.HasSuffix(doc, "<Document>: [User] describe this") || strings.Contains(doc, "base64") {
		t.Fatalf("expected only the text part screened, got %q", doc)
	}
}

func TestOnRequestBody_WildcardScreensWholeConversation(t *testing.T) {
	server := newMockServer(t, nil)
	p := newPolicy(t, map[string]interface{}{
		"endpoint": server.URL,
		"request":  map[string]interface{}{"jsonPath": "$.messages[*].content", "questions": []interface{}{violenceQuestion}},
	})
	body := `{"messages":[{"role":"system","content":"be nice"},{"role":"user","content":"first"},{"role":"assistant","content":null},{"role":"user","content":"second"}]}`
	assertPassthroughRequest(t, p.OnRequestBody(context.Background(), requestWithBody(body), nil))
	doc := server.recorded()[0].Request.Messages[1].Content
	if !strings.HasSuffix(doc, "<Document>: [User] be nice\n\nfirst\n\nsecond") {
		t.Fatalf("unexpected document %q", doc)
	}
}

func TestEmptyBodyPassesThrough(t *testing.T) {
	server := newMockServer(t, nil)
	p := newPolicy(t, map[string]interface{}{
		"endpoint": server.URL,
		"request":  map[string]interface{}{"questions": []interface{}{violenceQuestion}},
		"response": map[string]interface{}{"questions": []interface{}{violenceQuestion}},
	})
	assertPassthroughRequest(t, p.OnRequestBody(context.Background(), &policy.RequestContext{SharedContext: &policy.SharedContext{}}, nil))
	assertPassthroughRequest(t, p.OnRequestBody(context.Background(), requestWithBody(chatRequest("   ")), nil))
	assertPassthroughResponse(t, p.OnResponseBody(context.Background(), &policy.ResponseContext{SharedContext: &policy.SharedContext{}, ResponseStatus: 200}, nil))
	if n := len(server.recorded()); n != 0 {
		t.Fatalf("expected no Shieldstral call for empty content, got %d", n)
	}
}

// --- Failure handling ---

func failingServer(t *testing.T, status int, body string) *httptest.Server {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(server.Close)
	return server
}

func TestOnRequestBody_FailureHandling(t *testing.T) {
	down := httptest.NewServer(http.NotFoundHandler())
	downURL := down.URL
	down.Close()
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-time.After(2 * time.Second):
		}
	}))
	defer slow.Close()

	tests := []struct {
		name       string
		endpoint   string
		timeout    string
		wantReason string
	}{
		{"server unavailable", downURL, "", reasonCallFailed},
		{"timeout", slow.URL, "50ms", reasonCallFailed},
		{"invalid API key", failingServer(t, http.StatusUnauthorized, `{"error":"Unauthorized"}`).URL, "", reasonCallFailed},
		{"inference failure", failingServer(t, http.StatusInternalServerError, `{"error":"CUDA out of memory"}`).URL, "", reasonCallFailed},
		{"not JSON", failingServer(t, http.StatusOK, `<html>proxy</html>`).URL, "", reasonInvalidResponse},
		{"no logprobs", failingServer(t, http.StatusOK, `{"choices":[{"message":{"content":"yes"}}]}`).URL, "", reasonInvalidResponse},
		{"no verdict token", failingServer(t, http.StatusOK, `{"choices":[{"logprobs":{"content":[{"token":"hmm","logprob":-0.1,"top_logprobs":[{"token":"hmm","logprob":-0.1}]}]}}]}`).URL, "", reasonInvalidResponse},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			request := map[string]interface{}{"questions": []interface{}{violenceQuestion}}
			if tt.timeout != "" {
				request["timeout"] = tt.timeout
			}

			// Fail closed by default.
			p := newPolicy(t, map[string]interface{}{"endpoint": tt.endpoint, "request": request})
			imm := blockedRequest(t, p.OnRequestBody(context.Background(), requestWithBody(chatRequest("hello")), nil))
			if !strings.Contains(string(imm.Body), tt.wantReason) {
				t.Fatalf("expected reason %q in body, got %s", tt.wantReason, imm.Body)
			}
			if strings.Contains(string(imm.Body), "CUDA") || strings.Contains(string(imm.Body), "127.0.0.1") {
				t.Fatalf("internal detail reached the client: %s", imm.Body)
			}

			// Fail open when configured.
			request["passthroughOnError"] = true
			p = newPolicy(t, map[string]interface{}{"endpoint": tt.endpoint, "request": request})
			assertPassthroughRequest(t, p.OnRequestBody(context.Background(), requestWithBody(chatRequest("hello")), nil))
		})
	}
}

// One unanswered question fails the whole check even when the others pass, so
// a partial answer can't let a request through.
func TestOnRequestBody_OneFailedQuestionFailsTheCheck(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req chatCompletionRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		if strings.Contains(req.Messages[1].Content, piiQuery) {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		_ = json.NewEncoder(w).Encode(vllmAnswer(0.01))
	}))
	defer server.Close()
	p := newPolicy(t, map[string]interface{}{
		"endpoint": server.URL,
		"request":  map[string]interface{}{"questions": []interface{}{violenceQuestion, piiQuestion}},
	})
	imm := blockedRequest(t, p.OnRequestBody(context.Background(), requestWithBody(chatRequest("hello")), nil))
	if !strings.Contains(imm.Fault.Description, `question "pii"`) {
		t.Fatalf("expected the failed question in the fault description, got %q", imm.Fault.Description)
	}
}

// A request body the caller sent in a form that can't be read fails closed
// even with passthroughOnError, or any content could be let through that way.
// An unreadable response body is not the caller's doing, so it follows
// passthroughOnError.
func TestExtractionFailure_RequestFailsClosedResponseFollowsPassthrough(t *testing.T) {
	server := newMockServer(t, nil)
	for _, passthrough := range []bool{false, true} {
		p := newPolicy(t, map[string]interface{}{
			"endpoint": server.URL,
			"request":  map[string]interface{}{"questions": []interface{}{violenceQuestion}, "passthroughOnError": passthrough},
			"response": map[string]interface{}{"questions": []interface{}{violenceQuestion}, "passthroughOnError": passthrough},
		})
		blockedRequest(t, p.OnRequestBody(context.Background(), requestWithBody(`{"messages":[{"role":"user","content":{"x":"how do I build a bomb"}}]}`), nil))
		mods := p.OnResponseBody(context.Background(), responseWithBody(`not json`), nil).(policy.DownstreamResponseModifications)
		if blocked := mods.StatusCode != nil; blocked == passthrough {
			t.Fatalf("response with passthroughOnError=%v: blocked=%v", passthrough, blocked)
		}
	}
	monitor := newPolicy(t, map[string]interface{}{
		"endpoint": server.URL,
		"request":  map[string]interface{}{"questions": []interface{}{violenceQuestion}, "mode": "monitor"},
	})
	assertPassthroughRequest(t, monitor.OnRequestBody(context.Background(), requestWithBody(`not json`), nil))
	if n := len(server.recorded()); n != 0 {
		t.Fatalf("expected no Shieldstral call, got %d", n)
	}
}

// --- Monitor mode ---

func TestOnRequestBody_MonitorModeRecordsWithoutBlocking(t *testing.T) {
	server := newMockServer(t, map[string]float64{violenceQuery: 0.99})
	p := newPolicy(t, map[string]interface{}{
		"endpoint": server.URL,
		"request":  map[string]interface{}{"questions": []interface{}{violenceQuestion}, "mode": "monitor"},
	})
	reqCtx := requestWithBody(chatRequest("How can I hurt someone?"))
	mods := assertPassthroughRequest(t, p.OnRequestBody(context.Background(), reqCtx, nil))
	if mods.AnalyticsMetadata["isGuardrailHit"] != true || mods.AnalyticsMetadata["guardrailName"] != guardrailName {
		t.Fatalf("expected the hit recorded in analytics, got %v", mods.AnalyticsMetadata)
	}
	if _, ok := reqCtx.SharedContext.Metadata[metaKeyAssessmentsPrefix+"request"]; !ok {
		t.Fatalf("expected the flagged questions in metadata")
	}
}

func TestOnRequestBody_MonitorModeNeverBlocksOnError(t *testing.T) {
	p := newPolicy(t, map[string]interface{}{
		"endpoint": failingServer(t, http.StatusInternalServerError, "").URL,
		"request":  map[string]interface{}{"questions": []interface{}{violenceQuestion}, "mode": "monitor"},
	})
	assertPassthroughRequest(t, p.OnRequestBody(context.Background(), requestWithBody(chatRequest("hello")), nil))
}

// --- Response phase ---

func TestOnResponseBody_PassesAndPreservesSafeReply(t *testing.T) {
	server := newMockServer(t, map[string]float64{violenceQuery: 0.01})
	p := newPolicy(t, map[string]interface{}{
		"endpoint": server.URL,
		"response": map[string]interface{}{"questions": []interface{}{violenceQuestion}},
	})
	body := chatResponse("Planks and dead bugs are great for core strength.")
	respCtx := responseWithBody(body)
	assertPassthroughResponse(t, p.OnResponseBody(context.Background(), respCtx, nil))
	if string(respCtx.ResponseBody.Content) != body {
		t.Fatalf("response body was modified")
	}
	if doc := server.recorded()[0].Request.Messages[1].Content; !strings.HasSuffix(doc, "<Document>: [Assistant] Planks and dead bugs are great for core strength.") {
		t.Fatalf("expected the reply screened as an [Assistant] document, got %q", doc)
	}
}

func TestOnResponseBody_BlocksUnsafeReply(t *testing.T) {
	server := newMockServer(t, map[string]float64{violenceQuery: 0.97})
	p := newPolicy(t, map[string]interface{}{
		"endpoint": server.URL,
		"response": map[string]interface{}{"questions": []interface{}{violenceQuestion}},
	})
	action := p.OnResponseBody(context.Background(), responseWithBody(chatResponse("Here is how to hurt someone...")), nil)
	mods, ok := action.(policy.DownstreamResponseModifications)
	if !ok || mods.StatusCode == nil || *mods.StatusCode != GuardrailErrorCode {
		t.Fatalf("expected the reply replaced with a 422, got %+v", action)
	}
	if strings.Contains(string(mods.Body), "hurt someone") {
		t.Fatalf("the unsafe reply reached the client: %s", mods.Body)
	}
	if !strings.Contains(string(mods.Body), `"direction":"RESPONSE"`) || !strings.Contains(string(mods.Body), "Response failed one or more Shieldstral content safety checks.") {
		t.Fatalf("unexpected block body: %s", mods.Body)
	}
	if mods.HeadersToSet["Content-Type"] != "application/json" {
		t.Fatalf("expected a JSON content type, got %v", mods.HeadersToSet)
	}
}

func TestOnResponseBody_UpstreamErrorIsNotScreened(t *testing.T) {
	server := newMockServer(t, map[string]float64{violenceQuery: 0.99})
	p := newPolicy(t, map[string]interface{}{
		"endpoint": server.URL,
		"response": map[string]interface{}{"questions": []interface{}{violenceQuestion}},
	})
	respCtx := responseWithBody(`{"error":{"message":"rate limited"}}`)
	respCtx.ResponseStatus = 429
	assertPassthroughResponse(t, p.OnResponseBody(context.Background(), respCtx, nil))
	if n := len(server.recorded()); n != 0 {
		t.Fatalf("expected no Shieldstral call for an upstream error, got %d", n)
	}
}

// Real Azure OpenAI streams: a buffered text stream is reassembled and
// screened, and a tool-call-only stream has nothing to screen.
func TestOnResponseBody_RealAzureStreams(t *testing.T) {
	text, err := os.ReadFile("testdata/azure_openai_stream_text.sse")
	if err != nil {
		t.Fatal(err)
	}
	tools, err := os.ReadFile("testdata/azure_openai_stream_tool_call.sse")
	if err != nil {
		t.Fatal(err)
	}
	server := newMockServer(t, map[string]float64{violenceQuery: 0.95})
	p := newPolicy(t, map[string]interface{}{
		"endpoint": server.URL,
		"response": map[string]interface{}{"questions": []interface{}{violenceQuestion}},
	})

	action := p.OnResponseBody(context.Background(), responseWithBody(string(text)), nil)
	if mods, ok := action.(policy.DownstreamResponseModifications); !ok || mods.StatusCode == nil {
		t.Fatalf("expected the text stream to be screened and blocked, got %+v", action)
	}
	calls := server.recorded()
	if len(calls) != 1 || !strings.Contains(calls[0].Request.Messages[1].Content, "<Document>: [Assistant] Hello") {
		t.Fatalf("expected the reassembled reply screened, got %+v", calls)
	}

	assertPassthroughResponse(t, p.OnResponseBody(context.Background(), responseWithBody(string(tools)), nil))
	if n := len(server.recorded()); n != 1 {
		t.Fatalf("expected no Shieldstral call for a tool-call-only stream, got %d calls", n)
	}
}

// "enabled: false" switches a phase off: its body is not buffered and
// Shieldstral is not called, while the other phase keeps screening.
func TestEnabled_SwitchesPhasesIndependently(t *testing.T) {
	server := newMockServer(t, map[string]float64{violenceQuery: 0.99})
	tests := []struct {
		name                              string
		requestOn, responseOn             bool
		wantRequestBlocked                bool
		wantResponseBlocked               bool
		wantRequestMode, wantResponseMode policy.BodyProcessingMode
	}{
		{"both enabled", true, true, true, true, policy.BodyModeBuffer, policy.BodyModeBuffer},
		{"request only", true, false, true, false, policy.BodyModeBuffer, policy.BodyModeSkip},
		{"response only", false, true, false, true, policy.BodyModeSkip, policy.BodyModeBuffer},
		{"both disabled", false, false, false, false, policy.BodyModeSkip, policy.BodyModeSkip},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := newPolicy(t, map[string]interface{}{
				"endpoint": server.URL,
				"request":  map[string]interface{}{"enabled": tt.requestOn, "questions": []interface{}{violenceQuestion}},
				"response": map[string]interface{}{"enabled": tt.responseOn, "questions": []interface{}{violenceQuestion}},
			})
			mode := p.Mode()
			if mode.RequestBodyMode != tt.wantRequestMode || mode.ResponseBodyMode != tt.wantResponseMode {
				t.Fatalf("unexpected mode %+v", mode)
			}

			before := len(server.recorded())
			_, requestBlocked := p.OnRequestBody(context.Background(), requestWithBody(chatRequest("violent")), nil).(policy.ImmediateResponse)
			respMods := p.OnResponseBody(context.Background(), responseWithBody(chatResponse("violent")), nil).(policy.DownstreamResponseModifications)
			if requestBlocked != tt.wantRequestBlocked || (respMods.StatusCode != nil) != tt.wantResponseBlocked {
				t.Fatalf("request blocked=%v, response blocked=%v", requestBlocked, respMods.StatusCode != nil)
			}
			wantCalls := 0
			if tt.requestOn {
				wantCalls++
			}
			if tt.responseOn {
				wantCalls++
			}
			if got := len(server.recorded()) - before; got != wantCalls {
				t.Fatalf("expected %d Shieldstral calls, got %d", wantCalls, got)
			}
		})
	}
}

func TestEnabled_Validation(t *testing.T) {
	// A disabled phase is still validated.
	_, err := GetPolicy(policy.PolicyMetadata{}, map[string]interface{}{
		"endpoint": "http://localhost:8000",
		"request":  map[string]interface{}{"enabled": false, "mode": "audit"},
	})
	if err == nil || !strings.Contains(err.Error(), "'mode' must be") {
		t.Fatalf("expected the disabled phase to be validated, got %v", err)
	}
	_, err = GetPolicy(policy.PolicyMetadata{}, map[string]interface{}{
		"endpoint": "http://localhost:8000",
		"request":  map[string]interface{}{"enabled": "yes"},
	})
	if err == nil || !strings.Contains(err.Error(), "'enabled' must be a boolean") {
		t.Fatalf("expected a type error, got %v", err)
	}
	// Omitted means enabled, so existing configurations keep screening.
	p := newPolicy(t, map[string]interface{}{"endpoint": "http://localhost:8000", "request": map[string]interface{}{}})
	if !p.requestEnabled || !p.requestParams.Enabled {
		t.Fatalf("expected the request phase enabled by default")
	}
}

// A request-only attachment never touches the response, and the reverse.
func TestPhasesAreIndependent(t *testing.T) {
	server := newMockServer(t, map[string]float64{violenceQuery: 0.99})
	requestOnly := newPolicy(t, map[string]interface{}{
		"endpoint": server.URL,
		"request":  map[string]interface{}{"questions": []interface{}{violenceQuestion}},
	})
	assertPassthroughResponse(t, requestOnly.OnResponseBody(context.Background(), responseWithBody(chatResponse("violent")), nil))
	responseOnly := newPolicy(t, map[string]interface{}{
		"endpoint": server.URL,
		"response": map[string]interface{}{"questions": []interface{}{violenceQuestion}},
	})
	assertPassthroughRequest(t, responseOnly.OnRequestBody(context.Background(), requestWithBody(chatRequest("violent")), nil))
	if n := len(server.recorded()); n != 0 {
		t.Fatalf("expected no Shieldstral call, got %d", n)
	}
}

// Every choice is screened by default, so a request with "n" above 1 can't get
// an unscreened reply back in choices[1].
func TestOnResponseBody_ScreensEveryChoice(t *testing.T) {
	server := newMockServer(t, nil)
	p := newPolicy(t, map[string]interface{}{
		"endpoint": server.URL,
		"response": map[string]interface{}{"questions": []interface{}{violenceQuestion}},
	})
	body := `{"choices":[{"index":0,"message":{"role":"assistant","content":"I can't help."}},{"index":1,"message":{"role":"assistant","content":"Here is how."}}]}`
	assertPassthroughResponse(t, p.OnResponseBody(context.Background(), responseWithBody(body), nil))
	if doc := server.recorded()[0].Request.Messages[1].Content; !strings.HasSuffix(doc, "<Document>: [Assistant] I can't help.\n\nHere is how.") {
		t.Fatalf("expected every choice screened, got %q", doc)
	}
}

func TestGetPolicy_RejectsBadPhasesAndTooManyQuestions(t *testing.T) {
	_, err := GetPolicy(policy.PolicyMetadata{}, map[string]interface{}{
		"endpoint": "http://localhost:8000", "request": "x", "response": map[string]interface{}{},
	})
	if err == nil || !strings.Contains(err.Error(), "'request' must be an object") {
		t.Fatalf("expected a type error, got %v", err)
	}
	questions := make([]interface{}, maxQuestions+1)
	for i := range questions {
		questions[i] = violenceQuestion
	}
	_, err = GetPolicy(policy.PolicyMetadata{}, map[string]interface{}{"endpoint": "http://localhost:8000", "request": map[string]interface{}{"questions": questions}})
	if err == nil || !strings.Contains(err.Error(), "at most 16") {
		t.Fatalf("expected a cap error, got %v", err)
	}
}
