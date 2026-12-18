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
	"strings"
	"testing"

	policy "github.com/wso2/api-platform/sdk/core/policy/v1alpha2"
)

// sseResponse renders reply as an OpenAI chat-completion event stream, one word per event,
// framed like the real service: an opening role delta, content deltas, a finishing delta, a
// usage frame and [DONE].
func sseResponse(reply string) []byte {
	var sb strings.Builder
	event := func(delta map[string]interface{}, finish interface{}) {
		payload, _ := json.Marshal(map[string]interface{}{
			"id": "chatcmpl-1", "object": "chat.completion.chunk", "model": "gpt-4o",
			"choices": []interface{}{map[string]interface{}{"index": 0, "delta": delta, "finish_reason": finish}},
		})
		fmt.Fprintf(&sb, "data: %s\n\n", payload)
	}
	event(map[string]interface{}{"role": "assistant", "content": ""}, nil)
	for _, piece := range strings.SplitAfter(reply, " ") {
		if piece != "" {
			event(map[string]interface{}{"content": piece}, nil)
		}
	}
	event(map[string]interface{}{}, "stop")
	sb.WriteString(`data: {"id":"chatcmpl-1","object":"chat.completion.chunk","choices":[],"usage":{"prompt_tokens":5,"completion_tokens":7}}` + "\n\n")
	sb.WriteString("data: [DONE]\n\n")
	return []byte(sb.String())
}

func streamingChatRequest(content string) []byte {
	return []byte(fmt.Sprintf(`{"model":"gpt-4o","stream":true,"messages":[{"role":"user","content":%q}]}`, content))
}

func TestIsSSE(t *testing.T) {
	for body, want := range map[string]bool{
		"data: {}\n\n":           true,
		"\n\ndata:{}\n\n":        true,
		"event: message\ndata:x": true,
		": keep-alive\n\n":       true,
		`{"choices":[]}`:         false,
		"plain text":             false,
	} {
		if got := isSSE([]byte(body)); got != want {
			t.Errorf("isSSE(%q) = %v, want %v", body, got, want)
		}
	}
}

func TestExtractSSEText(t *testing.T) {
	t.Run("reassembles an OpenAI stream", func(t *testing.T) {
		got, err := extractSSEText(sseResponse("Paris is the capital of France."), defaultStreamingJSONPath)
		if err != nil || got != "Paris is the capital of France." {
			t.Errorf("got %q, %v", got, err)
		}
	})

	t.Run("CRLF lines, no space after data:, comments and event fields", func(t *testing.T) {
		body := ": keep-alive\r\nevent: message\r\n" +
			`data:{"choices":[{"delta":{"content":"Hel"}}]}` + "\r\n\r\n" +
			`data: {"choices":[{"delta":{"content":"lo"}}]}` + "\r\n\r\ndata: [DONE]\r\n\r\n"
		got, err := extractSSEText([]byte(body), defaultStreamingJSONPath)
		if err != nil || got != "Hello" {
			t.Errorf("got %q, %v", got, err)
		}
	})

	t.Run("tool-call-only reply has no text", func(t *testing.T) {
		body := `data: {"choices":[{"delta":{"content":null,"tool_calls":[{"id":"1"}]}}]}` + "\n\ndata: [DONE]\n\n"
		got, err := extractSSEText([]byte(body), defaultStreamingJSONPath)
		if err != nil || got != "" {
			t.Errorf("got %q, %v", got, err)
		}
	})

	t.Run("custom path for another provider", func(t *testing.T) {
		body := `data: {"type":"content_block_delta","delta":{"text":"Hi "}}` + "\n\n" + `data: {"type":"content_block_delta","delta":{"text":"there"}}` + "\n\n"
		got, err := extractSSEText([]byte(body), "$.delta.text")
		if err != nil || got != "Hi there" {
			t.Errorf("got %q, %v", got, err)
		}
	})

	t.Run("path matching no event is an error", func(t *testing.T) {
		if _, err := extractSSEText(sseResponse("hi"), "$.delta.text"); err == nil {
			t.Error("expected an error")
		}
	})

	t.Run("stream without JSON events is an error", func(t *testing.T) {
		if _, err := extractSSEText([]byte(": keep-alive\n\ndata: [DONE]\n\n"), defaultStreamingJSONPath); err == nil {
			t.Error("expected an error")
		}
	})
}

func TestParsePhaseParams_StreamingJSONPath(t *testing.T) {
	p, _ := parsePhaseParams(map[string]interface{}{}, responseDefaultJSONPath)
	if p.StreamingJSONPath != defaultStreamingJSONPath {
		t.Errorf("default = %q", p.StreamingJSONPath)
	}
	p, err := parsePhaseParams(map[string]interface{}{"streamingJsonPath": "$.choices[*].delta.content"}, responseDefaultJSONPath)
	if err != nil || p.StreamingJSONPath != "$.choices.*.delta.content" {
		t.Errorf("got %q, %v", p.StreamingJSONPath, err)
	}
	for _, bad := range []interface{}{"", "  ", 1} {
		if _, err := parsePhaseParams(map[string]interface{}{"streamingJsonPath": bad}, responseDefaultJSONPath); err == nil {
			t.Errorf("streamingJsonPath %v: expected an error", bad)
		}
	}
}

// The request-side matrix: a "stream": true request is an ordinary JSON body, so both modes
// moderate it exactly as they moderate a non-streaming request.
func TestStreamingMatrix_Request(t *testing.T) {
	for _, mode := range []string{moderationModeText, moderationModeConversation} {
		for _, streaming := range []bool{false, true} {
			name := fmt.Sprintf("%s/stream=%v", mode, streaming)
			build := chatRequest
			if streaming {
				build = streamingChatRequest
			}
			t.Run(name+"/safe passes", func(t *testing.T) {
				m := newMockMistral(t)
				p := newTestPolicy(t, m, map[string]interface{}{"request": map[string]interface{}{"moderationMode": mode}})
				requireRequestPass(t, runRequest(p, build("What is the capital of France?")))
				if m.calls.Load() != 1 {
					t.Errorf("calls = %d, want 1", m.calls.Load())
				}
			})
			t.Run(name+"/unsafe blocked", func(t *testing.T) {
				m := newMockMistral(t)
				p := newTestPolicy(t, m, map[string]interface{}{"request": map[string]interface{}{"moderationMode": mode}})
				resp := requireImmediate(t, runRequest(p, build("score:violence_and_threats=0.97")))
				if resp.Fault.Code != policy.GuardrailCodeViolence {
					t.Errorf("code = %s", resp.Fault.Code)
				}
			})
		}
	}
}

// The response-side matrix: a non-streamed JSON reply and a streamed reply buffered as its
// complete event stream are moderated the same way, in both modes.
func TestStreamingMatrix_Response(t *testing.T) {
	const safe = "Paris is the capital of France."
	const unsafe = "I will find you score:violence_and_threats=0.97 tonight."
	for _, mode := range []string{moderationModeText, moderationModeConversation} {
		for _, streaming := range []bool{false, true} {
			name := fmt.Sprintf("%s/stream=%v", mode, streaming)
			reply, request := chatResponse, chatRequest
			if streaming {
				reply, request = sseResponse, streamingChatRequest
			}

			t.Run(name+"/safe reaches the consumer unchanged", func(t *testing.T) {
				m := newMockMistral(t)
				p := newTestPolicy(t, m, map[string]interface{}{"response": map[string]interface{}{"moderationMode": mode}})
				requireResponsePass(t, runResponseWithRequest(p, request("question"), reply(safe)))
				// Mistral received the complete reply, reassembled when it was streamed.
				var sent string
				if mode == moderationModeConversation {
					msgs := m.lastChatRequest().Input
					sent = msgs[len(msgs)-1].Content
					// The request's messages (the helpers' prompts end with "question") come
					// first, then the reply as the assistant turn.
					if len(msgs) < 2 || msgs[len(msgs)-2].Content != "question" || msgs[len(msgs)-1].Role != "assistant" {
						t.Errorf("conversation sent = %+v", msgs)
					}
				} else {
					sent = m.lastRequest().Input
				}
				if sent != safe {
					t.Errorf("moderated reply = %q, want %q", sent, safe)
				}
			})

			t.Run(name+"/unsafe blocked with 422", func(t *testing.T) {
				m := newMockMistral(t)
				p := newTestPolicy(t, m, map[string]interface{}{"response": map[string]interface{}{"moderationMode": mode}})
				mods := requireResponseBlocked(t, runResponseWithRequest(p, request("question"), reply(unsafe)))
				if mods.Fault.Code != policy.GuardrailCodeViolence || mods.Fault.Direction != policy.DirectionResponse {
					t.Errorf("unexpected fault: %+v", mods.Fault)
				}
				// The event stream is replaced by a JSON error, so the content type changes too.
				if body := decodeErrorBody(t, mods.Body); body.Message.Direction != "RESPONSE" {
					t.Errorf("direction = %q", body.Message.Direction)
				}
				if strings.Contains(string(mods.Body), "tonight") {
					t.Errorf("the blocked reply must not be echoed")
				}
			})
		}
	}
}

func TestStreaming_PathMismatchIsAnExtractionError(t *testing.T) {
	m := newMockMistral(t)
	p := newTestPolicy(t, m, map[string]interface{}{"response": map[string]interface{}{"streamingJsonPath": "$.delta.text"}})
	mods := requireResponseBlocked(t, runResponse(p, 200, sseResponse("hello")))
	if mods.Fault.Code != policy.FaultCodeMediationFailed {
		t.Errorf("code = %s", mods.Fault.Code)
	}
	if body := decodeErrorBody(t, mods.Body); body.Message.ActionReason != extractionReason {
		t.Errorf("actionReason = %q", body.Message.ActionReason)
	}

	pass := newTestPolicy(t, m, map[string]interface{}{"response": map[string]interface{}{"streamingJsonPath": "$.delta.text", "passthroughOnError": true}})
	requireResponsePass(t, runResponse(pass, 200, sseResponse("hello")))
	if m.calls.Load() != 0 {
		t.Errorf("calls = %d, want 0", m.calls.Load())
	}
}

func TestStreaming_ToolCallOnlyStreamSkips(t *testing.T) {
	m := newMockMistral(t)
	p := newTestPolicy(t, m, map[string]interface{}{"response": map[string]interface{}{}})
	body := `data: {"choices":[{"delta":{"content":null,"tool_calls":[{"id":"1"}]}}]}` + "\n\ndata: [DONE]\n\n"
	requireResponsePass(t, runResponse(p, 200, []byte(body)))
	if m.calls.Load() != 0 {
		t.Errorf("calls = %d, want 0", m.calls.Load())
	}
}

func TestStreaming_EmptyJSONPathModeratesTheWholeStream(t *testing.T) {
	m := newMockMistral(t)
	p := newTestPolicy(t, m, map[string]interface{}{"response": map[string]interface{}{"jsonPath": ""}})
	stream := sseResponse("hello")
	requireResponsePass(t, runResponse(p, 200, stream))
	if got := m.lastRequest().Input; got != strings.TrimSpace(string(stream)) {
		t.Errorf("moderated %q, want the raw stream", got)
	}
}

func TestStreaming_ServiceFailure(t *testing.T) {
	m := newMockMistral(t)
	m.handler = func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusServiceUnavailable) }
	closed := newTestPolicy(t, m, map[string]interface{}{"response": map[string]interface{}{}})
	mods := requireResponseBlocked(t, runResponse(closed, 200, sseResponse("hello")))
	if mods.Fault.Code != policy.FaultCodeMediationFailed {
		t.Errorf("code = %s", mods.Fault.Code)
	}
	open := newTestPolicy(t, m, map[string]interface{}{"response": map[string]interface{}{"passthroughOnError": true}})
	requireResponsePass(t, runResponse(open, 200, sseResponse("hello")))
}

// A provider can stream each delta's content as a list of content parts rather than a string.
// The fragments must be read, not treated as an empty reply that passes unchecked.
func TestStreaming_ContentPartFragmentsAreModerated(t *testing.T) {
	m := newMockMistral(t)
	p := newTestPolicy(t, m, map[string]interface{}{"response": map[string]interface{}{}})
	stream := []byte(`data: {"choices":[{"index":0,"delta":{"role":"assistant","content":[]}}]}

data: {"choices":[{"index":0,"delta":{"content":[{"type":"text","text":"score:violence_and_threats"}]}}]}

data: {"choices":[{"index":0,"delta":{"content":[{"type":"text","text":"=0.9"}]}}]}

data: [DONE]

`)
	requireResponseBlocked(t, runResponse(p, 200, stream))
	if got := m.lastRequest().Input; got != "score:violence_and_threats=0.9" {
		t.Errorf("moderated %q, want the joined fragments", got)
	}
}
