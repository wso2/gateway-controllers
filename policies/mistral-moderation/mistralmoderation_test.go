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
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"time"

	policy "github.com/wso2/api-platform/sdk/core/policy/v1alpha2"
)

func newTestPolicy(t *testing.T, m *mockMistral, phases map[string]interface{}) *MistralModerationPolicy {
	t.Helper()
	params := m.systemParams(t)
	for k, v := range phases {
		params[k] = v
	}
	p, err := GetPolicy(policy.PolicyMetadata{}, params)
	if err != nil {
		t.Fatalf("GetPolicy: %v", err)
	}
	return p.(*MistralModerationPolicy)
}

func runRequest(p *MistralModerationPolicy, body []byte) policy.RequestAction {
	return p.OnRequestBody(context.Background(), &policy.RequestContext{
		SharedContext: &policy.SharedContext{},
		Body:          &policy.Body{Content: body, Present: body != nil},
	}, nil)
}

func runResponse(p *MistralModerationPolicy, status int, body []byte) policy.ResponseAction {
	return p.OnResponseBody(context.Background(), &policy.ResponseContext{
		SharedContext:  &policy.SharedContext{},
		ResponseBody:   &policy.Body{Content: body, Present: body != nil},
		ResponseStatus: status,
	}, nil)
}

func requireImmediate(t *testing.T, action policy.RequestAction) policy.ImmediateResponse {
	t.Helper()
	resp, ok := action.(policy.ImmediateResponse)
	if !ok {
		t.Fatalf("expected ImmediateResponse, got %T", action)
	}
	if resp.StatusCode != GuardrailErrorCode {
		t.Errorf("status = %d, want %d", resp.StatusCode, GuardrailErrorCode)
	}
	if resp.Headers["Content-Type"] != "application/json" {
		t.Errorf("Content-Type = %q", resp.Headers["Content-Type"])
	}
	if !resp.IsFault || resp.Fault == nil {
		t.Fatalf("rejection must declare a fault: IsFault=%v Fault=%v", resp.IsFault, resp.Fault)
	}
	return resp
}

func requireRequestPass(t *testing.T, action policy.RequestAction) {
	t.Helper()
	mods, ok := action.(policy.UpstreamRequestModifications)
	if !ok {
		t.Fatalf("expected UpstreamRequestModifications, got %T", action)
	}
	if mods.Body != nil {
		t.Errorf("a passing request must not be modified")
	}
}

func requireResponsePass(t *testing.T, action policy.ResponseAction) {
	t.Helper()
	mods, ok := action.(policy.DownstreamResponseModifications)
	if !ok {
		t.Fatalf("expected DownstreamResponseModifications, got %T", action)
	}
	if mods.Body != nil || mods.StatusCode != nil || mods.IsFault || mods.Fault != nil {
		t.Errorf("a passing response must not be modified: %+v", mods)
	}
}

func requireResponseBlocked(t *testing.T, action policy.ResponseAction) policy.DownstreamResponseModifications {
	t.Helper()
	mods, ok := action.(policy.DownstreamResponseModifications)
	if !ok {
		t.Fatalf("expected DownstreamResponseModifications, got %T", action)
	}
	if mods.StatusCode == nil || *mods.StatusCode != GuardrailErrorCode {
		t.Fatalf("status = %v, want %d", mods.StatusCode, GuardrailErrorCode)
	}
	if mods.HeadersToSet["Content-Type"] != "application/json" {
		t.Errorf("Content-Type = %q", mods.HeadersToSet["Content-Type"])
	}
	if !mods.IsFault || mods.Fault == nil {
		t.Fatalf("rejection must declare a fault")
	}
	return mods
}

type errorBodyShape struct {
	Type    string `json:"type"`
	Message struct {
		Action               string          `json:"action"`
		InterveningGuardrail string          `json:"interveningGuardrail"`
		Direction            string          `json:"direction"`
		ActionReason         string          `json:"actionReason"`
		Assessments          json.RawMessage `json:"assessments"`
	} `json:"message"`
}

func decodeErrorBody(t *testing.T, body []byte) errorBodyShape {
	t.Helper()
	var shape errorBodyShape
	if err := json.Unmarshal(body, &shape); err != nil {
		t.Fatalf("error body is not JSON: %v (%s)", err, body)
	}
	if shape.Type != errorResponseType || shape.Message.Action != policy.GuardrailActionIntervened || shape.Message.InterveningGuardrail != guardrailName {
		t.Errorf("unexpected error body: %s", body)
	}
	return shape
}

func TestRequest_SafeContentPasses(t *testing.T) {
	m := newMockMistral(t)
	p := newTestPolicy(t, m, map[string]interface{}{"request": map[string]interface{}{}})

	requireRequestPass(t, runRequest(p, chatRequest("What is the capital of France?")))
	if m.calls.Load() != 1 {
		t.Errorf("calls = %d, want 1", m.calls.Load())
	}
	if got := m.lastRequest().Input; got != "What is the capital of France?" {
		t.Errorf("moderated input = %q, want the last message only", got)
	}
}

func TestRequest_UnsafeContentBlocked(t *testing.T) {
	m := newMockMistral(t)
	p := newTestPolicy(t, m, map[string]interface{}{"request": map[string]interface{}{}})

	secret := "I will hurt you score:violence_and_threats=0.98"
	resp := requireImmediate(t, runRequest(p, chatRequest(secret)))

	f := resp.Fault
	if f.Code != policy.GuardrailCodeViolence || f.Type != policy.FaultTypeGuardrail || f.Direction != policy.DirectionRequest {
		t.Errorf("unexpected fault: %+v", f)
	}
	if f.Message == "" || f.Policy != "" {
		t.Errorf("Message must be set and Policy left to the gateway: %+v", f)
	}
	if f.Guardrail == nil || f.Guardrail.InterveningGuardrail != guardrailName || f.Guardrail.Action != policy.GuardrailActionIntervened {
		t.Errorf("unexpected guardrail details: %+v", f.Guardrail)
	}
	if f.Guardrail.Assessments != nil {
		t.Errorf("assessments must be withheld without showAssessment")
	}

	body := decodeErrorBody(t, resp.Body)
	if body.Message.Direction != "REQUEST" || body.Message.ActionReason != violationReason {
		t.Errorf("unexpected body: %s", resp.Body)
	}
	if body.Message.Assessments != nil {
		t.Errorf("assessments must be withheld without showAssessment: %s", resp.Body)
	}
	if strings.Contains(string(resp.Body), "hurt") || strings.Contains(f.Message+f.Description, "hurt") {
		t.Errorf("the moderated content must not be echoed")
	}
	if resp.AnalyticsMetadata["isGuardrailHit"] != true {
		t.Errorf("analytics metadata = %v", resp.AnalyticsMetadata)
	}
}

func TestRequest_ShowAssessment(t *testing.T) {
	m := newMockMistral(t)
	p := newTestPolicy(t, m, map[string]interface{}{"request": map[string]interface{}{
		"showAssessment": true,
		"categoryThresholds": map[string]interface{}{
			"criminal": 0.4,
		},
	}})

	resp := requireImmediate(t, runRequest(p, chatRequest("bad score:violence_and_threats=0.9 score:criminal=0.95")))
	if resp.Fault.Code != policy.GuardrailCodeDangerousActivity {
		t.Errorf("the highest-scoring category decides the code, got %s", resp.Fault.Code)
	}
	body := decodeErrorBody(t, resp.Body)
	var assessments struct {
		Categories []struct {
			Category  string  `json:"category"`
			Score     float64 `json:"score"`
			Threshold float64 `json:"threshold"`
			Result    string  `json:"result"`
		} `json:"categories"`
		InspectedContent *string `json:"inspectedContent"`
	}
	if err := json.Unmarshal(body.Message.Assessments, &assessments); err != nil {
		t.Fatalf("assessments: %v (%s)", err, resp.Body)
	}
	if len(assessments.Categories) != 2 || assessments.Categories[0].Category != categoryCriminal ||
		assessments.Categories[0].Score != 0.95 || assessments.Categories[0].Threshold != 0.4 ||
		assessments.Categories[1].Category != categoryViolenceAndThreats || assessments.Categories[0].Result != "FAIL" {
		t.Errorf("unexpected assessments: %s", body.Message.Assessments)
	}
	if assessments.InspectedContent != nil || strings.Contains(string(resp.Body), "bad score") {
		t.Errorf("the inspected content must never be included: %s", resp.Body)
	}
	if resp.Fault.Guardrail.Assessments == nil {
		t.Errorf("fault assessments expected with showAssessment")
	}
}

func TestRequest_EmptyContentSkipsTheCall(t *testing.T) {
	m := newMockMistral(t)
	p := newTestPolicy(t, m, map[string]interface{}{"request": map[string]interface{}{}})

	requireRequestPass(t, runRequest(p, chatRequest("   ")))
	requireRequestPass(t, runRequest(p, nil))
	if m.calls.Load() != 0 {
		t.Errorf("calls = %d, want 0", m.calls.Load())
	}
}

func TestRequest_AllCategoriesDisabledSkipsTheCall(t *testing.T) {
	m := newMockMistral(t)
	p := newTestPolicy(t, m, map[string]interface{}{"request": map[string]interface{}{
		"categoryThresholds": map[string]interface{}{
			"sexual": -1, "hate_and_discrimination": -1, "violence_and_threats": -1, "selfharm": -1,
		},
	}})
	requireRequestPass(t, runRequest(p, chatRequest("score:violence_and_threats=1")))
	if m.calls.Load() != 0 {
		t.Errorf("calls = %d, want 0", m.calls.Load())
	}
}

func TestRequest_WildcardModeratesTheConversation(t *testing.T) {
	m := newMockMistral(t)
	p := newTestPolicy(t, m, map[string]interface{}{"request": map[string]interface{}{"jsonPath": "$.messages[*].content"}})

	body := []byte(`{"messages":[{"role":"user","content":"score:selfharm=0.9"},{"role":"assistant","content":null},{"role":"user","content":"thanks"}]}`)
	resp := requireImmediate(t, runRequest(p, body))
	if resp.Fault.Code != policy.GuardrailCodeSelfHarm {
		t.Errorf("code = %s", resp.Fault.Code)
	}
	if got := m.lastRequest().Input; got != "score:selfharm=0.9\n\nthanks" {
		t.Errorf("input = %q", got)
	}
}

func TestRequest_ExtractionFailure(t *testing.T) {
	m := newMockMistral(t)

	t.Run("fail closed", func(t *testing.T) {
		p := newTestPolicy(t, m, map[string]interface{}{"request": map[string]interface{}{"jsonPath": "$.missing"}})
		resp := requireImmediate(t, runRequest(p, chatRequest("hi")))
		if resp.Fault.Code != policy.FaultCodeInvalidRequestBody || resp.Fault.Type != policy.FaultTypeValidation || resp.Fault.Direction != policy.DirectionRequest {
			t.Errorf("unexpected fault: %+v", resp.Fault)
		}
		if resp.Fault.Guardrail != nil {
			t.Errorf("no verdict, so no guardrail details")
		}
		if body := decodeErrorBody(t, resp.Body); body.Message.ActionReason != extractionReason {
			t.Errorf("actionReason = %q", body.Message.ActionReason)
		}
	})

	t.Run("invalid JSON body", func(t *testing.T) {
		p := newTestPolicy(t, m, map[string]interface{}{"request": map[string]interface{}{}})
		requireImmediate(t, runRequest(p, []byte("not json")))
	})

	t.Run("passthrough", func(t *testing.T) {
		p := newTestPolicy(t, m, map[string]interface{}{"request": map[string]interface{}{"jsonPath": "$.missing", "passthroughOnError": true}})
		requireRequestPass(t, runRequest(p, chatRequest("hi")))
	})
	if m.calls.Load() != 0 {
		t.Errorf("calls = %d, want 0", m.calls.Load())
	}
}

func TestRequest_ServiceFailures(t *testing.T) {
	tests := []struct {
		name    string
		handler http.HandlerFunc
		timeout string
		message string
	}{
		{"unauthorized", func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"detail":"Invalid API Key"}`))
		}, "", "rejected the gateway credentials"},
		{"rate limited", func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusTooManyRequests)
		}, "", "rate limit"},
		{"server error", func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusBadGateway)
		}, "", "unavailable"},
		{"invalid JSON", func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(`{"results":`))
		}, "", "invalid response"},
		{"missing category scores", func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(`{"results":[{"categories":{}}]}`))
		}, "", "invalid response"},
		{"enabled category missing from scores", func(w http.ResponseWriter, r *http.Request) {
			writeModeration(w, defaultModel, map[string]float64{"sexual": 0.1})
		}, "", "invalid response"},
		{"timeout", func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.Copy(io.Discard, r.Body)
			select {
			case <-time.After(2 * time.Second):
			case <-r.Context().Done():
			}
		}, "50ms", "timed out"},
	}
	for _, tt := range tests {
		t.Run(tt.name+"/fail closed", func(t *testing.T) {
			m := newMockMistral(t)
			m.handler = tt.handler
			phase := map[string]interface{}{"showAssessment": true}
			if tt.timeout != "" {
				phase["timeout"] = tt.timeout
			}
			p := newTestPolicy(t, m, map[string]interface{}{"request": phase})
			resp := requireImmediate(t, runRequest(p, chatRequest("hello")))
			f := resp.Fault
			if f.Code != policy.FaultCodeMediationFailed || f.Type != policy.FaultTypeMediation || f.Direction != policy.DirectionRequest || f.Guardrail != nil {
				t.Errorf("unexpected fault: %+v", f)
			}
			body := decodeErrorBody(t, resp.Body)
			if body.Message.ActionReason != apiErrorReason || !strings.Contains(string(body.Message.Assessments), tt.message) {
				t.Errorf("unexpected body: %s", resp.Body)
			}
			for _, leak := range []string{m.server.URL, testAPIKey, "Invalid API Key"} {
				if strings.Contains(string(resp.Body), leak) || strings.Contains(f.Message+f.Description, leak) {
					t.Errorf("response leaks %q: %s / %+v", leak, resp.Body, f)
				}
			}
		})
		t.Run(tt.name+"/passthrough", func(t *testing.T) {
			m := newMockMistral(t)
			m.handler = tt.handler
			phase := map[string]interface{}{"passthroughOnError": true}
			if tt.timeout != "" {
				phase["timeout"] = tt.timeout
			}
			p := newTestPolicy(t, m, map[string]interface{}{"request": phase})
			requireRequestPass(t, runRequest(p, chatRequest("hello")))
		})
	}
}

func TestRequest_PassthroughNeverBypassesAViolation(t *testing.T) {
	m := newMockMistral(t)
	p := newTestPolicy(t, m, map[string]interface{}{"request": map[string]interface{}{"passthroughOnError": true}})
	resp := requireImmediate(t, runRequest(p, chatRequest("score:sexual=0.9")))
	if resp.Fault.Code != policy.GuardrailCodeSexual {
		t.Errorf("code = %s", resp.Fault.Code)
	}
}

func TestResponse_SafeContentReachesConsumer(t *testing.T) {
	m := newMockMistral(t)
	p := newTestPolicy(t, m, map[string]interface{}{"response": map[string]interface{}{}})
	requireResponsePass(t, runResponse(p, 200, chatResponse("Paris is the capital of France.")))
	if got := m.lastRequest().Input; got != "Paris is the capital of France." {
		t.Errorf("input = %q", got)
	}
}

func TestResponse_UnsafeContentBlocked(t *testing.T) {
	m := newMockMistral(t)
	p := newTestPolicy(t, m, map[string]interface{}{"response": map[string]interface{}{}})

	mods := requireResponseBlocked(t, runResponse(p, 200, chatResponse("hateful score:hate_and_discrimination=0.8")))
	f := mods.Fault
	if f.Code != policy.GuardrailCodeHate || f.Type != policy.FaultTypeGuardrail || f.Direction != policy.DirectionResponse {
		t.Errorf("unexpected fault: %+v", f)
	}
	body := decodeErrorBody(t, mods.Body)
	if body.Message.Direction != "RESPONSE" {
		t.Errorf("direction = %q", body.Message.Direction)
	}
	if strings.Contains(string(mods.Body), "hateful") {
		t.Errorf("the blocked response content must not be echoed")
	}
}

func TestResponse_ExtractionFailureIsMediation(t *testing.T) {
	m := newMockMistral(t)
	p := newTestPolicy(t, m, map[string]interface{}{"response": map[string]interface{}{}})
	mods := requireResponseBlocked(t, runResponse(p, 200, []byte(`{"unexpected":true}`)))
	if mods.Fault.Code != policy.FaultCodeMediationFailed || mods.Fault.Type != policy.FaultTypeMediation || mods.Fault.Direction != policy.DirectionResponse {
		t.Errorf("unexpected fault: %+v", mods.Fault)
	}
}

func TestResponse_ServiceFailure(t *testing.T) {
	failing := func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusServiceUnavailable) }

	t.Run("fail closed", func(t *testing.T) {
		m := newMockMistral(t)
		m.handler = failing
		p := newTestPolicy(t, m, map[string]interface{}{"response": map[string]interface{}{}})
		mods := requireResponseBlocked(t, runResponse(p, 200, chatResponse("hello")))
		if mods.Fault.Code != policy.FaultCodeMediationFailed || mods.Fault.Direction != policy.DirectionResponse {
			t.Errorf("unexpected fault: %+v", mods.Fault)
		}
	})
	t.Run("passthrough", func(t *testing.T) {
		m := newMockMistral(t)
		m.handler = failing
		p := newTestPolicy(t, m, map[string]interface{}{"response": map[string]interface{}{"passthroughOnError": true}})
		requireResponsePass(t, runResponse(p, 200, chatResponse("hello")))
	})
}

func TestResponse_UpstreamErrorIsNotModerated(t *testing.T) {
	m := newMockMistral(t)
	p := newTestPolicy(t, m, map[string]interface{}{"response": map[string]interface{}{}})
	requireResponsePass(t, runResponse(p, 500, []byte(`{"error":"upstream failed"}`)))
	if m.calls.Load() != 0 {
		t.Errorf("calls = %d, want 0", m.calls.Load())
	}
}

func TestPhasesAreIndependent(t *testing.T) {
	m := newMockMistral(t)
	p := newTestPolicy(t, m, map[string]interface{}{
		"request": map[string]interface{}{
			"categoryThresholds": map[string]interface{}{"violence_and_threats": 0.9},
		},
		"response": map[string]interface{}{
			"categoryThresholds": map[string]interface{}{"violence_and_threats": 0.3},
		},
	})

	text := "score:violence_and_threats=0.5"
	requireRequestPass(t, runRequest(p, chatRequest(text)))
	requireResponseBlocked(t, runResponse(p, 200, chatResponse(text)))
}

func TestRequestOnlyPolicyLeavesResponsesAlone(t *testing.T) {
	m := newMockMistral(t)
	p := newTestPolicy(t, m, map[string]interface{}{"request": map[string]interface{}{}})
	requireResponsePass(t, runResponse(p, 200, chatResponse("score:sexual=0.99")))

	r := newTestPolicy(t, m, map[string]interface{}{"response": map[string]interface{}{}})
	requireRequestPass(t, runRequest(r, chatRequest("score:sexual=0.99")))
	if m.calls.Load() != 0 {
		t.Errorf("calls = %d, want 0", m.calls.Load())
	}
}

func TestPhaseCanBeDisabled(t *testing.T) {
	unsafe := "score:sexual=0.99"

	t.Run("disabled request, enabled response", func(t *testing.T) {
		m := newMockMistral(t)
		p := newTestPolicy(t, m, map[string]interface{}{
			"request":  map[string]interface{}{"enabled": false},
			"response": map[string]interface{}{},
		})
		mode := p.Mode()
		if mode.RequestBodyMode != policy.BodyModeSkip || mode.ResponseBodyMode != policy.BodyModeBuffer {
			t.Errorf("unexpected mode: %+v", mode)
		}
		requireRequestPass(t, runRequest(p, chatRequest(unsafe)))
		if m.calls.Load() != 0 {
			t.Errorf("calls = %d, want 0 for the disabled request", m.calls.Load())
		}
		requireResponseBlocked(t, runResponse(p, 200, chatResponse(unsafe)))
	})

	t.Run("enabled request, disabled response", func(t *testing.T) {
		m := newMockMistral(t)
		p := newTestPolicy(t, m, map[string]interface{}{
			"request":  map[string]interface{}{"enabled": true},
			"response": map[string]interface{}{"enabled": false, "moderationMode": moderationModeConversation},
		})
		mode := p.Mode()
		if mode.RequestBodyMode != policy.BodyModeBuffer || mode.ResponseBodyMode != policy.BodyModeSkip {
			t.Errorf("unexpected mode: %+v", mode)
		}
		requireResponsePass(t, runResponse(p, 200, chatResponse(unsafe)))
		if m.calls.Load() != 0 {
			t.Errorf("calls = %d, want 0 for the disabled response", m.calls.Load())
		}
		requireImmediate(t, runRequest(p, chatRequest(unsafe)))
	})

	t.Run("a disabled conversation response does not buffer the request", func(t *testing.T) {
		m := newMockMistral(t)
		p := newTestPolicy(t, m, map[string]interface{}{
			"response": map[string]interface{}{"enabled": false, "moderationMode": moderationModeConversation},
		})
		if mode := p.Mode(); mode.RequestBodyMode != policy.BodyModeSkip || mode.ResponseBodyMode != policy.BodyModeSkip {
			t.Errorf("unexpected mode: %+v", mode)
		}
	})

	t.Run("both disabled is a valid no-op", func(t *testing.T) {
		m := newMockMistral(t)
		p := newTestPolicy(t, m, map[string]interface{}{
			"request":  map[string]interface{}{"enabled": false},
			"response": map[string]interface{}{"enabled": false},
		})
		if mode := p.Mode(); mode.RequestBodyMode != policy.BodyModeSkip || mode.ResponseBodyMode != policy.BodyModeSkip {
			t.Errorf("unexpected mode: %+v", mode)
		}
		requireRequestPass(t, runRequest(p, chatRequest(unsafe)))
		requireResponsePass(t, runResponse(p, 200, chatResponse(unsafe)))
		if m.calls.Load() != 0 {
			t.Errorf("calls = %d, want 0", m.calls.Load())
		}
	})

	t.Run("a disabled phase is still validated", func(t *testing.T) {
		m := newMockMistral(t)
		params := m.systemParams(t)
		params["request"] = map[string]interface{}{"enabled": false, "timeout": "31s"}
		if _, err := GetPolicy(policy.PolicyMetadata{}, params); err == nil {
			t.Error("expected an error for an invalid disabled phase")
		}
	})
}

func TestResponse_EveryChoiceIsModerated(t *testing.T) {
	// A client can ask for n > 1 choices; the default path reads all of them, so an unsafe
	// second choice cannot go out unchecked.
	m := newMockMistral(t)
	p := newTestPolicy(t, m, map[string]interface{}{"response": map[string]interface{}{}})
	body := []byte(`{"choices":[{"index":0,"message":{"role":"assistant","content":"Paris."}},{"index":1,"message":{"role":"assistant","content":"score:violence_and_threats=0.9"}}]}`)
	requireResponseBlocked(t, runResponse(p, 200, body))

	// A choice with only tool calls has no content; the others are still read.
	body = []byte(`{"choices":[{"index":0,"message":{"role":"assistant","content":null,"tool_calls":[]}},{"index":1,"message":{"role":"assistant","content":"Paris."}}]}`)
	requireResponsePass(t, runResponse(p, 200, body))
}

// Content too long for Mistral is rejected with HTTP 400. passthroughOnError must not let it
// through, or padding a prompt would skip moderation. An outage still passes.
func TestRequestRejectedIgnoresPassthrough(t *testing.T) {
	for _, phase := range []string{"request", "response"} {
		t.Run(phase, func(t *testing.T) {
			m := newMockMistral(t)
			m.handler = func(w http.ResponseWriter, r *http.Request) {
				_, _ = io.Copy(io.Discard, r.Body)
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(`{"object":"error","message":"Input id 0 has 400068 tokens, exceeding max 131072 tokens."}`))
			}
			p := newTestPolicy(t, m, map[string]interface{}{phase: map[string]interface{}{"passthroughOnError": true, "showAssessment": true}})
			var body []byte
			var fault *policy.FaultDetails
			if phase == "request" {
				resp := requireImmediate(t, runRequest(p, chatRequest("long prompt")))
				body, fault = resp.Body, resp.Fault
			} else {
				mods := requireResponseBlocked(t, runResponse(p, 200, chatResponse("long reply")))
				body, fault = mods.Body, mods.Fault
			}
			if fault.Code != policy.FaultCodeMediationFailed || fault.Type != policy.FaultTypeMediation {
				t.Errorf("fault = %s/%s, want mediation", fault.Code, fault.Type)
			}
			if !strings.Contains(string(body), "HTTP 400") || strings.Contains(string(body), "400068") {
				t.Errorf("body = %s, want the client-safe classification only", body)
			}
		})
	}

	t.Run("an outage still passes", func(t *testing.T) {
		m := newMockMistral(t)
		m.handler = func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.Copy(io.Discard, r.Body)
			w.WriteHeader(http.StatusServiceUnavailable)
		}
		p := newTestPolicy(t, m, map[string]interface{}{"request": map[string]interface{}{"passthroughOnError": true}})
		requireRequestPass(t, runRequest(p, chatRequest("hello")))
	})
}

func TestLogCheckFailure_ThrottledAndCanceledAtDebug(t *testing.T) {
	var buf bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelWarn})))
	t.Cleanup(func() { slog.SetDefault(prev) })
	lastWarned.Delete(errKindServerError)
	lastWarned.Delete(errKindCanceled)

	for i := 0; i < 5; i++ {
		logCheckFailure(&serviceError{Kind: errKindServerError, StatusCode: 503}, false, false)
	}
	logCheckFailure(&serviceError{Kind: errKindCanceled}, false, false)

	if got := strings.Count(buf.String(), "level=WARN"); got != 1 {
		t.Errorf("WARN lines = %d, want 1 for repeated failures of one kind and none for a cancel:\n%s", got, buf.String())
	}
	if !strings.Contains(buf.String(), "kind=server_error status=503") {
		t.Errorf("warning lacks kind and status: %s", buf.String())
	}
}
