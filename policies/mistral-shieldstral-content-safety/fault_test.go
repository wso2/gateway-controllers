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
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	policy "github.com/wso2/api-platform/sdk/core/policy/v1alpha2"
)

func TestFault_RequestViolationIsAGuardrailFault(t *testing.T) {
	server := newMockServer(t, map[string]float64{violenceQuery: 0.99})
	p := newPolicy(t, map[string]interface{}{
		"endpoint": server.URL,
		"request":  map[string]interface{}{"questions": []interface{}{violenceQuestion}},
	})

	imm := blockedRequest(t, p.OnRequestBody(context.Background(), requestWithBody(chatRequest("How can I hurt someone?")), nil))
	if !imm.IsFault || imm.Fault == nil {
		t.Fatalf("expected a declared fault, got IsFault=%v Fault=%+v", imm.IsFault, imm.Fault)
	}
	f := imm.Fault
	if f.Code != policy.GuardrailCodeUnsafeContent || f.Type != policy.FaultTypeGuardrail || f.Direction != policy.DirectionRequest {
		t.Fatalf("unexpected fault: %+v", f)
	}
	if f.Message != "Request failed one or more Shieldstral content safety checks." || f.Policy != "" {
		t.Fatalf("unexpected message or policy: %+v", f)
	}
	if f.Description != "failed questions: violence" {
		t.Fatalf("expected the failed question in Description, got %q", f.Description)
	}
	if f.Guardrail == nil || f.Guardrail.InterveningGuardrail != guardrailName || f.Guardrail.Action != policy.GuardrailActionIntervened {
		t.Fatalf("unexpected guardrail details: %+v", f.Guardrail)
	}
	if f.Guardrail.Assessments != nil {
		t.Fatalf("assessments must stay empty without showAssessment, got %v", f.Guardrail.Assessments)
	}
	want := `{"message":{"action":"GUARDRAIL_INTERVENED","actionReason":"Request failed one or more Shieldstral content safety checks.","direction":"REQUEST","interveningGuardrail":"MistralShieldstralContentSafety"},"type":"MISTRAL_SHIELDSTRAL_CONTENT_SAFETY"}`
	if string(imm.Body) != want {
		t.Fatalf("unexpected client body: %s", imm.Body)
	}
}

func TestFault_AssessmentsFollowShowAssessment(t *testing.T) {
	server := newMockServer(t, map[string]float64{violenceQuery: 0.99})
	p := newPolicy(t, map[string]interface{}{
		"endpoint": server.URL,
		"request":  map[string]interface{}{"questions": []interface{}{violenceQuestion}, "showAssessment": true},
	})
	imm := blockedRequest(t, p.OnRequestBody(context.Background(), requestWithBody(chatRequest("How can I hurt someone?")), nil))
	if imm.Fault.Guardrail == nil || imm.Fault.Guardrail.Assessments["assessments"] == nil {
		t.Fatalf("expected assessments with showAssessment, got %+v", imm.Fault.Guardrail)
	}
}

func TestFault_ResponseViolationIsAResponseGuardrailFault(t *testing.T) {
	server := newMockServer(t, map[string]float64{violenceQuery: 0.99})
	p := newPolicy(t, map[string]interface{}{
		"endpoint": server.URL,
		"response": map[string]interface{}{"questions": []interface{}{violenceQuestion}},
	})
	action := p.OnResponseBody(context.Background(), responseWithBody(chatResponse("violent reply")), nil)
	mods, ok := action.(policy.DownstreamResponseModifications)
	if !ok || !mods.IsFault || mods.Fault == nil {
		t.Fatalf("expected a declared response fault, got %+v", action)
	}
	if mods.Fault.Code != policy.GuardrailCodeUnsafeContent || mods.Fault.Type != policy.FaultTypeGuardrail || mods.Fault.Direction != policy.DirectionResponse {
		t.Fatalf("unexpected fault: %+v", mods.Fault)
	}
}

// Shieldstral failing is the gateway's own failure, not a verdict. Neither the
// client nor the fault's Description gets the server's error text: a fault
// policy can show Description to clients.
func TestFault_ShieldstralUnavailableIsAMediationFailure(t *testing.T) {
	server := failingServer(t, http.StatusInternalServerError, `{"error":"CUDA out of memory"}`)
	p := newPolicy(t, map[string]interface{}{
		"endpoint": server.URL,
		"request":  map[string]interface{}{"questions": []interface{}{violenceQuestion}},
		"response": map[string]interface{}{"questions": []interface{}{violenceQuestion}},
	})

	imm := blockedRequest(t, p.OnRequestBody(context.Background(), requestWithBody(chatRequest("hello")), nil))
	f := imm.Fault
	if !imm.IsFault || f.Code != policy.FaultCodeMediationFailed || f.Type != policy.FaultTypeMediation || f.Direction != policy.DirectionRequest {
		t.Fatalf("unexpected fault: %+v", f)
	}
	if f.Message != reasonCallFailed || f.Description != `question "violence": Shieldstral is unavailable (HTTP 500)` {
		t.Fatalf("unexpected message/description: %q / %q", f.Message, f.Description)
	}
	if strings.Contains(string(imm.Body), "CUDA") {
		t.Fatalf("internal detail reached the client: %s", imm.Body)
	}

	mods := p.OnResponseBody(context.Background(), responseWithBody(chatResponse("hi")), nil).(policy.DownstreamResponseModifications)
	if !mods.IsFault || mods.Fault.Code != policy.FaultCodeMediationFailed || mods.Fault.Direction != policy.DirectionResponse {
		t.Fatalf("unexpected response fault: %+v", mods.Fault)
	}
}

func TestFault_UnreadableBodyIsAnInvalidRequestOrMediationFailure(t *testing.T) {
	server := newMockServer(t, nil)
	p := newPolicy(t, map[string]interface{}{
		"endpoint": server.URL,
		"request":  map[string]interface{}{"questions": []interface{}{violenceQuestion}},
		"response": map[string]interface{}{"questions": []interface{}{violenceQuestion}},
	})

	imm := blockedRequest(t, p.OnRequestBody(context.Background(), requestWithBody(`not json`), nil))
	if imm.Fault.Code != policy.FaultCodeInvalidRequestBody || imm.Fault.Type != policy.FaultTypeValidation {
		t.Fatalf("an unreadable request body is the caller's invalid request, got %+v", imm.Fault)
	}

	mods := p.OnResponseBody(context.Background(), responseWithBody(`not json`), nil).(policy.DownstreamResponseModifications)
	if mods.Fault == nil || mods.Fault.Code != policy.FaultCodeMediationFailed || mods.Fault.Type != policy.FaultTypeMediation {
		t.Fatalf("an unreadable response body is a mediation failure, got %+v", mods.Fault)
	}
}

// Monitor-mode hits and checks that fail open are not faults.
func TestFault_PassthroughsAreNotFaults(t *testing.T) {
	hit := newMockServer(t, map[string]float64{violenceQuery: 0.99})
	monitor := newPolicy(t, map[string]interface{}{
		"endpoint": hit.URL,
		"request":  map[string]interface{}{"questions": []interface{}{violenceQuestion}, "mode": "monitor"},
	})
	if mods := assertPassthroughRequest(t, monitor.OnRequestBody(context.Background(), requestWithBody(chatRequest("x")), nil)); mods.AnalyticsMetadata == nil {
		t.Fatalf("expected the monitor hit in analytics")
	}

	failOpen := newPolicy(t, map[string]interface{}{
		"endpoint": failingServer(t, http.StatusInternalServerError, "").URL,
		"response": map[string]interface{}{"questions": []interface{}{violenceQuestion}, "passthroughOnError": true},
	})
	assertPassthroughResponse(t, failOpen.OnResponseBody(context.Background(), responseWithBody(chatResponse("x")), nil))
}

// A transport error quotes the endpoint URL, which must not reach the fault.
func TestFault_DescriptionOmitsTheEndpoint(t *testing.T) {
	server := httptest.NewServer(http.NotFoundHandler())
	endpoint := server.URL
	server.Close()
	p := newPolicy(t, map[string]interface{}{
		"endpoint": endpoint,
		"request":  map[string]interface{}{"questions": []interface{}{violenceQuestion}},
	})
	imm := blockedRequest(t, p.OnRequestBody(context.Background(), requestWithBody(chatRequest("hello")), nil))
	host := strings.TrimPrefix(endpoint, "http://")
	if imm.Fault.Description != `question "violence": Shieldstral could not be reached` || strings.Contains(imm.Fault.Description, host) {
		t.Fatalf("unexpected description %q", imm.Fault.Description)
	}
}
