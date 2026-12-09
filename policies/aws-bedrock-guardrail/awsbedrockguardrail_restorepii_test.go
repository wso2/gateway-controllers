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

package awsbedrockguardrail

import (
	"context"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/bedrockruntime"
	"github.com/aws/aws-sdk-go-v2/service/bedrockruntime/types"
	policy "github.com/wso2/api-platform/sdk/core/policy/v1alpha2"
)

// piiFinding is one value the fake guardrail reports whenever it sees it.
type piiFinding struct {
	value      string
	entityType types.GuardrailPiiEntityType
	action     types.GuardrailSensitiveInformationPolicyAction
}

// findingsClient reports every configured value that occurs in the assessed text,
// as a guardrail with several PII types configured does.
type findingsClient struct {
	findings []piiFinding
	texts    []string
}

func (c *findingsClient) ApplyGuardrail(_ context.Context, params *bedrockruntime.ApplyGuardrailInput, _ ...func(*bedrockruntime.Options)) (*bedrockruntime.ApplyGuardrailOutput, error) {
	var sent string
	for _, content := range params.Content {
		if text, ok := content.(*types.GuardrailContentBlockMemberText); ok {
			sent += aws.ToString(text.Value.Text) + "\n"
		}
	}
	c.texts = append(c.texts, sent)

	var entities []types.GuardrailPiiEntityFilter
	for _, f := range c.findings {
		if strings.Contains(sent, f.value) {
			entities = append(entities, types.GuardrailPiiEntityFilter{
				Action: f.action,
				Match:  aws.String(f.value),
				Type:   f.entityType,
			})
		}
	}
	if len(entities) == 0 {
		return makeNoInterventionOutput(), nil
	}
	return &bedrockruntime.ApplyGuardrailOutput{
		Action: types.GuardrailActionGuardrailIntervened,
		Assessments: []types.GuardrailAssessment{{
			SensitiveInformationPolicy: &types.GuardrailSensitiveInformationPolicyAssessment{PiiEntities: entities},
		}},
	}, nil
}

const (
	clientEmail = "jane.doe@example.org"
	clientPhone = "+1 415 555 0134"
	newEmail    = "support@example.net"
	detectedIP  = "192.0.2.10"
)

func emailPhoneAndIPGuardrail() *findingsClient {
	anonymized := types.GuardrailSensitiveInformationPolicyActionAnonymized
	return &findingsClient{findings: []piiFinding{
		{clientEmail, types.GuardrailPiiEntityTypeEmail, anonymized},
		{newEmail, types.GuardrailPiiEntityTypeEmail, anonymized},
		{clientPhone, types.GuardrailPiiEntityTypePhone, anonymized},
		{detectedIP, types.GuardrailPiiEntityTypeIpAddress, types.GuardrailSensitiveInformationPolicyActionNone},
	}}
}

// noRestoreRequestPolicy is a request-only attachment with restorePII: false.
func noRestoreRequestPolicy(client bedrockGuardrailClient) *AWSBedrockGuardrailPolicy {
	p := requestPolicy(client, RequestDefaultJSONPath)
	p.requestParams.DisablePIIRestore = true
	return p
}

func upstreamBody(t *testing.T, action policy.RequestAction) string {
	t.Helper()
	mod, ok := action.(policy.UpstreamRequestModifications)
	if !ok {
		t.Fatalf("expected the request to pass, got %#v", action)
	}
	return string(mod.Body)
}

func clientBody(t *testing.T, action policy.ResponseAction) string {
	t.Helper()
	mod, ok := action.(policy.DownstreamResponseModifications)
	if !ok || mod.StatusCode != nil {
		t.Fatalf("expected the response to pass, got %#v", action)
	}
	return string(mod.Body)
}

func TestParams_RestorePII(t *testing.T) {
	params, err := parseRequestResponseParams(map[string]interface{}{}, false)
	if err != nil || params.DisablePIIRestore {
		t.Fatalf("expected restorePII to default to true, got disabled=%v err=%v", params.DisablePIIRestore, err)
	}
	params, err = parseRequestResponseParams(map[string]interface{}{"restorePII": false}, false)
	if err != nil || !params.DisablePIIRestore {
		t.Fatalf("expected restorePII false to disable restoring, got disabled=%v err=%v", params.DisablePIIRestore, err)
	}
	if _, err := parseRequestResponseParams(map[string]interface{}{"restorePII": "false"}, false); err == nil ||
		!strings.Contains(err.Error(), "'restorePII' must be a boolean") {
		t.Fatalf("expected a non-boolean restorePII to be rejected, got %v", err)
	}
	// A request-phase setting: the response phase ignores it.
	params, err = parseRequestResponseParams(map[string]interface{}{"restorePII": false}, true)
	if err != nil || params.DisablePIIRestore {
		t.Fatalf("expected restorePII to be ignored on the response, got disabled=%v err=%v", params.DisablePIIRestore, err)
	}
}

func TestGetPolicy_RestorePIIReachesTheRequestPhase(t *testing.T) {
	params := baseParams()
	params["request"] = map[string]interface{}{"restorePII": false}
	p, err := GetPolicy(policy.PolicyMetadata{}, params)
	if err != nil {
		t.Fatalf("GetPolicy: %v", err)
	}
	if !p.(*AWSBedrockGuardrailPolicy).requestParams.DisablePIIRestore {
		t.Fatalf("expected request.restorePII false to reach the request phase")
	}
}

// With restorePII false the request is masked with each value's type, and nothing
// is recorded for the response to restore. Detect-only values are left alone.
func TestRequest_RestorePIIFalseMasksWithTypeAndRecordsNothing(t *testing.T) {
	p := noRestoreRequestPolicy(emailPhoneAndIPGuardrail())
	metadata := map[string]interface{}{}

	got := upstreamBody(t, sendRequest(p, metadata,
		`{"messages":[{"role":"user","content":"My email is `+clientEmail+`, my phone is `+clientPhone+`, my IP is `+detectedIP+`."}]}`))

	want := "My email is {EMAIL}, my phone is {PHONE}, my IP is " + detectedIP + "."
	if !strings.Contains(got, want) {
		t.Fatalf("expected %q upstream, got %s", want, got)
	}
	if _, recorded := metadata[MetadataKeyPIIEntities]; recorded {
		t.Fatalf("expected nothing recorded for restoration, got %#v", metadata[MetadataKeyPIIEntities])
	}
}

// The reported setup: a request-only attachment with restorePII false and a
// response-only attachment with its defaults, on one route. A reply that repeats
// the client's values and adds a new one is masked wherever the guardrail says,
// buffered as streamed.
func TestRestorePIIFalse_ResponseFollowsTheGuardrail(t *testing.T) {
	reply := "You said: My email is " + clientEmail + " and my phone is " + clientPhone + ". Escalate to " + newEmail + "."
	want := "You said: My email is {EMAIL} and my phone is {PHONE}. Escalate to {EMAIL}."
	request := `{"messages":[{"role":"user","content":"My email is ` + clientEmail + ` and my phone is ` + clientPhone + `."}]}`

	t.Run("buffered", func(t *testing.T) {
		client := emailPhoneAndIPGuardrail()
		metadata := map[string]interface{}{}
		upstreamBody(t, sendRequest(noRestoreRequestPolicy(client), metadata, request))

		got := clientBody(t, sendResponse(streamingPolicy(client, nil), metadata,
			`{"choices":[{"index":0,"message":{"role":"assistant","content":"`+reply+`"}}]}`))
		if !strings.Contains(got, want) {
			t.Fatalf("expected %q, got %s", want, got)
		}
		for _, leaked := range []string{clientEmail, clientPhone, newEmail, "EMAIL_0000"} {
			if strings.Contains(got, leaked) {
				t.Fatalf("expected %q not to reach the client, got %s", leaked, got)
			}
		}
	})

	t.Run("streamed", func(t *testing.T) {
		client := emailPhoneAndIPGuardrail()
		ctx := streamCtx()
		upstreamBody(t, sendRequest(noRestoreRequestPolicy(client), ctx.Metadata, request))

		// The client's email arrives split across two token events.
		var delivered string
		for _, action := range feedStream(t, streamingPolicy(client, nil), ctx, []string{
			sseEvent("You said: My email is jane.doe@"), sseEvent("example.org and my phone is "),
			sseEvent(clientPhone + ". Escalate to "), sseEvent(newEmail + "."),
		}) {
			switch v := action.(type) {
			case policy.ForwardResponseChunk:
				delivered += string(v.Body)
			case policy.TerminateResponseChunk:
				t.Fatalf("expected the stream to complete, it was terminated: %s", v.Body)
			}
		}
		text := extractSSEDeltaContent(delivered, ResponseDefaultStreamingJSONPath)
		if text != want {
			t.Fatalf("expected %q streamed, got %q", want, text)
		}
	})
}

// redactPII still wins over restorePII.
func TestRequest_RedactPIITakesPrecedenceOverRestorePII(t *testing.T) {
	p := noRestoreRequestPolicy(emailPhoneAndIPGuardrail())
	p.requestParams.RedactPII = true
	metadata := map[string]interface{}{}

	got := upstreamBody(t, sendRequest(p, metadata, `{"messages":[{"role":"user","content":"Mail `+clientEmail+`"}]}`))
	if !strings.Contains(got, "Mail *****") {
		t.Fatalf("expected redaction, got %s", got)
	}
	if _, recorded := metadata[MetadataKeyPIIEntities]; recorded {
		t.Fatalf("expected nothing recorded under redactPII")
	}
}

// A BLOCKED finding still blocks with restorePII false.
func TestRequest_RestorePIIFalseStillBlocks(t *testing.T) {
	p := noRestoreRequestPolicy(&mockBedrockClient{output: awsKeyBlockedOutput()})
	if _, ok := sendRequest(p, map[string]interface{}{}, `{"messages":[{"role":"user","content":"Key AKIAIOSFODNN7EXAMPLE"}]}`).(policy.ImmediateResponse); !ok {
		t.Fatalf("expected a blocked finding to block the request")
	}
}

// The default is unchanged: placeholders are recorded and restored.
func TestRequest_RestorePIIDefaultKeepsPlaceholders(t *testing.T) {
	client := emailPhoneAndIPGuardrail()
	metadata := map[string]interface{}{}
	got := upstreamBody(t, sendRequest(requestPolicy(client, RequestDefaultJSONPath), metadata,
		`{"messages":[{"role":"user","content":"Mail `+clientEmail+`"}]}`))
	if !strings.Contains(got, "Mail EMAIL_0000") {
		t.Fatalf("expected a placeholder, got %s", got)
	}
	if recorded, _ := metadata[MetadataKeyPIIEntities].(map[string]string); recorded[clientEmail] != "EMAIL_0000" {
		t.Fatalf("expected the value recorded for restoration, got %#v", metadata[MetadataKeyPIIEntities])
	}
}

// The gateway runs every attachment of a route, API-level ones first on the
// request and last on the response. An API-level attachment on the default can
// therefore mask the request, and record its placeholders, before an
// operation-level attachment with restorePII false sees it. restorePII false
// still wins: nothing is restored, and the client's values the reply repeats are
// masked, buffered as streamed.
func TestRestorePIIFalse_WinsOverAnEarlierDefaultAttachment(t *testing.T) {
	request := `{"messages":[{"role":"user","content":"My email is ` + clientEmail + ` and my phone is ` + clientPhone + `."}]}`
	// The upstream saw the API-level attachment's placeholders: one it repeats
	// stays as it is, and the client's own values are masked.
	want := "You said EMAIL_0000. My email is {EMAIL} and my phone is {PHONE}."

	maskRequest := func(t *testing.T, client *findingsClient, metadata map[string]interface{}) {
		t.Helper()
		apiLevel := upstreamBody(t, sendRequest(requestPolicy(client, RequestDefaultJSONPath), metadata, request))
		if !strings.Contains(apiLevel, "EMAIL_0000") {
			t.Fatalf("expected the API-level attachment to mask with placeholders, got %s", apiLevel)
		}
		upstreamBody(t, sendRequest(noRestoreRequestPolicy(client), metadata, apiLevel))
		if _, recorded := metadata[MetadataKeyPIIEntities]; recorded {
			t.Fatalf("expected restorePII false to drop the recorded placeholders, got %#v", metadata[MetadataKeyPIIEntities])
		}
	}

	t.Run("buffered", func(t *testing.T) {
		client := emailPhoneAndIPGuardrail()
		metadata := map[string]interface{}{}
		maskRequest(t, client, metadata)

		got := clientBody(t, sendResponse(streamingPolicy(client, nil), metadata,
			`{"choices":[{"index":0,"message":{"role":"assistant","content":"You said EMAIL_0000. My email is `+clientEmail+` and my phone is `+clientPhone+`."}}]}`))
		if !strings.Contains(got, want) {
			t.Fatalf("expected %q, got %s", want, got)
		}
		for _, leaked := range []string{clientEmail, clientPhone} {
			if strings.Contains(got, leaked) {
				t.Fatalf("expected %q not to reach the client, got %s", leaked, got)
			}
		}
	})

	t.Run("streamed", func(t *testing.T) {
		client := emailPhoneAndIPGuardrail()
		ctx := streamCtx()
		maskRequest(t, client, ctx.Metadata)

		var delivered string
		for _, action := range feedStream(t, streamingPolicy(client, nil), ctx, []string{
			sseEvent("You said EMAIL_0000. My email is "), sseEvent(clientEmail + " and my phone is "),
			sseEvent(clientPhone + "."),
		}) {
			switch v := action.(type) {
			case policy.ForwardResponseChunk:
				delivered += string(v.Body)
			case policy.TerminateResponseChunk:
				t.Fatalf("expected the stream to complete, it was terminated: %s", v.Body)
			}
		}
		if text := extractSSEDeltaContent(delivered, ResponseDefaultStreamingJSONPath); text != want {
			t.Fatalf("expected %q streamed, got %q", want, text)
		}
	})
}

// The other order: restorePII false runs first, and a later attachment on the
// default finds a value the first one's guardrail did not. It masks that value
// with its type too and records nothing to restore.
func TestRestorePIIFalse_HoldsForALaterDefaultAttachment(t *testing.T) {
	anonymized := types.GuardrailSensitiveInformationPolicyActionAnonymized
	emailOnly := &findingsClient{findings: []piiFinding{{clientEmail, types.GuardrailPiiEntityTypeEmail, anonymized}}}
	metadata := map[string]interface{}{}

	first := upstreamBody(t, sendRequest(noRestoreRequestPolicy(emailOnly), metadata,
		`{"messages":[{"role":"user","content":"My email is `+clientEmail+` and my phone is `+clientPhone+`."}]}`))
	got := upstreamBody(t, sendRequest(requestPolicy(emailPhoneAndIPGuardrail(), RequestDefaultJSONPath), metadata, first))

	if want := "My email is {EMAIL} and my phone is {PHONE}."; !strings.Contains(got, want) {
		t.Fatalf("expected %q upstream, got %s", want, got)
	}
	if _, recorded := metadata[MetadataKeyPIIEntities]; recorded {
		t.Fatalf("expected nothing recorded for restoration, got %#v", metadata[MetadataKeyPIIEntities])
	}
}
