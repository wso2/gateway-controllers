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
	"encoding/json"
	"errors"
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

// noRestoreResponsePolicy is a response-only attachment with restorePII: false.
func noRestoreResponsePolicy(client bedrockGuardrailClient, mutate func(*AWSBedrockGuardrailPolicyParams)) *AWSBedrockGuardrailPolicy {
	return streamingPolicy(client, func(pp *AWSBedrockGuardrailPolicyParams) {
		pp.DisablePIIRestore = true
		if mutate != nil {
			mutate(pp)
		}
	})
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

func assistantReply(text string) string {
	return `{"choices":[{"index":0,"message":{"role":"assistant","content":"` + text + `"}}]}`
}

// maskClientRequest runs a request-only attachment on its defaults: the
// upstream receives placeholders, recorded in metadata for the response.
func maskClientRequest(t *testing.T, client bedrockGuardrailClient, metadata map[string]interface{}) {
	t.Helper()
	got := upstreamBody(t, sendRequest(requestPolicy(client, RequestDefaultJSONPath), metadata,
		`{"messages":[{"role":"user","content":"My email is `+clientEmail+` and my phone is `+clientPhone+`."}]}`))
	if !strings.Contains(got, "My email is EMAIL_0000 and my phone is PHONE_0001.") {
		t.Fatalf("expected placeholders upstream, got %s", got)
	}
}

func assertNotDelivered(t *testing.T, got string, values ...string) {
	t.Helper()
	for _, v := range values {
		if strings.Contains(got, v) {
			t.Fatalf("expected %q not to reach the client, got %s", v, got)
		}
	}
}

func TestParams_RestorePII(t *testing.T) {
	params, err := parseRequestResponseParams(map[string]interface{}{}, true)
	if err != nil || params.DisablePIIRestore {
		t.Fatalf("expected restorePII to default to true, got disabled=%v err=%v", params.DisablePIIRestore, err)
	}
	params, err = parseRequestResponseParams(map[string]interface{}{"restorePII": false}, true)
	if err != nil || !params.DisablePIIRestore {
		t.Fatalf("expected restorePII false to disable restoring, got disabled=%v err=%v", params.DisablePIIRestore, err)
	}
	if _, err := parseRequestResponseParams(map[string]interface{}{"restorePII": "false"}, true); err == nil ||
		!strings.Contains(err.Error(), "'restorePII' must be a boolean") {
		t.Fatalf("expected a non-boolean restorePII to be rejected, got %v", err)
	}
	// A response-phase setting: the request phase ignores it.
	params, err = parseRequestResponseParams(map[string]interface{}{"restorePII": false}, false)
	if err != nil || params.DisablePIIRestore {
		t.Fatalf("expected restorePII to be ignored on the request, got disabled=%v err=%v", params.DisablePIIRestore, err)
	}
}

func TestGetPolicy_RestorePIIReachesTheResponsePhase(t *testing.T) {
	params := baseParams()
	params["response"] = map[string]interface{}{"enabled": true, "restorePII": false}
	p, err := GetPolicy(policy.PolicyMetadata{}, params)
	if err != nil {
		t.Fatalf("GetPolicy: %v", err)
	}
	if !p.(*AWSBedrockGuardrailPolicy).responseParams.DisablePIIRestore {
		t.Fatalf("expected response.restorePII false to reach the response phase")
	}
}

// The reported setup: a request-only attachment on its defaults and a
// response-only attachment with restorePII false, on one route. A reply that
// repeats the client's values and adds a new one is masked wherever the guardrail
// says, buffered as streamed; a value it only detects is left as it is.
func TestRestorePIIFalse_ResponseFollowsTheGuardrail(t *testing.T) {
	want := "You said: My email is {EMAIL} and my phone is {PHONE}. Escalate to {EMAIL}. Your IP is " + detectedIP + "."

	t.Run("buffered", func(t *testing.T) {
		client := emailPhoneAndIPGuardrail()
		metadata := map[string]interface{}{}
		maskClientRequest(t, client, metadata)

		got := clientBody(t, sendResponse(noRestoreResponsePolicy(client, nil), metadata,
			assistantReply("You said: My email is EMAIL_0000 and my phone is PHONE_0001. Escalate to "+newEmail+". Your IP is "+detectedIP+".")))
		if !strings.Contains(got, want) {
			t.Fatalf("expected %q, got %s", want, got)
		}
		assertNotDelivered(t, got, clientEmail, clientPhone, newEmail, "EMAIL_0000", "PHONE_0001")
		// The guardrail assessed the client's own values, not the placeholders.
		if last := client.texts[len(client.texts)-1]; !strings.Contains(last, clientEmail) {
			t.Fatalf("expected the restored value to be assessed, assessed %q", last)
		}
	})

	t.Run("streamed", func(t *testing.T) {
		client := emailPhoneAndIPGuardrail()
		ctx := streamCtx()
		maskClientRequest(t, client, ctx.Metadata)

		var delivered string
		for _, action := range feedStream(t, noRestoreResponsePolicy(client, nil), ctx, []string{
			sseEvent("You said: My email is EMAIL_0000 and my phone is "), sseEvent("PHONE_0001. Escalate to "),
			sseEvent(newEmail + ". Your IP is " + detectedIP + "."),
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
		assertNotDelivered(t, delivered, clientEmail, clientPhone, newEmail)
	})
}

// The guardrail's verdict decides each of the client's values: one the response's
// guardrail only detects is delivered as the client sent it, and one it blocks
// blocks the response.
func TestRestorePIIFalse_ClientValuesTakeTheGuardrailsVerdict(t *testing.T) {
	anonymized := types.GuardrailSensitiveInformationPolicyActionAnonymized
	requestGuardrail := &findingsClient{findings: []piiFinding{
		{clientEmail, types.GuardrailPiiEntityTypeEmail, anonymized},
		{clientPhone, types.GuardrailPiiEntityTypePhone, anonymized},
	}}
	reply := assistantReply("You said EMAIL_0000 and PHONE_0001.")

	t.Run("detected", func(t *testing.T) {
		metadata := map[string]interface{}{}
		maskClientRequest(t, requestGuardrail, metadata)
		responseGuardrail := &findingsClient{findings: []piiFinding{
			{clientEmail, types.GuardrailPiiEntityTypeEmail, anonymized},
			{clientPhone, types.GuardrailPiiEntityTypePhone, types.GuardrailSensitiveInformationPolicyActionNone},
		}}
		got := clientBody(t, sendResponse(noRestoreResponsePolicy(responseGuardrail, nil), metadata, reply))
		if want := "You said {EMAIL} and " + clientPhone + "."; !strings.Contains(got, want) {
			t.Fatalf("expected %q, got %s", want, got)
		}
	})

	t.Run("blocked", func(t *testing.T) {
		metadata := map[string]interface{}{}
		maskClientRequest(t, requestGuardrail, metadata)
		responseGuardrail := &findingsClient{findings: []piiFinding{
			{clientEmail, types.GuardrailPiiEntityTypeEmail, types.GuardrailSensitiveInformationPolicyActionBlocked},
		}}
		mod, ok := sendResponse(noRestoreResponsePolicy(responseGuardrail, nil), metadata, reply).(policy.DownstreamResponseModifications)
		if !ok || mod.StatusCode == nil {
			t.Fatalf("expected the response to be blocked, got %#v", mod)
		}
		assertNotDelivered(t, string(mod.Body), clientEmail)
	})
}

// Only the text the guardrail assesses gets the client's values back. A
// placeholder anywhere else in the body is delivered as its type.
func TestRestorePIIFalse_PlaceholderOutsideTheAssessedTextBecomesItsType(t *testing.T) {
	client := emailPhoneAndIPGuardrail()
	metadata := map[string]interface{}{}
	maskClientRequest(t, client, metadata)

	got := clientBody(t, sendResponse(noRestoreResponsePolicy(client, nil), metadata,
		`{"id":"EMAIL_0000","choices":[{"index":0,"message":{"role":"assistant","content":"Hello EMAIL_0000"}}]}`))
	if !strings.Contains(got, `"id":"{EMAIL}"`) || !strings.Contains(got, "Hello {EMAIL}") {
		t.Fatalf("expected every placeholder written as {EMAIL}, got %s", got)
	}
	assertNotDelivered(t, got, clientEmail, "EMAIL_0000")
}

// A response passed on without an assessment never carries the client's values:
// passthroughOnError with the guardrail unreachable, buffered and too large to
// withhold on the stream.
func TestRestorePIIFalse_UnassessedResponseCarriesTheType(t *testing.T) {
	failing := &mockBedrockClient{err: errors.New("guardrail unreachable")}
	passthrough := func(pp *AWSBedrockGuardrailPolicyParams) { pp.PassthroughOnError = true }

	t.Run("guardrail unreachable", func(t *testing.T) {
		metadata := map[string]interface{}{}
		maskClientRequest(t, emailPhoneAndIPGuardrail(), metadata)
		got := clientBody(t, sendResponse(noRestoreResponsePolicy(failing, passthrough), metadata,
			assistantReply("You said EMAIL_0000 and PHONE_0001.")))
		if !strings.Contains(got, "You said {EMAIL} and {PHONE}.") {
			t.Fatalf("expected the placeholders written as their type, got %s", got)
		}
		assertNotDelivered(t, got, clientEmail, clientPhone)
	})

	t.Run("event stream, guardrail unreachable", func(t *testing.T) {
		// The values go back into the frames before the batch is assessed, so a
		// failed call must not release them.
		rc := streamCtxWithType("text/event-stream")
		maskClientRequest(t, emailPhoneAndIPGuardrail(), rc.Metadata)
		got, terminated := driveStream(noRestoreResponsePolicy(failing, passthrough), rc, []string{
			sseEvent("You said EMAIL_0000 "), sseEvent("and PHONE_0001."), "data: [DONE]\n\n"})
		if terminated {
			t.Fatalf("expected the stream released, got a termination: %s", got)
		}
		if !strings.Contains(got, "You said {EMAIL} ") || !strings.Contains(got, "and {PHONE}.") {
			t.Fatalf("expected the values written as their type, got %s", got)
		}
		assertNotDelivered(t, got, clientEmail, clientPhone, "EMAIL_0000", "PHONE_0001")
	})

	t.Run("event stream, a later unit unassessed", func(t *testing.T) {
		// The first text unit is assessed and passes, the next one fails: the
		// release is not wholly assessed, so no value goes out.
		flaky := &failAfterClient{inner: &findingsClient{}, ok: 1}
		rc := streamCtxWithType("text/event-stream")
		maskClientRequest(t, emailPhoneAndIPGuardrail(), rc.Metadata)
		filler := strings.Repeat("word ", DefaultStreamingTextUnitChars/5)
		got, terminated := driveStream(noRestoreResponsePolicy(flaky, passthrough), rc, []string{
			sseEvent("You said EMAIL_0000. " + filler), sseEvent("And again EMAIL_0000."), "data: [DONE]\n\n"})
		if terminated {
			t.Fatalf("expected the stream released, got a termination")
		}
		if flaky.calls < 2 {
			t.Fatalf("expected a second, failing unit; got %d calls", flaky.calls)
		}
		if !strings.Contains(got, "And again {EMAIL}.") {
			t.Fatalf("expected the unassessed value written as its type")
		}
		assertNotDelivered(t, got, clientEmail, "EMAIL_0000")
	})

	t.Run("streamed", func(t *testing.T) {
		rc := streamCtxWithType("application/json")
		maskClientRequest(t, emailPhoneAndIPGuardrail(), rc.Metadata)
		doc := assistantReply("hi EMAIL_0000 " + strings.Repeat("x", maxNonSSEHeldBytes))
		half := len(doc) / 2
		got, terminated := driveStream(noRestoreResponsePolicy(failing, passthrough), rc, []string{doc[:half], doc[half:], ""})
		if terminated {
			t.Fatalf("expected the body released, got a termination")
		}
		if !strings.Contains(got, "hi {EMAIL} ") {
			t.Fatalf("expected the placeholder written as its type")
		}
		assertNotDelivered(t, got, clientEmail, "EMAIL_0000")
	})
}

// The default is unchanged: the client's values are restored and not masked
// again.
func TestRestorePIIDefault_RestoresTheClientsValues(t *testing.T) {
	client := emailPhoneAndIPGuardrail()
	metadata := map[string]interface{}{}
	maskClientRequest(t, client, metadata)

	got := clientBody(t, sendResponse(streamingPolicy(client, nil), metadata, assistantReply("You said EMAIL_0000.")))
	if !strings.Contains(got, "You said "+clientEmail+".") {
		t.Fatalf("expected the value restored, got %s", got)
	}
}

// redactPII wins: nothing is put back, so the placeholders stay as the upstream
// returned them.
func TestRestorePIIFalse_RedactPIITakesPrecedence(t *testing.T) {
	client := emailPhoneAndIPGuardrail()
	metadata := map[string]interface{}{}
	maskClientRequest(t, client, metadata)

	got := clientBody(t, sendResponse(noRestoreResponsePolicy(client, func(pp *AWSBedrockGuardrailPolicyParams) { pp.RedactPII = true }),
		metadata, assistantReply("You said EMAIL_0000. Escalate to "+newEmail+".")))
	if !strings.Contains(got, "You said EMAIL_0000. Escalate to *****.") {
		t.Fatalf("expected redaction with the placeholder left alone, got %s", got)
	}
	assertNotDelivered(t, got, clientEmail)
}

// Several response attachments on one route, with and without restorePII, in
// either order: the client's values never reach the client unmasked.
func TestRestorePIIFalse_WithADefaultAttachmentInEitherOrder(t *testing.T) {
	reply := assistantReply("You said EMAIL_0000 and PHONE_0001.")
	want := "You said {EMAIL} and {PHONE}."
	for name, attachments := range map[string]func(*findingsClient) []*AWSBedrockGuardrailPolicy{
		"default first": func(c *findingsClient) []*AWSBedrockGuardrailPolicy {
			return []*AWSBedrockGuardrailPolicy{streamingPolicy(c, nil), noRestoreResponsePolicy(c, nil)}
		},
		"restorePII false first": func(c *findingsClient) []*AWSBedrockGuardrailPolicy {
			return []*AWSBedrockGuardrailPolicy{noRestoreResponsePolicy(c, nil), streamingPolicy(c, nil)}
		},
	} {
		t.Run(name, func(t *testing.T) {
			client := emailPhoneAndIPGuardrail()
			metadata := map[string]interface{}{}
			maskClientRequest(t, client, metadata)
			body := reply
			for _, p := range attachments(client) {
				if got := clientBody(t, sendResponse(p, metadata, body)); got != "" {
					body = got
				}
			}
			if !strings.Contains(body, want) {
				t.Fatalf("expected %q, got %s", want, body)
			}
			assertNotDelivered(t, body, clientEmail, clientPhone)
		})
	}
}

// failAfterClient answers its first ok calls from inner and fails every later one.
type failAfterClient struct {
	inner bedrockGuardrailClient
	ok    int
	calls int
}

func (c *failAfterClient) ApplyGuardrail(ctx context.Context, params *bedrockruntime.ApplyGuardrailInput, opts ...func(*bedrockruntime.Options)) (*bedrockruntime.ApplyGuardrailOutput, error) {
	c.calls++
	if c.calls > c.ok {
		return nil, errors.New("guardrail unreachable")
	}
	return c.inner.ApplyGuardrail(ctx, params, opts...)
}

// With jsonPath "" the whole body is the assessed text. A value put back into a
// JSON body is escaped, so the client still gets valid JSON, whether the
// guardrail masks something else in it or nothing at all.
func TestRestorePIIFalse_WholeBodyStaysValidJSON(t *testing.T) {
	name := `Jane O"Brien\ Jr`
	client := &findingsClient{findings: []piiFinding{
		{name, types.GuardrailPiiEntityTypeName, types.GuardrailSensitiveInformationPolicyActionAnonymized},
		{newEmail, types.GuardrailPiiEntityTypeEmail, types.GuardrailSensitiveInformationPolicyActionAnonymized},
	}}
	wholeBody := func(pp *AWSBedrockGuardrailPolicyParams) { pp.JsonPath = "" }

	for label, tc := range map[string]struct{ body, want string }{
		"guardrail masks nothing": {
			body: `{"msg": "Hi NAME_0000"}`,
			want: `{"msg": "Hi Jane O\"Brien\\ Jr"}`,
		},
		"guardrail masks another value": {
			body: `{"msg": "Hi NAME_0000, write to ` + newEmail + `"}`,
			want: `{"msg": "Hi Jane O\"Brien\\ Jr, write to {EMAIL}"}`,
		},
	} {
		t.Run(label, func(t *testing.T) {
			metadata := map[string]interface{}{}
			upstream := upstreamBody(t, sendRequest(requestPolicy(client, RequestDefaultJSONPath), metadata,
				`{"messages":[{"role":"user","content":"I am Jane O\"Brien\\ Jr."}]}`))
			if !strings.Contains(upstream, "I am NAME_0000.") {
				t.Fatalf("expected the name masked upstream, got %s", upstream)
			}
			got := clientBody(t, sendResponse(noRestoreResponsePolicy(client, wholeBody), metadata, tc.body))
			if !json.Valid([]byte(got)) {
				t.Fatalf("expected valid JSON, got %s", got)
			}
			if got != tc.want {
				t.Fatalf("expected %s, got %s", tc.want, got)
			}
		})
	}
}

// Values put back into the assessed text, with nothing for the guardrail to
// mask, keep the upstream's own layout: key order and whitespace.
func TestRestorePIIFalse_UnchangedResponseKeepsItsLayout(t *testing.T) {
	client := &findingsClient{} // passes the response as it is
	metadata := map[string]interface{}{}
	maskClientRequest(t, emailPhoneAndIPGuardrail(), metadata)

	body := `{"z": 1, "choices": [ {"index": 0, "message": {"role": "assistant", "content": "You said EMAIL_0000."}} ]}`
	got := clientBody(t, sendResponse(noRestoreResponsePolicy(client, nil), metadata, body))
	if want := strings.Replace(body, "EMAIL_0000", clientEmail, 1); got != want {
		t.Fatalf("expected the upstream's bytes with the value restored\nwant %s\n got %s", want, got)
	}
}

// A value put back is never rewritten by a later placeholder's replacement,
// even when the value holds that placeholder's text.
func TestRestorePIIInResponse_ReplacesInOnePass(t *testing.T) {
	p := &AWSBedrockGuardrailPolicy{}
	masked := map[string]string{
		"see EMAIL_0001": "NAME_0000",
		"a@example.com":  "EMAIL_0001",
	}
	if got, want := p.restorePIIInResponse("NAME_0000 / EMAIL_0001", masked), "see EMAIL_0001 / a@example.com"; got != want {
		t.Fatalf("expected %q, got %q", want, got)
	}
	if got, want := maskPlaceholders("NAME_0000 / EMAIL_0001", masked), "{NAME} / {EMAIL}"; got != want {
		t.Fatalf("expected %q, got %q", want, got)
	}
}
