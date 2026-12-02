/*
 * Copyright (c) 2026, WSO2 LLC. (https://www.wso2.com).
 *
 * WSO2 LLC. licenses this file to you under the Apache License,
 * Version 2.0 (the "License"); you may not use this file except
 * in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing,
 * software distributed under the License is distributed on an
 * "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
 * KIND, either express or implied.  See the License for the
 * specific language governing permissions and limitations
 * under the License.
 */

package modelallowlist

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"strings"
	"sync"
	"testing"

	policy "github.com/wso2/api-platform/sdk/core/policy/v1alpha2"
)

// ─── helpers ──────────────────────────────────────────────────────────────────

func mustPolicy(t *testing.T, params map[string]any) *Policy {
	t.Helper()
	p, err := GetPolicy(policy.PolicyMetadata{RouteName: "test-route"}, params)
	if err != nil {
		t.Fatalf("GetPolicy: %v", err)
	}
	return p.(*Policy)
}

// customerPolicy is the configuration from the design: two allowed models and a
// fallback, with the given onNotAllowed.
func customerPolicy(t *testing.T, onNotAllowed string) *Policy {
	t.Helper()
	return mustPolicy(t, map[string]any{
		"allowedModels": []any{"anthropic.claude-3-5-sonnet-20240620-v1:0", "amazon.nova-lite-v1:0"},
		"fallbackModel": "amazon.nova-micro-v1:0",
		"onNotAllowed":  onNotAllowed,
	})
}

func request(body string, headers map[string][]string) *policy.RequestContext {
	return &policy.RequestContext{
		SharedContext: &policy.SharedContext{Metadata: map[string]interface{}{}, OperationPath: "/chat/completions"},
		Headers:       policy.NewHeaders(headers),
		Body:          &policy.Body{Content: []byte(body), Present: true, EndOfStream: true},
		Method:        "POST",
		Path:          "/chat/completions",
	}
}

func run(p *Policy, req *policy.RequestContext) policy.RequestAction {
	return p.OnRequestBody(context.Background(), req, nil)
}

// passThrough asserts the request goes upstream with its body untouched.
func passThrough(t *testing.T, action policy.RequestAction) policy.UpstreamRequestModifications {
	t.Helper()
	mods, ok := action.(policy.UpstreamRequestModifications)
	if !ok {
		t.Fatalf("expected the request to be forwarded, got %T: %+v", action, action)
	}
	if mods.Body != nil {
		t.Fatalf("expected the body to be untouched, got %q", mods.Body)
	}
	return mods
}

// rewritten asserts the request goes upstream with a new body, and returns it.
func rewritten(t *testing.T, action policy.RequestAction) []byte {
	t.Helper()
	mods, ok := action.(policy.UpstreamRequestModifications)
	if !ok {
		t.Fatalf("expected the request to be forwarded, got %T: %+v", action, action)
	}
	if mods.Body == nil {
		t.Fatal("expected the body to be rewritten")
	}
	return mods.Body
}

// immediate asserts a rejection with the given status, body and fault.
func immediate(t *testing.T, action policy.RequestAction, status int, body []byte, code, faultType string) policy.ImmediateResponse {
	t.Helper()
	resp, ok := action.(policy.ImmediateResponse)
	if !ok {
		t.Fatalf("expected an immediate response, got %T: %+v", action, action)
	}
	if resp.StatusCode != status {
		t.Fatalf("status = %d, want %d", resp.StatusCode, status)
	}
	if !bytes.Equal(resp.Body, body) {
		t.Fatalf("body = %s, want %s", resp.Body, body)
	}
	if resp.Headers["content-type"] != "application/json" {
		t.Fatalf("content-type = %q", resp.Headers["content-type"])
	}
	if !resp.IsFault || resp.Fault == nil {
		t.Fatal("a rejection must be declared as a fault")
	}
	if resp.Fault.Code != code || resp.Fault.Type != faultType || resp.Fault.Direction != policy.DirectionRequest {
		t.Fatalf("fault = %+v, want code %s type %s direction request", resp.Fault, code, faultType)
	}
	if resp.Fault.Message == "" || resp.Fault.Policy != "" {
		t.Fatalf("fault message must be set and policy left empty: %+v", resp.Fault)
	}
	return resp
}

func rejected404(t *testing.T, action policy.RequestAction) policy.ImmediateResponse {
	t.Helper()
	return immediate(t, action, 404, bodyModelNotFound, policy.FaultCodeAuthForbidden, policy.FaultTypeAuthorization)
}

func invalid400(t *testing.T, action policy.RequestAction) policy.ImmediateResponse {
	t.Helper()
	return immediate(t, action, 400, bodyInvalidModel, policy.FaultCodeInvalidRequestBody, policy.FaultTypeValidation)
}

// transformerModel reads the model the way every openai-to-* transformer does.
func transformerModel(t *testing.T, body []byte) any {
	t.Helper()
	var payload map[string]interface{}
	if err := json.Unmarshal(body, &payload); err != nil {
		t.Fatalf("the forwarded body is not valid JSON: %v (%s)", err, body)
	}
	return payload["model"]
}

// ─── configuration ────────────────────────────────────────────────────────────

func TestGetPolicy_ValidConfigurations(t *testing.T) {
	p := mustPolicy(t, map[string]any{"allowedModels": []any{"gpt-4o"}})
	if p.onNotAllowed != onNotAllowedReject || p.fallback != "" {
		t.Fatalf("defaults: onNotAllowed=%q fallback=%q", p.onNotAllowed, p.fallback)
	}
	if _, ok := p.allowed["gpt-4o"]; !ok {
		t.Fatal("gpt-4o should be allowed")
	}

	p = customerPolicy(t, "fallback")
	if p.onNotAllowed != onNotAllowedFallback || p.fallback != "amazon.nova-micro-v1:0" || len(p.allowed) != 2 {
		t.Fatalf("unexpected policy: %+v", p)
	}

	// Keys the gateway merges in from the provider template are ignored.
	mustPolicy(t, map[string]any{
		"allowedModels": []any{"gpt-4o"},
		"requestModel":  map[string]any{"location": "pathParam", "identifier": "model/([^/]+)/"},
		"promptTokens":  map[string]any{"location": "payload", "identifier": "$.usage.prompt_tokens"},
	})

	// The same rules as the policy definition: maxLength counts characters, and only
	// ASCII whitespace counts at the ends (JSON Schema's \S), so the gateway never
	// accepts a name at deploy time that the policy then refuses.
	mustPolicy(t, map[string]any{"allowedModels": []any{strings.Repeat("é", maxModelLength)}})
	mustPolicy(t, map[string]any{"allowedModels": []any{"\u00a0gpt-4o"}})

	// An explicit null is the same as leaving a setting out.
	p = mustPolicy(t, map[string]any{"allowedModels": []any{"gpt-4o"}, "fallbackModel": nil, "onNotAllowed": nil})
	if p.onNotAllowed != onNotAllowedReject || p.fallback != "" {
		t.Fatalf("null settings: %+v", p)
	}
}

func TestGetPolicy_InvalidConfigurations(t *testing.T) {
	tooMany := make([]any, maxModels+1)
	for i := range tooMany {
		tooMany[i] = "m" + strings.Repeat("x", i)
	}
	cases := map[string]map[string]any{
		"missing allowedModels":          {},
		"null allowedModels":             {"allowedModels": nil},
		"allowedModels not an array":     {"allowedModels": "gpt-4o"},
		"string array of wrong type":     {"allowedModels": []string{"gpt-4o"}},
		"empty allowedModels":            {"allowedModels": []any{}},
		"too many models":                {"allowedModels": tooMany},
		"non-string model":               {"allowedModels": []any{"gpt-4o", 42}},
		"empty model":                    {"allowedModels": []any{""}},
		"leading space":                  {"allowedModels": []any{" gpt-4o"}},
		"trailing space":                 {"allowedModels": []any{"gpt-4o "}},
		"duplicate model":                {"allowedModels": []any{"gpt-4o", "gpt-4o"}},
		"model too long":                 {"allowedModels": []any{strings.Repeat("a", maxModelLength+1)}},
		"model not UTF-8":                {"allowedModels": []any{"gpt-\xff"}},
		"leading tab":                    {"allowedModels": []any{"\tgpt-4o"}},
		"line break inside":              {"allowedModels": []any{"gpt\n4o"}},
		"too many characters":            {"allowedModels": []any{strings.Repeat("é", maxModelLength+1)}},
		"fallback not a string":          {"allowedModels": []any{"gpt-4o"}, "fallbackModel": 1},
		"fallback empty":                 {"allowedModels": []any{"gpt-4o"}, "fallbackModel": ""},
		"fallback with spaces":           {"allowedModels": []any{"gpt-4o"}, "fallbackModel": "gpt-4o "},
		"unknown onNotAllowed":           {"allowedModels": []any{"gpt-4o"}, "onNotAllowed": "allow"},
		"onNotAllowed not a string":      {"allowedModels": []any{"gpt-4o"}, "onNotAllowed": true},
		"fallback without fallbackModel": {"allowedModels": []any{"gpt-4o"}, "onNotAllowed": "fallback"},
	}
	for name, params := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := GetPolicy(policy.PolicyMetadata{}, params); err == nil {
				t.Fatal("expected a configuration error")
			}
		})
	}
}

func TestMode_BuffersOnlyTheRequestBody(t *testing.T) {
	mode := customerPolicy(t, "reject").Mode()
	want := policy.ProcessingMode{
		RequestHeaderMode:  policy.HeaderModeSkip,
		RequestBodyMode:    policy.BodyModeBuffer,
		ResponseHeaderMode: policy.HeaderModeSkip,
		ResponseBodyMode:   policy.BodyModeSkip,
	}
	if mode != want {
		t.Fatalf("mode = %+v, want %+v", mode, want)
	}
}

// ─── the decision table (design section 6) ────────────────────────────────────

// Row 1: a listed model, or the fallback model, is forwarded byte for byte.
func TestRequest_AllowedModelIsForwardedUnchanged(t *testing.T) {
	for _, mode := range []string{"reject", "fallback"} {
		p := customerPolicy(t, mode)
		for _, model := range []string{"amazon.nova-lite-v1:0", "anthropic.claude-3-5-sonnet-20240620-v1:0", "amazon.nova-micro-v1:0"} {
			req := request(`{"model":"`+model+`","messages":[{"role":"user","content":"keep  these   bytes"}],"temperature":0.70}`, nil)
			mods := passThrough(t, run(p, req))
			if mods.AnalyticsMetadata[analyticsDecision] != decisionAllowed {
				t.Fatalf("analytics = %+v", mods.AnalyticsMetadata)
			}
			if req.Metadata[MetadataDecision] != decisionAllowed || req.Metadata[MetadataEffectiveModel] != model {
				t.Fatalf("metadata = %+v", req.Metadata)
			}
		}
	}
}

// Row 2: no model, with a fallback: the fallback model is added or filled in.
func TestRequest_NoModelUsesTheFallback(t *testing.T) {
	p := customerPolicy(t, "reject")
	cases := map[string]struct{ in, want string }{
		"key missing":          {`{"messages":[{"role":"user","content":"Hi"}]}`, `{"model":"amazon.nova-micro-v1:0","messages":[{"role":"user","content":"Hi"}]}`},
		"null":                 {`{"model":null,"stream":true}`, `{"model":"amazon.nova-micro-v1:0","stream":true}`},
		"empty string":         {`{"stream":true,"model":""}`, `{"stream":true,"model":"amazon.nova-micro-v1:0"}`},
		"spaces kept":          {"{ \"model\" :  null ,\n \"n\": 1.50 }", "{ \"model\" :  \"amazon.nova-micro-v1:0\" ,\n \"n\": 1.50 }"},
		"empty object":         {`{}`, `{"model":"amazon.nova-micro-v1:0"}`},
		"empty object, spaces": {" { } ", ` {"model":"amazon.nova-micro-v1:0" } `},
		"leading whitespace":   {"\n {\"a\":1}", "\n {\"model\":\"amazon.nova-micro-v1:0\",\"a\":1}"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			req := request(c.in, nil)
			out := rewritten(t, run(p, req))
			if string(out) != c.want {
				t.Fatalf("body = %q, want %q", out, c.want)
			}
			if got := transformerModel(t, out); got != "amazon.nova-micro-v1:0" {
				t.Fatalf("a transformer would read %v", got)
			}
			if req.Metadata[MetadataDecision] != decisionNoModelFallback {
				t.Fatalf("metadata = %+v", req.Metadata)
			}
		})
	}
}

// Row 3: no model and no fallback.
func TestRequest_NoModelWithoutFallbackIsRejected(t *testing.T) {
	p := mustPolicy(t, map[string]any{"allowedModels": []any{"gpt-4o"}})
	for _, body := range []string{`{"messages":[]}`, `{"model":null}`, `{"model":""}`, `{}`} {
		invalid400(t, run(p, request(body, nil)))
	}
}

// Row 4: a model that is not listed is rejected, and the reply names no model.
func TestRequest_NotAllowedIsRejected(t *testing.T) {
	p := customerPolicy(t, "reject")
	for _, model := range []string{"meta.llama3-70b-instruct-v1:0", "AMAZON.NOVA-LITE-V1:0", " amazon.nova-lite-v1:0", "amazon.nova-lite-v1:0 ", "amazon.nova-lite"} {
		req := request(`{"model":"`+model+`","messages":[]}`, nil)
		resp := rejected404(t, run(p, req))
		for _, name := range []string{"llama", "nova", "claude", "micro"} {
			if bytes.Contains(bytes.ToLower(resp.Body), []byte(name)) {
				t.Fatalf("the reply names a model: %s", resp.Body)
			}
		}
		if req.Metadata[MetadataDecision] != decisionRejected || req.Metadata[MetadataRequestedModel] != model {
			t.Fatalf("metadata = %+v", req.Metadata)
		}
	}
	// With no fallback set, reject is the default.
	rejected404(t, run(mustPolicy(t, map[string]any{"allowedModels": []any{"gpt-4o"}}), request(`{"model":"gpt-4"}`, nil)))
}

// Row 5: a model that is not listed is replaced with the fallback; nothing else changes.
func TestRequest_NotAllowedUsesTheFallback(t *testing.T) {
	p := customerPolicy(t, "fallback")
	in := `{"messages":[{"role":"user","content":"keep  these   bytes \u00e9 <b>"}],"model" : "meta.llama3-70b-instruct-v1:0","temperature":0.70,"max_tokens":12345678901234567890}`
	want := `{"messages":[{"role":"user","content":"keep  these   bytes \u00e9 <b>"}],"model" : "amazon.nova-micro-v1:0","temperature":0.70,"max_tokens":12345678901234567890}`
	req := request(in, nil)
	out := rewritten(t, run(p, req))
	if string(out) != want {
		t.Fatalf("body = %s\nwant   %s", out, want)
	}
	if req.Metadata[MetadataDecision] != decisionFallback ||
		req.Metadata[MetadataRequestedModel] != "meta.llama3-70b-instruct-v1:0" ||
		req.Metadata[MetadataEffectiveModel] != "amazon.nova-micro-v1:0" {
		t.Fatalf("metadata = %+v", req.Metadata)
	}
}

// The fallback model is written as JSON text, without HTML escaping.
func TestRequest_FallbackIsEncodedAsJSON(t *testing.T) {
	p := mustPolicy(t, map[string]any{
		"allowedModels": []any{"a"},
		"fallbackModel": `we"ird\model<&>é`,
		"onNotAllowed":  "fallback",
	})
	out := rewritten(t, run(p, request(`{"model":"b"}`, nil)))
	if string(out) != `{"model":"we\"ird\\model<&>é"}` {
		t.Fatalf("body = %s", out)
	}
	if got := transformerModel(t, out); got != `we"ird\model<&>é` {
		t.Fatalf("a transformer would read %v", got)
	}
}

// Row 6: a request without a body passes unchanged.
func TestRequest_NoBodyPasses(t *testing.T) {
	p := customerPolicy(t, "reject")
	for name, req := range map[string]*policy.RequestContext{
		"nil context":   nil,
		"nil body":      {SharedContext: &policy.SharedContext{}},
		"absent body":   {Body: &policy.Body{Present: false}},
		"empty content": {Body: &policy.Body{Present: true, Content: []byte{}}},
	} {
		t.Run(name, func(t *testing.T) {
			mods := passThrough(t, run(p, req))
			if mods.AnalyticsMetadata != nil {
				t.Fatalf("no decision should be recorded: %+v", mods.AnalyticsMetadata)
			}
		})
	}
}

// Row 7: a body that two parsers could read differently is rejected, in every mode.
func TestRequest_UnreadableBodiesAreRejected(t *testing.T) {
	bodies := map[string]string{
		"not JSON":                 `model=gpt-4o`,
		"truncated JSON":           `{"model":"amazon.nova-lite-v1:0"`,
		"array":                    `[{"model":"amazon.nova-lite-v1:0"}]`,
		"string":                   `"amazon.nova-lite-v1:0"`,
		"number":                   `42`,
		"null body":                `null`,
		"whitespace only":          `   `,
		"byte order mark":          "\xef\xbb\xbf{\"model\":\"amazon.nova-lite-v1:0\"}",
		"two objects":              `{"model":"amazon.nova-lite-v1:0"}{"model":"meta.llama3"}`,
		"trailing data":            `{"model":"amazon.nova-lite-v1:0"} x`,
		"model twice":              `{"model":"amazon.nova-lite-v1:0","model":"meta.llama3"}`,
		"model twice, escaped":     `{"model":"amazon.nova-lite-v1:0","mod\u0065l":"meta.llama3"}`,
		"other case only":          `{"Model":"meta.llama3"}`,
		"other case next to model": `{"model":"amazon.nova-lite-v1:0","MODEL":"meta.llama3"}`,
		"number model":             `{"model":42}`,
		"boolean model":            `{"model":true}`,
		"object model":             `{"model":{"id":"amazon.nova-lite-v1:0"}}`,
		"array model":              `{"model":["amazon.nova-lite-v1:0"]}`,
		"invalid JSON after model": `{"model":"amazon.nova-lite-v1:0",}`,
		"multipart":                "--x\r\nContent-Disposition: form-data; name=\"model\"\r\n\r\nmeta.llama3\r\n--x--\r\n",
	}
	for _, mode := range []string{"reject", "fallback"} {
		p := customerPolicy(t, mode)
		for name, body := range bodies {
			t.Run(mode+"/"+name, func(t *testing.T) {
				req := request(body, nil)
				invalid400(t, run(p, req))
				if req.Metadata[MetadataDecision] != decisionInvalid {
					t.Fatalf("metadata = %+v", req.Metadata)
				}
			})
		}
	}
}

// A compressed body is rejected even when it would be allowed in plain form;
// identity is not compression.
func TestRequest_CompressedBytes(t *testing.T) {
	p := customerPolicy(t, "fallback")
	body := `{"model":"amazon.nova-lite-v1:0"}`

	// The gateway decompresses a request body before body policies run, so a gzip
	// request reaches the policy as plain JSON and is checked like any other.
	passThrough(t, run(p, request(body, map[string][]string{"content-encoding": {"gzip"}})))

	// Bytes that are still compressed (a coding the gateway could not decode) are not
	// JSON, so they are rejected, never forwarded unchecked.
	var gz bytes.Buffer
	w := gzip.NewWriter(&gz)
	if _, err := w.Write([]byte(body)); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	invalid400(t, run(p, request(gz.String(), map[string][]string{"content-encoding": {"gzip"}})))
}

// JSON must be UTF-8; a decoder that replaces or drops invalid bytes could read a key
// or a model differently, so invalid UTF-8 anywhere in the body is rejected.
func TestRequest_InvalidUTF8IsRejected(t *testing.T) {
	p := customerPolicy(t, "fallback")
	for _, body := range []string{
		"{\"model\":\"amazon.nova-lite-v1:0\",\"mod\xffel\":\"meta.llama3\"}",
		"{\"model\":\"amazon.nova-lite-v1:0\xff\"}",
		"{\"model\":\"amazon.nova-lite-v1:0\",\"messages\":[{\"content\":\"\xc3\"}]}",
	} {
		invalid400(t, run(p, request(body, nil)))
	}
}

// Listed after a transformer, the policy would see the provider's format instead of
// the client's model, so it fails closed with a configuration error.
func TestRequest_AfterATransformerFailsClosed(t *testing.T) {
	p := customerPolicy(t, "fallback")
	for _, key := range []string{"openai_to_bedrock_effective_model", "openai_to_anthropic_effective_model", "openai_to_gemini_effective_model", "openai_to_mistral_effective_model"} {
		req := request(`{"messages":[{"role":"user","content":[{"text":"Hi"}]}]}`, nil)
		req.Metadata[key] = "meta.llama3"
		resp := immediate(t, run(p, req), 500, bodyMisconfigured, policy.FaultCodeMediationFailed, policy.FaultTypeMediation)
		if !strings.Contains(resp.Fault.Description, key) {
			t.Fatalf("description should name %s: %q", key, resp.Fault.Description)
		}
		if req.Metadata[MetadataDecision] != decisionMisconfigured {
			t.Fatalf("metadata = %+v", req.Metadata)
		}
	}
	// Other metadata does not trip the check.
	req := request(`{"model":"amazon.nova-lite-v1:0"}`, nil)
	req.Metadata["selected_provider"] = "bedrock"
	req.Metadata["openai_to_bedrock_other"] = "x"
	passThrough(t, run(p, req))
}

// Each response gets its own copy of the error body.
func TestRequest_ErrorBodiesAreCopies(t *testing.T) {
	p := customerPolicy(t, "reject")
	first := rejected404(t, run(p, request(`{"model":"x"}`, nil)))
	first.Body[0] = 'X'
	rejected404(t, run(p, request(`{"model":"x"}`, nil)))
	second := invalid400(t, run(p, request(`[]`, nil)))
	second.Body[0] = 'X'
	invalid400(t, run(p, request(`[]`, nil)))
}

// The model key is matched after JSON unescaping, as the transformers do.
func TestRequest_EscapedModelKeyIsTheModel(t *testing.T) {
	p := customerPolicy(t, "reject")
	passThrough(t, run(p, request(`{"mod\u0065l":"amazon.nova-lite-v1:0"}`, nil)))
	rejected404(t, run(p, request(`{"mod\u0065l":"meta.llama3"}`, nil)))
}

// Nested "model" fields are not the request's model.
func TestRequest_NestedModelIsIgnored(t *testing.T) {
	p := customerPolicy(t, "reject")
	passThrough(t, run(p, request(`{"model":"amazon.nova-lite-v1:0","metadata":{"model":"meta.llama3","Model":"x"}}`, nil)))
}

// ─── the checked model is the sent model ──────────────────────────────────────

// For every body the policy forwards, a transformer reads exactly the model the
// policy allowed or wrote.
func TestForwardedModelMatchesTheCheckedModel(t *testing.T) {
	p := customerPolicy(t, "fallback")
	allowed := map[string]bool{"anthropic.claude-3-5-sonnet-20240620-v1:0": true, "amazon.nova-lite-v1:0": true, "amazon.nova-micro-v1:0": true}
	bodies := []string{
		`{"model":"amazon.nova-lite-v1:0"}`,
		`{"model":"meta.llama3"}`,
		`{"messages":[]}`,
		`{"model":null}`,
		`{"model":"","n":1}`,
		`{"a":{"model":"x"},"model":"anthropic.claude-3-5-sonnet-20240620-v1:0"}`,
		`{"mod\u0065l":"meta.llama3"}`,
		` { "model" : "amazon.nova-lite-v1:0" } `,
	}
	for _, body := range bodies {
		action := run(p, request(body, nil))
		mods, ok := action.(policy.UpstreamRequestModifications)
		if !ok {
			t.Fatalf("%s: expected the request to be forwarded, got %T", body, action)
		}
		forwarded := []byte(body)
		if mods.Body != nil {
			forwarded = mods.Body
		}
		model, _ := transformerModel(t, forwarded).(string)
		if !allowed[model] {
			t.Fatalf("%s: a transformer would send %q", body, model)
		}
	}
}

// FuzzReadModel checks the reader against encoding/json, which the transformers use:
// whenever the policy accepts a body, a transformer reads the same model from it, and
// a body the transformers cannot parse is never accepted.
func FuzzReadModel(f *testing.F) {
	for _, seed := range []string{
		`{"model":"a"}`, `{"model":null}`, `{}`, `{"model":"a","model":"b"}`, `{"Model":"a"}`,
		`{"mod\u0065l":"a"}`, `[1]`, `{"model":"a"} x`, `{"a":{"model":"b"}}`, `{"model":1}`,
		"{\"model\":\"\\ud800\"}", "{\"model\":\"a\xff\"}",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, body string) {
		found, err := readModel([]byte(body))
		if err != nil {
			return
		}
		var payload map[string]interface{}
		if err := json.Unmarshal([]byte(body), &payload); err != nil {
			t.Fatalf("accepted a body encoding/json rejects: %q (%v)", body, err)
		}
		got, _ := payload["model"].(string)
		if found.present && got != found.model {
			t.Fatalf("policy read %q, encoding/json reads %q, body %q", found.model, got, body)
		}
		if !found.present && got != "" {
			t.Fatalf("policy saw no model, encoding/json reads %q, body %q", got, body)
		}
	})
}

// ─── analytics, logs and concurrency ──────────────────────────────────────────

func TestAnalyticsBoundsTheRequestedModel(t *testing.T) {
	p := customerPolicy(t, "reject")
	long := strings.Repeat("x", 500)
	resp := rejected404(t, run(p, request(`{"model":"`+long+`"}`, nil)))
	got := resp.AnalyticsMetadata[analyticsRequestedModel].(string)
	if !strings.HasSuffix(got, "...(truncated)") || len(got) > maxLoggedModelLength+len("...(truncated)") {
		t.Fatalf("requested model in analytics = %q", got)
	}
	req := request(`{"model":"`+long+`"}`, nil)
	run(p, req)
	if req.Metadata[MetadataRequestedModel] != got {
		t.Fatalf("requested model in metadata = %q, want the bounded %q", req.Metadata[MetadataRequestedModel], got)
	}
	if bound("short") != "short" {
		t.Fatal("a short model must not be cut")
	}
	// A cut never splits a multi-byte character.
	if s := bound(strings.Repeat("é", 100)); !strings.HasSuffix(s, "...(truncated)") || strings.ContainsRune(s, '\uFFFD') {
		t.Fatalf("bound = %q", s)
	}
}

func TestRequest_NilSharedContextIsSafe(t *testing.T) {
	p := customerPolicy(t, "fallback")
	req := &policy.RequestContext{Body: &policy.Body{Present: true, Content: []byte(`{"model":"meta.llama3"}`)}}
	if out := rewritten(t, run(p, req)); string(out) != `{"model":"amazon.nova-micro-v1:0"}` {
		t.Fatalf("body = %s", out)
	}
}

func TestRequest_ConcurrentRequestsShareNoState(t *testing.T) {
	p := customerPolicy(t, "fallback")
	var wg sync.WaitGroup
	errs := make(chan string, 400)
	for i := 0; i < 200; i++ {
		wg.Add(2)
		go func() {
			defer wg.Done()
			if _, ok := run(p, request(`{"model":"amazon.nova-lite-v1:0"}`, nil)).(policy.UpstreamRequestModifications); !ok {
				errs <- "allowed request was not forwarded"
			}
		}()
		go func() {
			defer wg.Done()
			mods, ok := run(p, request(`{"model":"meta.llama3"}`, nil)).(policy.UpstreamRequestModifications)
			if !ok || string(mods.Body) != `{"model":"amazon.nova-micro-v1:0"}` {
				errs <- "fallback request was not rewritten"
			}
		}()
	}
	wg.Wait()
	close(errs)
	for e := range errs {
		t.Fatal(e)
	}
}

// FuzzForwardedModelIsAllowed is the customer requirement as a property: whatever the
// body, a request the policy forwards names only an allowed model when read the way
// every openai-to-* transformer reads it. Anything else is rejected.
func FuzzForwardedModelIsAllowed(f *testing.F) {
	for _, seed := range []string{
		`{"model":"amazon.nova-lite-v1:0"}`, `{"model":"meta.llama3"}`, `{}`, `{"model":null}`,
		`{"model":"a","model":"b"}`, `{"Model":"meta.llama3"}`, `{"model":"meta.llama3"}`,
		` {"messages":[{"model":"x"}]} `, `[]`, `{"model":"amazon.nova-lite-v1:0"} {}`,
	} {
		f.Add(seed)
	}
	allowed := map[string]bool{"anthropic.claude-3-5-sonnet-20240620-v1:0": true, "amazon.nova-lite-v1:0": true, "amazon.nova-micro-v1:0": true}
	p := customerPolicy(&testing.T{}, "fallback")
	f.Fuzz(func(t *testing.T, body string) {
		if body == "" {
			return
		}
		mods, ok := run(p, request(body, nil)).(policy.UpstreamRequestModifications)
		if !ok {
			return
		}
		forwarded := []byte(body)
		if mods.Body != nil {
			forwarded = mods.Body
		}
		var payload map[string]interface{}
		if err := json.Unmarshal(forwarded, &payload); err != nil {
			t.Fatalf("forwarded a body a transformer cannot parse: %q", forwarded)
		}
		model, _ := payload["model"].(string)
		if !allowed[model] {
			t.Fatalf("forwarded model %q (body %q)", model, forwarded)
		}
	})
}
