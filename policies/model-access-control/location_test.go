/*
 * Copyright (c) 2026, Choreo Labs LLC. (https://choreolabs.com).
 *
 * Choreo Labs licenses this file to you under the Apache License,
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

package modelaccesscontrol

import (
	"fmt"
	"net/url"
	"testing"

	policy "github.com/wso2/api-platform/sdk/core/policy/v1alpha2"
)

const (
	novaLite  = "amazon.nova-lite-v1:0"
	novaMicro = "amazon.nova-micro-v1:0"
	claudeV2  = "anthropic.claude-v2"
	novaARN   = "arn:aws:bedrock:us-east-1:111122223333:inference-profile/us.amazon.nova-micro-v1:0"
)

func bedrockPolicy(t *testing.T, fallback string) *Policy {
	params := allowList(novaLite, novaMicro, novaARN)
	if fallback != "" {
		params["fallback"] = map[string]any{"model": fallback}
	}
	return mustPolicy(t, params)
}

// bedrock is a request after openai-to-bedrock-transformer: the path has no API
// context and the body has no top-level model.
func bedrock(model, body string) req {
	return req{provider: "bedrock", path: "/model/" + url.PathEscape(model) + "/converse", body: body}
}

const converseBody = `{"messages":[{"role":"user","content":[{"text":"hi"}]}],"inferenceConfig":{"maxTokens":5}}`

func pathOf(t *testing.T, mods policy.UpstreamRequestModifications) string {
	t.Helper()
	if mods.Path == nil {
		t.Fatalf("mods = %+v, want a path rewrite", mods)
	}
	return *mods.Path
}

// Test plan T1, P4, C1 to C3, C11.
func TestBedrock_PathModel(t *testing.T) {
	p := bedrockPolicy(t, "")
	unchanged(t, run(p, bedrock(novaLite, converseBody).context()))
	unchanged(t, run(p, bedrock(novaARN, converseBody).context()))
	resp := rejected(t, run(p, bedrock(claudeV2, converseBody).context()), 404)
	if resp.Fault.Code != policy.FaultCodeAuthForbidden || resp.Fault.Type != policy.FaultTypeAuthorization {
		t.Errorf("fault = %+v", resp.Fault)
	}
	// Native calls keep the API context; the policy reads past it.
	native := req{provider: "bedrock", path: "/ctx/model/" + novaLite + "/converse-stream", body: converseBody}
	unchanged(t, run(p, native.context()))
	// The model is read percent-decoded, as Bedrock reads it: %61 is "a".
	unchanged(t, run(p, req{provider: "bedrock", path: "/model/%61mazon.nova-lite-v1:0/converse", body: converseBody}.context()))
	rejected(t, run(p, req{provider: "bedrock", path: "/model/%61nthropic.claude-v2/converse", body: converseBody}.context()), 404)

	fb := bedrockPolicy(t, novaMicro)
	for path, want := range map[string]string{
		"/model/%61nthropic.claude-v2/converse":             "/model/" + novaMicro + "/converse",
		"/model/" + claudeV2 + "/converse":                  "/model/" + novaMicro + "/converse",
		"/model/" + claudeV2 + "/converse-stream":           "/model/" + novaMicro + "/converse-stream",
		"/ctx/model/" + claudeV2 + "/invoke?x=1":            "/ctx/model/" + novaMicro + "/invoke?x=1",
		"/model/" + url.PathEscape("arn:x/y") + "/converse": "/model/" + novaMicro + "/converse",
	} {
		mods := forwarded(t, run(fb, req{provider: "bedrock", path: path, body: converseBody}.context()))
		if got := pathOf(t, mods); got != want {
			t.Errorf("%s -> %s, want %s", path, got, want)
		}
		if mods.Body != nil {
			t.Errorf("%s: body changed though it has no model", path)
		}
	}
	// An ARN target is path-escaped.
	arn := mustPolicy(t, with(allowList(novaARN), "fallback", map[string]any{"model": novaARN}))
	mods := forwarded(t, run(arn, bedrock(claudeV2, converseBody).context()))
	if got := pathOf(t, mods); got != "/model/"+url.PathEscape(novaARN)+"/converse" {
		t.Errorf("ARN path = %s", got)
	}
}

// The model in the path is checked as the provider reads it (#435 G1 to G8).
func TestBedrock_PathEdgeCases(t *testing.T) {
	p := mustPolicy(t, with(allowList(novaLite), "onMissingModel", "skip"))
	for _, path := range []string{
		"/model/./" + novaLite + "/converse",
		"/model/" + novaLite + "/../" + claudeV2 + "/converse",
		"/model/" + novaLite + ";x=1/converse",
		"/model/" + novaLite + "/model/" + claudeV2 + "/converse",
		"/model/%zz/converse",
		"/model%2F" + claudeV2 + "/model/" + novaLite + "/converse",
		// The path names a model the template's expression cannot read.
		"/model/" + novaLite + "_x/converse",
		"/Model/" + novaLite + "/converse",
	} {
		resp := rejectedAt(t, run(p, req{provider: "bedrock", path: path, body: converseBody}.context()), locationPath)
		if resp.Fault.Code != policy.FaultCodeInvalidRequestURI {
			t.Errorf("%s: fault code = %s", path, resp.Fault.Code)
		}
	}
}

// Test plan P5, T2: the Gemini pattern must read the whole name.
func TestGemini_WholeName(t *testing.T) {
	p := mustPolicy(t, with(allowList("gemini-2.5-flash"), "fallback", map[string]any{"model": "gemini-2.5-flash"}))
	gemini := func(path string) req { return req{provider: "gemini", path: path, body: `{"contents":[]}`} }
	unchanged(t, run(p, gemini("/v1beta/models/gemini-2.5-flash:generateContent").context()))
	unchanged(t, run(p, gemini("/v1beta/models/gemini-2.5-flash:streamGenerateContent?alt=sse").context()))
	unchanged(t, run(p, gemini("/v1beta/models/gemini-2.5-flash").context()))
	rejectedAt(t, run(p, gemini("/v1beta/models/gemini-2.5-flash_x:generateContent").context()), locationPath)
	mods := forwarded(t, run(p, gemini("/v1beta/models/gemini-2.5-pro:streamGenerateContent?alt=sse").context()))
	if got := pathOf(t, mods); got != "/v1beta/models/gemini-2.5-flash:streamGenerateContent?alt=sse" {
		t.Errorf("path = %s", got)
	}
	// The lookbehind form of the 1.2.0 GA template is converted.
	store := newStore(t, map[string]map[string]any{"gemini": spec(loc("pathParam", `(?<=models/)[a-zA-Z0-9.\-]+`))})
	ga := mustPolicyWithStore(t, with(allowList("gemini-2.5-flash"), "fallback", map[string]any{"model": "gemini-2.5-flash"}), store)
	mods = forwarded(t, run(ga, gemini("/v1beta/models/gemini-2.5-pro:generateContent").context()))
	if got := pathOf(t, mods); got != "/v1beta/models/gemini-2.5-flash:generateContent" {
		t.Errorf("GA template path = %s", got)
	}
}

// Wrong order (design 4.5, test plan W1, W2, W6, W9, W10): the template says path, the
// path has no model, and the body has one. The transformer has not run yet.
func TestWrongOrder(t *testing.T) {
	for _, skip := range []string{"deny", "skip"} {
		p := mustPolicy(t, with(allowList(novaLite), "onMissingModel", skip))
		for _, body := range []string{`{"model":"` + novaLite + `"}`, `{"model":"other"}`} {
			ctx := req{provider: "bedrock", path: chatPath, body: body}.context()
			resp := rejected(t, run(p, ctx), 500)
			if resp.Fault.Code != policy.FaultCodeMediationFailed || string(resp.Body) != string(bodyConfigurationError) {
				t.Errorf("fault = %+v, body = %s", resp.Fault, resp.Body)
			}
			if ctx.Metadata[MetadataDecision] != decisionError {
				t.Errorf("decision = %v", ctx.Metadata[MetadataDecision])
			}
		}
		// No model anywhere: the ordinary missing-model rule.
		rejected(t, run(p, req{provider: "bedrock", path: chatPath, body: `{"messages":[]}`}.context()), 400)
	}
}

// Same model in the body (design 4.5, review 2 G1; test plan P4, C8, W7): a
// transformer that runs later builds the path from the body's model.
func TestPathAndBodyModel(t *testing.T) {
	p := bedrockPolicy(t, "")
	rejectedAt(t, run(p, bedrock(novaLite, `{"model":"`+claudeV2+`"}`).context()), locationPayload)
	unchanged(t, run(p, bedrock(novaLite, `{"model":" `+novaLite+` "}`).context()))
	for _, body := range []string{
		`{"model":"` + novaLite + `","model":"` + claudeV2 + `"}`,
		`{"model":"` + novaLite + `","Model":"` + claudeV2 + `"}`,
		`{"model":4}`, `{"model":"  "}`, `{"model":"` + novaLite + `"} x`,
	} {
		resp := rejected(t, run(p, bedrock(novaLite, body).context()), 400)
		if resp.Fault.Code != policy.FaultCodeInvalidRequestBody {
			t.Errorf("%s: fault code = %s", body, resp.Fault.Code)
		}
	}
	for _, body := range []string{`{"model":null}`, `{"model":""}`, converseBody} {
		unchanged(t, run(p, bedrock(novaLite, body).context()))
	}

	// A fallback rewrites both, so a later transformer sends the fallback.
	fb := bedrockPolicy(t, novaMicro)
	mods := forwarded(t, run(fb, bedrock(claudeV2, `{"model": "`+claudeV2+`", "x":1}`).context()))
	if pathOf(t, mods) != "/model/"+novaMicro+"/converse" || string(mods.Body) != `{"model": "`+novaMicro+`", "x":1}` {
		t.Errorf("mods: path %s body %s", *mods.Path, mods.Body)
	}
}

// Azure deployment paths, through the template's resource mapping (design 7.3; test
// plan P6, T5, W5, Z7).
func TestAzure_DeploymentPath(t *testing.T) {
	p := mustPolicy(t, with(allowList("gpt-4o", "fb"), "fallback", map[string]any{"model": "fb"}))
	azure := func(path, body string) req { return req{provider: "azure", path: path, body: body} }
	deployment := "/ctx/openai/deployments/%s/chat/completions?api-version=2024-10-21"
	at := func(d string) string { return fmt.Sprintf(deployment, d) }

	unchanged(t, run(p, azure(at("gpt-4o"), `{"messages":[]}`).context()))
	unchanged(t, run(p, azure(at("gpt-4o"), `{"model":"gpt-4o"}`).context()))
	rejected(t, run(p, azure(at("gpt-4o"), `{"model":"o1"}`).context()), 400)

	mods := forwarded(t, run(p, azure(at("o1"), `{"model":"o1","messages":[]}`).context()))
	if pathOf(t, mods) != at("fb") || string(mods.Body) != `{"model":"fb","messages":[]}` {
		t.Errorf("fallback: path %s body %s", *mods.Path, mods.Body)
	}
	mods = forwarded(t, run(p, azure(at("o1"), `{"messages":[]}`).context()))
	if pathOf(t, mods) != at("fb") || mods.Body != nil {
		t.Errorf("fallback without a body model: path %s body %s", *mods.Path, mods.Body)
	}
	// After openai-to-azure-openai-transformer (no API context), with outer spaces in
	// the body model, as the transformer trims them.
	unchanged(t, run(p, azure("/openai/deployments/gpt-4o/chat/completions?api-version=x", `{"model":" gpt-4o "}`).context()))
	// Paths outside the mapping read the body model.
	unchanged(t, run(p, azure("/ctx/openai/v1/chat/completions", `{"model":"gpt-4o"}`).context()))
	mods = forwarded(t, run(p, azure("/ctx/responses", `{"model":"o1"}`).context()))
	if string(mods.Body) != `{"model":"fb"}` {
		t.Errorf("responses body = %s", mods.Body)
	}
}

// Header and query locations, through a custom template (test plan L1 to L4).
func TestHeaderAndQueryLocations(t *testing.T) {
	p := mustPolicy(t, with(allowList("a", "fb"), "fallback", map[string]any{"model": "fb"}))
	custom := func(path string, headers map[string][]string, body string) req {
		return req{provider: "custom", path: path, headers: headers, body: body}
	}

	// Header location (the base requestModel).
	unchanged(t, run(p, custom("/ctx/v1/chat", map[string][]string{"x-model": {"a"}}, `{"x":1}`).context()))
	mods := forwarded(t, run(p, custom("/ctx/v1/chat", map[string][]string{"x-model": {"b"}}, `{"x":1}`).context()))
	if mods.HeadersToSet["x-model"] != "fb" || mods.Body != nil || mods.Path != nil {
		t.Errorf("header rewrite = %+v", mods)
	}
	for _, values := range [][]string{{"a", "b"}, {"a, b"}} {
		resp := rejectedAt(t, run(p, custom("/ctx/v1/chat", map[string][]string{"x-model": values}, "").context()), locationHeader)
		if resp.Fault.Code != policy.FaultCodeInvalidRequestHeader {
			t.Errorf("fault code = %s", resp.Fault.Code)
		}
	}
	rejectedAt(t, run(p, custom("/ctx/v1/chat", nil, `{"x":1}`).context()), locationHeader)
	// The body's model must match the header's (L3); a fallback rewrites both.
	rejectedAt(t, run(p, custom("/ctx/v1/chat", map[string][]string{"x-model": {"a"}}, `{"model":"b"}`).context()), locationHeader)
	mods = forwarded(t, run(p, custom("/ctx/v1/chat", map[string][]string{"x-model": {"b"}}, `{"model":"b"}`).context()))
	if mods.HeadersToSet["x-model"] != "fb" || string(mods.Body) != `{"model":"fb"}` {
		t.Errorf("header and body rewrite = %+v %s", mods, mods.Body)
	}

	// Query location, from the /v2/* resource mapping (also with a query string).
	unchanged(t, run(p, custom("/ctx/v2/chat?model=a&x=1", nil, "").context()))
	mods = forwarded(t, run(p, custom("/ctx/v2/chat?x=1&model=b%20c&y=2", nil, "").context()))
	if pathOf(t, mods) != "/ctx/v2/chat?x=1&model=fb&y=2" {
		t.Errorf("query rewrite = %s", *mods.Path)
	}
	// '+' is a space to some query parsers and a literal '+' to others.
	for _, query := range []string{"model=a&model=b", "model=a&MODEL=b", "model=a& model=b", "model=a&model[]=b", "x=1;model=b&model=a", "model=a;b", "model=a+b"} {
		resp := rejectedAt(t, run(p, custom("/ctx/v2/chat?"+query, nil, "").context()), locationQuery)
		if resp.Fault.Code != policy.FaultCodeInvalidRequestURI {
			t.Errorf("%s: fault code = %s", query, resp.Fault.Code)
		}
	}
	rejectedAt(t, run(p, custom("/ctx/v2/chat?model=a", nil, `{"model":"b"}`).context()), locationPayload)

	// A fallback with a space or a '+' is written so that every query parser reads it
	// the same way, and this policy reads it back.
	spaced := mustPolicy(t, with(allowList("m 1+2"), "fallback", map[string]any{"model": "m 1+2"}))
	mods = forwarded(t, run(spaced, custom("/ctx/v2/chat?model=b", nil, "").context()))
	if got := pathOf(t, mods); got != "/ctx/v2/chat?model=m%201%2B2" {
		t.Errorf("query rewrite = %s", got)
	}
	unchanged(t, run(spaced, custom(pathOf(t, mods), nil, "").context()))
}

// Requests without a model at a header, query or path location (test plan R1 and
// design 9).
func TestRequestLine_MissingModel(t *testing.T) {
	skip := mustPolicy(t, with(allowList("a"), "onMissingModel", "skip"))
	deny := mustPolicy(t, allowList("a"))
	cases := []struct {
		r        req
		skipPass bool
	}{
		{req{provider: "custom", method: "GET", path: "/ctx/v1/models", noBody: true}, true},
		{req{provider: "gemini", method: "GET", path: "/v1beta/models", noBody: true}, true},
		{req{provider: "custom", path: "/ctx/v1/files", body: "\x00bin",
			headers: map[string][]string{"content-type": {"application/octet-stream"}}}, true},
		{req{provider: "custom", path: "/ctx/v1/files", body: "\x00bin",
			headers: map[string][]string{"content-type": {"application/octet-stream"}, "content-encoding": {"zstd"}}}, false},
		{req{provider: "custom", path: "/ctx/v1/chat", body: `{"x":1}`}, false},
		{req{provider: "custom", path: "/ctx/v1/chat", body: `{"x":1}`,
			headers: map[string][]string{"content-type": {"text/plain"}}}, false},
	}
	for _, tc := range cases {
		rejected(t, run(deny, tc.r.context()), 400)
		if tc.skipPass {
			unchanged(t, run(skip, tc.r.context()))
		} else {
			rejected(t, run(skip, tc.r.context()), 400)
		}
	}
}

// Rewrites that cannot be written safely are configuration faults (test plan L7).
func TestUnsafeRewrites(t *testing.T) {
	store := newStore(t, map[string]map[string]any{
		"bedrock":  bedrockSpec,
		"custom":   headerSpec,
		"no-group": spec(loc("pathParam", "model/[a-z]+")),
	})
	dot := mustPolicyWithStore(t, with(allowList("."), "fallback", map[string]any{"model": "."}), store)
	rejected(t, run(dot, bedrock("x", converseBody).context()), 500)

	comma := mustPolicyWithStore(t, with(allowList("a,b"), "fallback", map[string]any{"model": "a,b"}), store)
	rejected(t, run(comma, req{provider: "custom", path: "/ctx/v1", headers: map[string][]string{"x-model": {"x"}}}.context()), 500)

	group := mustPolicyWithStore(t, with(allowList("modela"), "fallback", map[string]any{"model": "modela"}), store)
	rejected(t, run(group, req{provider: "no-group", path: "/model/x", noBody: true}.context()), 500)
	// Without a rewrite, a pattern with no group still reads the whole match.
	read := mustPolicyWithStore(t, allowList("model/x"), store)
	unchanged(t, run(read, req{provider: "no-group", path: "/model/x", noBody: true}.context()))
}

// A router's selected_provider picks the template (test plan M1, M3).
func TestSelectedProviderTemplate(t *testing.T) {
	p := mustPolicy(t, allowList(novaLite, "gpt-4o"))
	routed := req{provider: "bedrock", path: chatPath, body: `{"model":"gpt-4o"}`,
		meta: map[string]any{metadataSelectedProvider: "openai"}}
	unchanged(t, run(p, routed.context()))
	routed.meta[metadataSelectedProvider] = "OpenAI"
	rejected(t, run(p, routed.context()), 500)
	routed.meta[metadataSelectedProvider] = "unknown-alias"
	rejected(t, run(p, routed.context()), 500)
	unchanged(t, run(p, req{provider: "bedrock", path: "/model/" + novaLite + "/converse", body: converseBody,
		meta: map[string]any{metadataSelectedProvider: ""}}.context()))
}

// Review finding 3: with skip, a path that names a model the expression cannot read is
// not a request without a model, even with a binary body that could be skipped.
func TestBedrock_UnreadablePathModelIsNeverSkipped(t *testing.T) {
	p := mustPolicy(t, with(allowList(novaLite), "onMissingModel", "skip"))
	binary := func(path string) req {
		return req{provider: "bedrock", path: path, body: "\x00\x01binary",
			headers: map[string][]string{"content-type": {"application/octet-stream"}}}
	}
	unchanged(t, run(p, binary("/model-invocation-jobs").context()))
	rejectedAt(t, run(p, binary("/model/denied_x/invoke").context()), locationPath)
	rejectedAt(t, run(p, binary("/model/denied%5Fx/invoke").context()), locationPath)
}
