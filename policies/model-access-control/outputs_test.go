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
	"bytes"
	"context"
	"log/slog"
	"strings"
	"testing"

	policy "github.com/wso2/api-platform/sdk/core/policy/v1alpha2"
)

func TestMode(t *testing.T) {
	want := policy.ProcessingMode{
		RequestHeaderMode:  policy.HeaderModeSkip,
		RequestBodyMode:    policy.BodyModeBuffer,
		ResponseHeaderMode: policy.HeaderModeSkip,
		ResponseBodyMode:   policy.BodyModeSkip,
	}
	if got := mustPolicy(t, allowList("a")).Mode(); got != want {
		t.Fatalf("Mode() = %+v", got)
	}
}

// GetPolicy reads templates from the policy engine's store: a template stored only
// there is found at request time.
func TestGetPolicy_UsesTheEngineStore(t *testing.T) {
	const provider, handle = "engine-store-test-provider", "engine-store-test-template"
	engine := policy.GetLazyResourceStoreInstance()
	putTemplate(t, engine, provider, handle, headerSpec)
	t.Cleanup(func() {
		_ = engine.RemoveResource(provider)
		_ = engine.RemoveResource(handle)
	})

	p, err := GetPolicy(policy.PolicyMetadata{RouteName: "r"}, allowList("a"))
	if err != nil || p == nil {
		t.Fatalf("GetPolicy = %v, %v", p, err)
	}
	rp := p.(policy.RequestPolicy)
	r := req{provider: provider, path: "/ctx/v1", headers: map[string][]string{"x-model": {"a"}}}
	unchanged(t, rp.OnRequestBody(context.Background(), r.context(), nil))
	r.headers = map[string][]string{"x-model": {"b"}}
	rejected(t, rp.OnRequestBody(context.Background(), r.context(), nil), 404)
}

// Metadata and analytics for every decision (design 8).
func TestMetadataAndAnalytics(t *testing.T) {
	p := mustPolicy(t, with(allowList("gpt-4o", "fb"), "fallback", map[string]any{
		"model":    "fb",
		"mappings": []any{map[string]any{"fromPattern": "gpt-4", "to": "gpt-4o"}},
	}))
	long := strings.Repeat("x", 300)
	cases := []struct {
		body                 string
		decision             string
		requested, effective string
		mapping              bool
	}{
		{`{"model":" gpt-4o "}`, decisionPermitted, "gpt-4o", "gpt-4o", false},
		{`{"model":"gpt-4"}`, decisionMapped, "gpt-4", "gpt-4o", true},
		{`{"model":"` + long + `"}`, decisionMapped, long, "fb", false},
		{`{"x":1}`, decisionInvalid, "", "", false},
	}
	for _, tc := range cases {
		ctx := openai(tc.body).context()
		action := run(p, ctx)
		meta := ctx.Metadata
		if meta[MetadataDecision] != tc.decision || meta[MetadataRequestedModel] != tc.requested ||
			meta[MetadataEffectiveModel] != tc.effective || meta[MetadataMappingMatched] != tc.mapping {
			t.Errorf("%s: metadata = %v", tc.body, meta)
		}
		var analytics map[string]any
		switch a := action.(type) {
		case policy.UpstreamRequestModifications:
			analytics = a.AnalyticsMetadata
		case policy.ImmediateResponse:
			analytics = a.AnalyticsMetadata
		}
		if analytics[analyticsDecision] != tc.decision || analytics[analyticsRequestedModel] != bound(tc.requested) ||
			analytics[analyticsEffectiveModel] != bound(tc.effective) || analytics[analyticsMappingMatched] != tc.mapping {
			t.Errorf("%s: analytics = %v", tc.body, analytics)
		}
	}
	// A rejected request keeps the requested model for diagnostics, but has no
	// effective model: nothing is forwarded.
	deny := mustPolicy(t, allowList("a"))
	ctx := openai(`{"model":"b"}`).context()
	resp := rejected(t, run(deny, ctx), 404)
	if resp.AnalyticsMetadata[analyticsDecision] != decisionDenied || ctx.Metadata[MetadataRequestedModel] != "b" ||
		ctx.Metadata[MetadataEffectiveModel] != "" || resp.AnalyticsMetadata[analyticsEffectiveModel] != "" {
		t.Errorf("denied: analytics %v metadata %v", resp.AnalyticsMetadata, ctx.Metadata)
	}
	// A fallback that cannot be written (a comma in a header model) is a 500 with no
	// effective model either.
	header := mustPolicy(t, with(allowList("a", "b,c"), "fallback", map[string]any{"model": "b,c"}))
	ctx = req{provider: "custom", path: "/ctx/v1", headers: map[string][]string{"x-model": {"z"}}}.context()
	resp = rejected(t, run(header, ctx), 500)
	if resp.AnalyticsMetadata[analyticsDecision] != decisionError || ctx.Metadata[MetadataRequestedModel] != "z" ||
		ctx.Metadata[MetadataEffectiveModel] != "" || resp.AnalyticsMetadata[analyticsEffectiveModel] != "" {
		t.Errorf("rewrite error: analytics %v metadata %v", resp.AnalyticsMetadata, ctx.Metadata)
	}
	// Client bodies never name a model.
	for _, body := range [][]byte{bodyModelNotFound, bodyInvalidModel, bodyConfigurationError} {
		if bytes.Contains(body, []byte(`"b"`)) || bytes.Contains(body, []byte("gpt")) {
			t.Errorf("body names a model: %s", body)
		}
	}
}

// deniedStatusCode changes only the status of a denied model that has no fallback:
// the body and the fault stay those of the 404, and every other answer is unchanged.
func TestDeniedStatusCode(t *testing.T) {
	p := mustPolicy(t, with(with(allowList("gpt-4o"), "deniedStatusCode", 403.0),
		"fallback", mappings("legacy-.*", "gpt-4o")))
	unchanged(t, run(p, openai(`{"model":"gpt-4o"}`).context()))
	ctx := openai(`{"model":"o1"}`).context()
	resp := deniedWith(t, run(p, ctx), 403)
	if resp.AnalyticsMetadata[analyticsDecision] != decisionDenied || ctx.Metadata[MetadataDecision] != decisionDenied {
		t.Errorf("denied: analytics %v metadata %v", resp.AnalyticsMetadata, ctx.Metadata)
	}
	// A mapping still replaces a denied model, and a request without a model is still a 400.
	if mods := forwarded(t, run(p, openai(`{"model":"legacy-1"}`).context())); string(mods.Body) != `{"model":"gpt-4o"}` {
		t.Errorf("mapped body = %s", mods.Body)
	}
	rejectedAt(t, run(p, openai(`{"messages":[]}`).context()), locationPayload)

	// A target built from a capture group that is not permitted is denied with the
	// configured status; one that expands to nothing is still a 500.
	dynamic := mustPolicy(t, with(with(allowList("a"), "deniedStatusCode", 451.0), "fallback", mappings("x-(.*)", "$1")))
	deniedWith(t, run(dynamic, openai(`{"model":"x-b"}`).context()), 451)
	rejected(t, run(dynamic, openai(`{"model":"x-"}`).context()), 500)

	// Deny mode, and a model in the path: the same status. 400 keeps the model_not_found
	// body and the authorization fault, so it is not an invalid_model answer.
	deny := mustPolicy(t, map[string]any{"mode": "deny", "models": []any{"gpt-4"}, "deniedStatusCode": 400.0})
	deniedWith(t, run(deny, openai(`{"model":"gpt-4"}`).context()), 400)
	unchanged(t, run(deny, openai(`{"model":"gpt-4o"}`).context()))
	path := mustPolicy(t, with(allowList("a"), "deniedStatusCode", 403.0))
	deniedWith(t, run(path, bedrock(claudeV2, converseBody).context()), 403)
}

func TestBound(t *testing.T) {
	if got := bound(strings.Repeat("a", 127) + "éx"); got != strings.Repeat("a", 127) {
		t.Errorf("bound cut inside a rune: %q", got)
	}
	if got := bound("short"); got != "short" {
		t.Errorf("bound(short) = %q", got)
	}
}

// After a fallback, a transformer's stored effective model names the fallback.
func TestEffectiveModelKeysUpdated(t *testing.T) {
	p := bedrockPolicy(t, novaMicro)
	r := bedrock(claudeV2, converseBody)
	r.meta = map[string]any{
		"openai_to_bedrock_effective_model": claudeV2,
		"other_key":                         claudeV2,
	}
	ctx := r.context()
	forwarded(t, run(p, ctx))
	if ctx.Metadata["openai_to_bedrock_effective_model"] != novaMicro || ctx.Metadata["other_key"] != claudeV2 {
		t.Errorf("metadata = %v", ctx.Metadata)
	}
	// A permitted model leaves the key as it is.
	r = bedrock(novaLite, converseBody)
	r.meta = map[string]any{"openai_to_bedrock_effective_model": "unchanged"}
	ctx = r.context()
	forwarded(t, run(p, ctx))
	if ctx.Metadata["openai_to_bedrock_effective_model"] != "unchanged" {
		t.Errorf("metadata = %v", ctx.Metadata)
	}
}

// A configuration fault is logged at ERROR once per cause and provider, then at DEBUG,
// so a client cannot flood the log (design 8) and a second provider's fault still shows.
func TestConfigurationErrorLoggedOncePerCause(t *testing.T) {
	var buf bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug})))
	defer slog.SetDefault(previous)

	p := mustPolicy(t, allowList(novaLite))
	for range 3 {
		rejected(t, run(p, req{provider: "bedrock", path: chatPath, body: `{"model":"x"}`}.context()), 500)
		rejected(t, run(p, req{provider: "unknown", path: chatPath, body: `{"model":"x"}`}.context()), 500)
		rejected(t, run(p, req{provider: "unknown-2", path: chatPath, body: `{"model":"x"}`}.context()), 500)
	}
	logs := buf.String()
	if n := strings.Count(logs, "level=ERROR"); n != 3 {
		t.Errorf("ERROR lines = %d, want 3 (one per cause and provider):\n%s", n, logs)
	}
	if n := strings.Count(logs, "level=DEBUG msg=\"model-access-control: request could not be processed\""); n != 6 {
		t.Errorf("DEBUG lines = %d, want 6", n)
	}
	if !strings.Contains(logs, "provider=unknown-2") {
		t.Errorf("second provider's fault missing:\n%s", logs)
	}
	if !strings.Contains(logs, "cause=wrong_order") || !strings.Contains(logs, "cause=template") {
		t.Errorf("causes missing:\n%s", logs)
	}
}

// Requests without a shared context still work (as unit-level callers send them).
func TestNoSharedContext(t *testing.T) {
	p := mustPolicy(t, allowList("a"))
	ctx := &policy.RequestContext{Path: "/x", Method: "POST", Headers: policy.NewHeaders(nil)}
	rejected(t, p.OnRequestBody(context.Background(), ctx, nil), 500)
}
