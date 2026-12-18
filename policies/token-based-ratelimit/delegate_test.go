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

package tokenbasedratelimit

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"sync/atomic"
	"testing"

	policy "github.com/wso2/api-platform/sdk/core/policy/v1alpha2"
)

// storeProvider registers a provider-to-template mapping and, when template is not nil, the
// template itself in the lazy resource store, removing both when the test ends.
func storeProvider(t *testing.T, providerName string, mapping map[string]interface{}, templateHandle string, template map[string]interface{}) {
	t.Helper()
	resources := []*policy.LazyResource{{
		ID:           providerName,
		ResourceType: ResourceTypeProviderTemplateMapping,
		Resource:     mapping,
	}}
	if template != nil {
		resources = append(resources, &policy.LazyResource{
			ID:           templateHandle,
			ResourceType: ResourceTypeLlmProviderTemplate,
			Resource:     template,
		})
	}
	store := policy.GetLazyResourceStoreInstance()
	for _, r := range resources {
		if err := store.StoreResource(r); err != nil {
			t.Fatalf("StoreResource(%s): %v", r.ID, err)
		}
		t.Cleanup(func() { _ = store.RemoveResourceByIDAndType(r.ID, r.ResourceType) })
	}
}

// totalTokensTemplate is an LLM provider template that reports the total token count of a
// response in its body at usage.total_tokens.
func totalTokensTemplate() map[string]interface{} {
	return map[string]interface{}{"spec": map[string]interface{}{
		"totalTokens": map[string]interface{}{"identifier": "$.usage.total_tokens", "location": "payload"},
	}}
}

// totalTokenParams limits a route to count total tokens a minute, on the in-memory backend.
// The count is a float64, as JSON-decoded policy parameters are.
func totalTokenParams(count int) map[string]interface{} {
	return map[string]interface{}{
		"totalTokenLimits": []interface{}{
			map[string]interface{}{"count": float64(count), "duration": "1m"},
		},
	}
}

// policySeq makes every policy a test builds use a route of its own. advanced-ratelimit keeps
// its in-memory counters for the life of the process, keyed by route, so a shared route would
// let one test (or a repeated run, as with -count) spend another's quota.
var policySeq atomic.Int64

func newPolicy(route string) *TokenBasedRateLimitPolicy {
	route = fmt.Sprintf("%s-%d", route, policySeq.Add(1))
	return &TokenBasedRateLimitPolicy{metadata: policy.PolicyMetadata{RouteName: route, APIName: "tbr-api"}}
}

func requestCtx(shared *policy.SharedContext) *policy.RequestHeaderContext {
	return &policy.RequestHeaderContext{
		SharedContext: shared,
		Headers:       policy.NewHeaders(map[string][]string{}),
		Method:        "POST",
		Path:          "/chat/completions",
	}
}

func sharedFor(providerName string) *policy.SharedContext {
	metadata := map[string]interface{}{}
	if providerName != "" {
		metadata[MetadataKeyProviderName] = providerName
	}
	return &policy.SharedContext{RequestID: "req-1", Metadata: metadata}
}

func loadDelegate(t *testing.T, p *TokenBasedRateLimitPolicy, providerName string) policy.Policy {
	t.Helper()
	d, ok := p.delegates.Load(providerName)
	if !ok {
		t.Fatalf("no delegate cached for provider %q", providerName)
	}
	return d.(policy.Policy)
}

// modeOnlyPolicy is a delegate that implements no phase at all, so every phase the
// token-based policy delegates finds nothing to call.
type modeOnlyPolicy struct{}

func (modeOnlyPolicy) Mode() policy.ProcessingMode { return policy.ProcessingMode{} }

// recordingDelegate records the response-phase calls it receives and returns fixed actions.
type recordingDelegate struct {
	modeOnlyPolicy
	headerCalls, bodyCalls int
	bodyParams             map[string]interface{}
}

var (
	delegateHeaderAction = policy.DownstreamResponseHeaderModifications{
		HeadersToSet: map[string]string{"x-ratelimit-remaining": "7"},
	}
	delegateBodyAction = policy.DownstreamResponseModifications{StatusCode: intPtr(200)}
)

func intPtr(v int) *int { return &v }

func (r *recordingDelegate) OnResponseHeaders(context.Context, *policy.ResponseHeaderContext, map[string]interface{}) policy.ResponseHeaderAction {
	r.headerCalls++
	return delegateHeaderAction
}

func (r *recordingDelegate) OnResponseBody(_ context.Context, _ *policy.ResponseContext, params map[string]interface{}) policy.ResponseAction {
	r.bodyCalls++
	r.bodyParams = params
	return delegateBodyAction
}

func TestOnRequestHeaders_WithoutProviderSkips(t *testing.T) {
	p := newPolicy("no-provider-route")
	if action := p.OnRequestHeaders(context.Background(), requestCtx(sharedFor("")), totalTokenParams(10)); action != nil {
		t.Fatalf("expected nil action without a provider, got %#v", action)
	}
}

func TestOnRequestHeaders_UnresolvableProviderSkipsWithoutCachingADelegate(t *testing.T) {
	cases := []struct {
		name     string
		register func(t *testing.T, provider string)
	}{
		{
			name:     "no provider-to-template mapping",
			register: func(*testing.T, string) {},
		},
		{
			name: "mapping without a template handle",
			register: func(t *testing.T, provider string) {
				storeProvider(t, provider, map[string]interface{}{}, "", nil)
			},
		},
		{
			name: "mapping with an empty template handle",
			register: func(t *testing.T, provider string) {
				storeProvider(t, provider, map[string]interface{}{"template_handle": ""}, "", nil)
			},
		},
		{
			name: "mapping to a template that is not stored",
			register: func(t *testing.T, provider string) {
				storeProvider(t, provider, map[string]interface{}{"template_handle": "missing-template"}, "", nil)
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			provider := "unresolvable-" + regexp.MustCompile(`\W+`).ReplaceAllString(tc.name, "-")
			tc.register(t, provider)
			p := newPolicy("unresolvable-route")
			if action := p.OnRequestHeaders(context.Background(), requestCtx(sharedFor(provider)), totalTokenParams(10)); action != nil {
				t.Fatalf("expected nil action, got %#v", action)
			}
			if _, ok := p.delegates.Load(provider); ok {
				t.Fatalf("no delegate should be cached for an unresolvable provider")
			}
		})
	}
}

func TestResolveDelegate_MissingMappingReturnsTheStoreError(t *testing.T) {
	p := newPolicy("missing-mapping-route")
	delegate, err := p.resolveDelegate("provider-that-was-never-registered", totalTokenParams(10))
	if !errors.Is(err, policy.ErrLazyResourceNotFound) {
		t.Fatalf("expected ErrLazyResourceNotFound, got %v", err)
	}
	if delegate != nil {
		t.Fatalf("expected no delegate, got %T", delegate)
	}
}

func TestOnRequestHeaders_DelegateCreationFailureSkips(t *testing.T) {
	const provider = "no-limits-provider"
	storeProvider(t, provider, map[string]interface{}{"template_handle": "no-limits-template"},
		"no-limits-template", totalTokensTemplate())
	p := newPolicy("no-limits-route")

	// With no token limits there is no quota, which advanced-ratelimit refuses.
	if _, err := p.resolveDelegate(provider, map[string]interface{}{}); err == nil {
		t.Fatalf("expected advanced-ratelimit to refuse a configuration without quotas")
	}
	if action := p.OnRequestHeaders(context.Background(), requestCtx(sharedFor(provider)), map[string]interface{}{}); action != nil {
		t.Fatalf("expected nil action when the delegate cannot be built, got %#v", action)
	}
	if _, ok := p.delegates.Load(provider); ok {
		t.Fatalf("a delegate that failed to build must not be cached")
	}
}

func TestOnRequestHeaders_BuildsTheDelegateOnceAndReusesIt(t *testing.T) {
	const provider = "reuse-provider"
	storeProvider(t, provider, map[string]interface{}{"template_handle": "reuse-template"},
		"reuse-template", totalTokensTemplate())
	p := newPolicy("reuse-route")

	action := p.OnRequestHeaders(context.Background(), requestCtx(sharedFor(provider)), totalTokenParams(100))
	if _, ok := action.(policy.UpstreamRequestHeaderModifications); !ok {
		t.Fatalf("expected UpstreamRequestHeaderModifications under the quota, got %#v", action)
	}
	first := loadDelegate(t, p, provider)

	p.OnRequestHeaders(context.Background(), requestCtx(sharedFor(provider)), totalTokenParams(100))
	if second := loadDelegate(t, p, provider); second != first {
		t.Fatalf("an unchanged template must reuse the cached delegate")
	}
}

func TestResolveDelegate_TemplateChangeBuildsANewDelegate(t *testing.T) {
	const provider = "changing-provider"
	const handle = "changing-template"
	storeProvider(t, provider, map[string]interface{}{"template_handle": handle}, handle, totalTokensTemplate())
	p := newPolicy("changing-route")

	first, err := p.resolveDelegate(provider, totalTokenParams(100))
	if err != nil || first == nil {
		t.Fatalf("resolveDelegate: delegate %v, error %v", first, err)
	}
	firstKey, _ := p.delegateCacheKeys.Load(provider)

	changed := map[string]interface{}{"spec": map[string]interface{}{
		"totalTokens": map[string]interface{}{"identifier": "x-total-tokens", "location": "header"},
	}}
	storeProvider(t, provider, map[string]interface{}{"template_handle": handle}, handle, changed)

	second, err := p.resolveDelegate(provider, totalTokenParams(100))
	if err != nil || second == nil {
		t.Fatalf("resolveDelegate after the template changed: delegate %v, error %v", second, err)
	}
	if second == first {
		t.Fatalf("a changed template must build a new delegate")
	}
	secondKey, _ := p.delegateCacheKeys.Load(provider)
	if secondKey == firstKey {
		t.Fatalf("the cache key must follow the template, still %v", secondKey)
	}
	if cached := loadDelegate(t, p, provider); cached != second {
		t.Fatalf("the new delegate must replace the cached one")
	}
}

// TestTokensReportedInTheResponseUseUpTheQuota runs a request through the real
// advanced-ratelimit delegate: the response reports 100 tokens, which spends the whole
// quota, so the next request is rejected with the delegate's 429.
func TestTokensReportedInTheResponseUseUpTheQuota(t *testing.T) {
	const provider = "quota-provider"
	storeProvider(t, provider, map[string]interface{}{"template_handle": "quota-template"},
		"quota-template", totalTokensTemplate())
	p := newPolicy("quota-route")
	params := totalTokenParams(100)

	shared := sharedFor(provider)
	if action := p.OnRequestHeaders(context.Background(), requestCtx(shared), params); isBlockingHeaderAction(action) {
		t.Fatalf("the first request is under the quota, got %#v", action)
	}
	p.OnResponseBody(context.Background(), &policy.ResponseContext{
		SharedContext:   shared,
		RequestHeaders:  policy.NewHeaders(map[string][]string{}),
		ResponseHeaders: policy.NewHeaders(map[string][]string{"content-type": {"application/json"}}),
		ResponseBody:    &policy.Body{Content: []byte(`{"usage":{"total_tokens":100}}`), EndOfStream: true, Present: true},
		ResponseStatus:  200,
	}, params)

	action := p.OnRequestHeaders(context.Background(), requestCtx(sharedFor(provider)), params)
	resp, ok := action.(policy.ImmediateResponse)
	if !ok {
		t.Fatalf("expected the spent quota to reject the next request, got %#v", action)
	}
	if resp.StatusCode != 429 {
		t.Fatalf("expected status 429, got %d", resp.StatusCode)
	}
	if !resp.IsFault || resp.Fault == nil {
		t.Fatalf("the delegate's fault declaration must reach the gateway, got IsFault=%v Fault=%v", resp.IsFault, resp.Fault)
	}
}

func TestOnResponseHeaders(t *testing.T) {
	headerCtx := func(provider string) *policy.ResponseHeaderContext {
		return &policy.ResponseHeaderContext{SharedContext: sharedFor(provider), ResponseStatus: 200}
	}
	empty := policy.DownstreamResponseHeaderModifications{}

	t.Run("without a provider", func(t *testing.T) {
		got := newPolicy("r").OnResponseHeaders(context.Background(), headerCtx(""), nil)
		if _, ok := got.(policy.DownstreamResponseHeaderModifications); !ok {
			t.Fatalf("expected empty DownstreamResponseHeaderModifications, got %#v", got)
		}
	})
	t.Run("without a cached delegate", func(t *testing.T) {
		got := newPolicy("r").OnResponseHeaders(context.Background(), headerCtx("uncached"), nil)
		if got, ok := got.(policy.DownstreamResponseHeaderModifications); !ok || got.HeadersToSet != nil {
			t.Fatalf("expected %#v, got %#v", empty, got)
		}
	})
	t.Run("delegate without a response header phase", func(t *testing.T) {
		p := newPolicy("r")
		p.delegates.Store("mode-only", modeOnlyPolicy{})
		got := p.OnResponseHeaders(context.Background(), headerCtx("mode-only"), nil)
		if got, ok := got.(policy.DownstreamResponseHeaderModifications); !ok || got.HeadersToSet != nil {
			t.Fatalf("expected %#v, got %#v", empty, got)
		}
	})
	t.Run("delegates to the cached delegate", func(t *testing.T) {
		p := newPolicy("r")
		d := &recordingDelegate{}
		p.delegates.Store("recording", d)
		got := p.OnResponseHeaders(context.Background(), headerCtx("recording"), nil)
		mods, ok := got.(policy.DownstreamResponseHeaderModifications)
		if !ok || mods.HeadersToSet["x-ratelimit-remaining"] != "7" {
			t.Fatalf("expected the delegate's action, got %#v", got)
		}
		if d.headerCalls != 1 {
			t.Fatalf("expected one delegate call, got %d", d.headerCalls)
		}
	})
}

func TestOnResponseBody(t *testing.T) {
	bodyCtx := func(provider string) *policy.ResponseContext {
		return &policy.ResponseContext{SharedContext: sharedFor(provider), ResponseStatus: 200}
	}

	t.Run("without a provider", func(t *testing.T) {
		if got := newPolicy("r").OnResponseBody(context.Background(), bodyCtx(""), nil); got != nil {
			t.Fatalf("expected nil, got %#v", got)
		}
	})
	t.Run("without a cached delegate", func(t *testing.T) {
		if got := newPolicy("r").OnResponseBody(context.Background(), bodyCtx("uncached"), nil); got != nil {
			t.Fatalf("expected nil, got %#v", got)
		}
	})
	t.Run("delegate without a response body phase", func(t *testing.T) {
		p := newPolicy("r")
		p.delegates.Store("mode-only", modeOnlyPolicy{})
		if got := p.OnResponseBody(context.Background(), bodyCtx("mode-only"), nil); got != nil {
			t.Fatalf("expected nil, got %#v", got)
		}
	})
	t.Run("delegates to the cached delegate without the route params", func(t *testing.T) {
		p := newPolicy("r")
		d := &recordingDelegate{bodyParams: map[string]interface{}{"sentinel": true}}
		p.delegates.Store("recording", d)
		got := p.OnResponseBody(context.Background(), bodyCtx("recording"), map[string]interface{}{"ignored": true})
		if mods, ok := got.(policy.DownstreamResponseModifications); !ok || mods.StatusCode == nil || *mods.StatusCode != 200 {
			t.Fatalf("expected the delegate's action, got %#v", got)
		}
		if d.bodyCalls != 1 {
			t.Fatalf("expected one delegate call, got %d", d.bodyCalls)
		}
		if d.bodyParams != nil {
			t.Fatalf("the delegate is built from its own params and must be called with nil, got %v", d.bodyParams)
		}
	})
}

func TestOnResponseBodyChunk_DelegateWithoutAChunkPhaseForwards(t *testing.T) {
	p := newPolicy("r")
	p.delegates.Store("mode-only", modeOnlyPolicy{})
	got := p.OnResponseBodyChunk(context.Background(), newTokenStreamCtx("mode-only"), &policy.StreamBody{}, nil)
	if _, ok := got.(policy.ForwardResponseChunk); !ok {
		t.Fatalf("expected ForwardResponseChunk, got %#v", got)
	}
}

func TestIsBlockingHeaderAction(t *testing.T) {
	cases := []struct {
		name   string
		action policy.RequestHeaderAction
		want   bool
	}{
		{"nil", nil, false},
		{"upstream modifications", policy.UpstreamRequestHeaderModifications{}, false},
		{"immediate response", policy.ImmediateResponse{StatusCode: 429}, true},
	}
	for _, tc := range cases {
		if got := isBlockingHeaderAction(tc.action); got != tc.want {
			t.Errorf("%s: isBlockingHeaderAction = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestComputeResourceHash(t *testing.T) {
	hexHash := regexp.MustCompile(`^[0-9a-f]{16}$`)
	a := computeResourceHash(totalTokensTemplate())
	if !hexHash.MatchString(a) {
		t.Fatalf("expected 16 hex characters, got %q", a)
	}
	if again := computeResourceHash(totalTokensTemplate()); again != a {
		t.Fatalf("the same template must hash the same: %q and %q", a, again)
	}
	if other := computeResourceHash(map[string]interface{}{"spec": map[string]interface{}{}}); other == a {
		t.Fatalf("different templates must hash differently, both %q", a)
	}

	// A value JSON cannot encode forces a cache miss with an error marker.
	unencodable := computeResourceHash(map[string]interface{}{"spec": make(chan int)})
	if !regexp.MustCompile(`^error-[a-z0-9]{8}$`).MatchString(unencodable) {
		t.Fatalf("expected error-<8 random characters>, got %q", unencodable)
	}
}
