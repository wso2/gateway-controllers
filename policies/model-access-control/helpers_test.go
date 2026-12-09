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
	"maps"
	"strings"
	"testing"

	policy "github.com/wso2/api-platform/sdk/core/policy/v1alpha2"
)

// Template specs as the default templates define them.
var (
	openaiSpec  = spec(loc("payload", "$.model"))
	bedrockSpec = spec(loc("pathParam", "model/([A-Za-z0-9.:%-]+)/"))
	geminiSpec  = spec(loc("pathParam", `models/([a-zA-Z0-9.\-]+)`))
	// azureSpec carries the deployment-path mapping the gateway change adds, and the
	// /responses mapping that overrides only token fields.
	azureSpec = spec(loc("payload", "$.model"),
		mapping("/responses", nil),
		mapping("/openai/deployments/*", loc("pathParam", "deployments/([^/]+)/")))
	headerSpec = spec(loc("header", "x-model"), mapping("/v2/*", loc("queryParam", "model")))
)

func loc(location, identifier string) map[string]any {
	return map[string]any{"location": location, "identifier": identifier}
}

func mapping(resource string, requestModel map[string]any) map[string]any {
	m := map[string]any{"resource": resource,
		"promptTokens": loc("payload", "$.usage.input_tokens")}
	if requestModel != nil {
		m["requestModel"] = requestModel
	}
	return m
}

func spec(requestModel map[string]any, mappings ...map[string]any) map[string]any {
	s := map[string]any{"displayName": "test", "requestModel": requestModel,
		"promptTokens": loc("payload", "$.usage.prompt_tokens")}
	if len(mappings) > 0 {
		resources := make([]any, len(mappings))
		for i, m := range mappings {
			resources[i] = m
		}
		s["resourceMappings"] = map[string]any{"resources": resources}
	}
	return s
}

// newStore returns a template store with one provider per template, the provider
// named after the template handle.
func newStore(t *testing.T, specs map[string]map[string]any) *policy.LazyResourceStore {
	t.Helper()
	store := policy.NewLazyResourceStore()
	for handle, s := range specs {
		putTemplate(t, store, handle, handle, s)
	}
	return store
}

func putTemplate(t *testing.T, store *policy.LazyResourceStore, provider, handle string, s map[string]any) {
	t.Helper()
	_ = store.RemoveResource(provider)
	_ = store.RemoveResource(handle)
	resources := []*policy.LazyResource{
		{ID: provider, ResourceType: resourceTypeProviderTemplateMapping,
			Resource: map[string]any{"provider_name": provider, "template_handle": handle}},
		{ID: handle, ResourceType: resourceTypeLlmProviderTemplate,
			Resource: map[string]any{"kind": "LlmProviderTemplate", "metadata": map[string]any{"name": handle}, "spec": s}},
	}
	for _, r := range resources {
		if err := store.StoreResource(r); err != nil {
			t.Fatalf("store %s: %v", r.ID, err)
		}
	}
}

var defaultStoreSpecs = map[string]map[string]any{
	"openai": openaiSpec, "bedrock": bedrockSpec, "gemini": geminiSpec,
	"azure": azureSpec, "custom": headerSpec,
}

func mustPolicy(t *testing.T, params map[string]any) *Policy {
	t.Helper()
	return mustPolicyWithStore(t, params, newStore(t, defaultStoreSpecs))
}

func mustPolicyWithStore(t *testing.T, params map[string]any, store templateStore) *Policy {
	t.Helper()
	p, err := newPolicy(policy.PolicyMetadata{RouteName: "route-1", APIId: "api-1"}, params, store)
	if err != nil {
		t.Fatalf("newPolicy: %v", err)
	}
	return p
}

func allowList(models ...string) map[string]any {
	list := make([]any, len(models))
	for i, m := range models {
		list[i] = m
	}
	return map[string]any{"mode": "allow", "models": list}
}

func with(params map[string]any, key string, value any) map[string]any {
	out := maps.Clone(params)
	if out == nil {
		out = map[string]any{}
	}
	out[key] = value
	return out
}

// req is a request to a provider, with the API context /ctx.
type req struct {
	provider string
	method   string
	path     string
	body     string
	noBody   bool
	headers  map[string][]string
	meta     map[string]any
}

func (r req) context() *policy.RequestContext {
	method := r.method
	if method == "" {
		method = "POST"
	}
	headers := map[string][]string{}
	if !r.noBody && r.body != "" {
		headers["content-type"] = []string{"application/json"}
	}
	for k, v := range r.headers {
		headers[strings.ToLower(k)] = v
	}
	meta := map[string]any{metadataProviderName: r.provider}
	maps.Copy(meta, r.meta)
	ctx := &policy.RequestContext{
		SharedContext: &policy.SharedContext{
			APIId: "api-1", APIContext: "/ctx", APIVersion: "v1",
			OperationPath: "/*", Metadata: meta,
		},
		Headers: policy.NewHeaders(headers),
		Path:    r.path,
		Method:  method,
	}
	if !r.noBody {
		ctx.Body = &policy.Body{Content: []byte(r.body), Present: r.body != "", EndOfStream: true}
	}
	return ctx
}

func run(p *Policy, ctx *policy.RequestContext) policy.RequestAction {
	return p.OnRequestBody(context.Background(), ctx, nil)
}

func forwarded(t *testing.T, action policy.RequestAction) policy.UpstreamRequestModifications {
	t.Helper()
	mods, ok := action.(policy.UpstreamRequestModifications)
	if !ok {
		t.Fatalf("action = %T %+v, want the request forwarded", action, action)
	}
	return mods
}

func rejected(t *testing.T, action policy.RequestAction, status int) policy.ImmediateResponse {
	t.Helper()
	want, ok := rejections[status]
	if !ok {
		t.Fatalf("no expected rejection for status %d", status)
	}
	return rejectedAs(t, action, status, want)
}

// deniedWith asserts a denied model rejected with a configured deniedStatusCode: the
// status changes, the fault and the body are those of the default 404.
func deniedWith(t *testing.T, action policy.RequestAction, status int) policy.ImmediateResponse {
	t.Helper()
	return rejectedAs(t, action, status, rejections[statusModelNotFound])
}

func rejectedAs(t *testing.T, action policy.RequestAction, status int, want rejection) policy.ImmediateResponse {
	t.Helper()
	resp, ok := action.(policy.ImmediateResponse)
	if !ok {
		t.Fatalf("action = %T %+v, want a %d response", action, action, status)
	}
	if resp.StatusCode != status {
		t.Fatalf("status = %d, want %d (fault %+v)", resp.StatusCode, status, resp.Fault)
	}
	if !resp.IsFault || resp.Fault == nil || resp.Fault.Direction != policy.DirectionRequest {
		t.Fatalf("fault = %+v, want a request fault", resp.Fault)
	}
	if !want.codes[resp.Fault.Code] || resp.Fault.Type != want.faultType {
		t.Fatalf("fault code %q, type %q, want type %q and a code in %v", resp.Fault.Code, resp.Fault.Type, want.faultType, want.codes)
	}
	if !bytes.Equal(resp.Body, want.body) || resp.Headers["content-type"] != "application/json" {
		t.Fatalf("response = %q %v, want %q as JSON", resp.Body, resp.Headers, want.body)
	}
	return resp
}

// rejection is the fixed fault and body of a rejection.
type rejection struct {
	codes     map[string]bool
	faultType string
	body      []byte
}

// rejections is the rejection of each default status. A 400 names where the model
// should have been: the body, a header, or the path or query string.
var rejections = map[int]rejection{
	statusModelNotFound: {
		codes:     map[string]bool{policy.FaultCodeAuthForbidden: true},
		faultType: policy.FaultTypeAuthorization,
		body:      bodyModelNotFound,
	},
	statusInvalidModel: {
		codes: map[string]bool{
			policy.FaultCodeInvalidRequestBody:   true,
			policy.FaultCodeInvalidRequestHeader: true,
			policy.FaultCodeInvalidRequestURI:    true,
		},
		faultType: policy.FaultTypeValidation,
		body:      bodyInvalidModel,
	},
	statusConfigurationError: {
		codes:     map[string]bool{policy.FaultCodeMediationFailed: true},
		faultType: policy.FaultTypeMediation,
		body:      bodyConfigurationError,
	},
}

// invalidModelCodes is the fault code of a 400 for each model location, kept apart
// from the code under test.
var invalidModelCodes = map[locationKind]string{
	locationPayload: policy.FaultCodeInvalidRequestBody,
	locationHeader:  policy.FaultCodeInvalidRequestHeader,
	locationQuery:   policy.FaultCodeInvalidRequestURI,
	locationPath:    policy.FaultCodeInvalidRequestURI,
}

// rejectedAt asserts a 400 whose fault code names the location of the model.
func rejectedAt(t *testing.T, action policy.RequestAction, kind locationKind) policy.ImmediateResponse {
	t.Helper()
	resp := rejected(t, action, statusInvalidModel)
	want, ok := invalidModelCodes[kind]
	if !ok {
		t.Fatalf("no expected fault code for a model in the %s", kind)
	}
	if resp.Fault.Code != want {
		t.Fatalf("fault code = %q, want %q for a model in the %s", resp.Fault.Code, want, kind)
	}
	return resp
}

// unchanged asserts the request is forwarded exactly as it is.
func unchanged(t *testing.T, action policy.RequestAction) {
	t.Helper()
	mods := forwarded(t, action)
	if mods.Body != nil || mods.Path != nil || mods.HeadersToSet != nil {
		t.Fatalf("mods = %+v, want no change", mods)
	}
}
