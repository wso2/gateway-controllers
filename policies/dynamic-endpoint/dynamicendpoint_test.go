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

package dynamicendpoint

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	policy "github.com/wso2/api-platform/sdk/core/policy/v1alpha2"
)

// withBackends publishes Backends (name -> labels) as the policy engine does. Labels are part of
// a Backend's record, but no routing decision reads them.
func withBackends(t *testing.T, backends map[string]map[string]string) {
	t.Helper()
	store := policy.NewLazyResourceStore()
	for name, labels := range backends {
		l := map[string]interface{}{}
		for k, v := range labels {
			l[k] = v
		}
		if err := store.StoreResource(&policy.LazyResource{
			ID:           name,
			ResourceType: policy.LazyResourceTypeBackend,
			Resource:     map[string]interface{}{"name": name, "clusterName": revisionCluster(name), "basePath": "/v1", "labels": l},
		}); err != nil {
			t.Fatal(err)
		}
	}
	previous := lookupBackend
	lookupBackend = store.LookupBackend
	t.Cleanup(func() { lookupBackend = previous })
}

// revisionCluster is the cluster of the revision each test Backend's record names.
func revisionCluster(name string) string { return "backend_" + name + "_0123456789ab" }

func newPolicy(t *testing.T, params map[string]interface{}) *DynamicEndpointPolicy {
	t.Helper()
	p, err := GetPolicy(policy.PolicyMetadata{RouteName: "orders-route"}, params)
	if err != nil {
		t.Fatalf("GetPolicy(%v): %v", params, err)
	}
	return p.(*DynamicEndpointPolicy)
}

func request(headers map[string][]string) *policy.RequestHeaderContext {
	return &policy.RequestHeaderContext{SharedContext: &policy.SharedContext{}, Headers: policy.NewHeaders(headers)}
}

const headerExpression = `request.Headers["x-backend"][0]`

// expressionMode is a valid backendExpression configuration reading the x-backend header and
// allowing every tenant- Backend by pattern and env-router by name, with extra parameters merged
// in.
func expressionMode(extra map[string]interface{}) map[string]interface{} {
	params := map[string]interface{}{
		"backendExpression": headerExpression,
		"availableBackends": allowing("tenant-*", "env-router"),
	}
	for k, v := range extra {
		params[k] = v
	}
	return params
}

// allowing lists Backend names and name patterns, as availableBackends arrives from the API
// definition.
func allowing(names ...string) []interface{} {
	list := make([]interface{}, len(names))
	for i, name := range names {
		list[i] = name
	}
	return list
}

// listMode is a valid backendExpression configuration that allows the given names and patterns,
// with extra parameters merged in.
func listMode(expression string, names []string, extra map[string]interface{}) map[string]interface{} {
	params := map[string]interface{}{
		"backendExpression": expression,
		"availableBackends": allowing(names...),
	}
	for k, v := range extra {
		params[k] = v
	}
	return params
}

var fallback = map[string]interface{}{"onNoMatch": "fallback"}

func mustModify(t *testing.T, action policy.RequestHeaderAction) policy.UpstreamRequestHeaderModifications {
	t.Helper()
	mods, ok := action.(policy.UpstreamRequestHeaderModifications)
	if !ok {
		t.Fatalf("expected modifications, got %#v", action)
	}
	return mods
}

// mustRouteTo expects a Backend chosen by the expression: a value from the request names a
// Backend only, never one of the API's own upstream definitions.
func mustRouteTo(t *testing.T, action policy.RequestHeaderAction, backend string) {
	t.Helper()
	mods := mustModify(t, action)
	if mods.BackendName == nil || *mods.BackendName != backend || mods.UpstreamName != nil {
		t.Fatalf("mods = %#v, want only BackendName %q", mods, backend)
	}
	// The allowlist was checked against this record, so the request is held to its revision.
	if mods.BackendClusterName == nil || *mods.BackendClusterName != revisionCluster(backend) {
		t.Fatalf("BackendClusterName = %v, want the checked record's cluster %q", mods.BackendClusterName, revisionCluster(backend))
	}
	if len(mods.HeadersToRemove) != 0 {
		t.Fatalf("the policy must not remove headers: %#v", mods.HeadersToRemove)
	}
}

// mustTarget expects targetUpstream, named both ways so the policy engine prefers the API's
// upstream definition of that name and otherwise routes to the Backend.
func mustTarget(t *testing.T, action policy.RequestHeaderAction, target string) {
	t.Helper()
	mods := mustModify(t, action)
	if mods.UpstreamName == nil || *mods.UpstreamName != target || mods.BackendName == nil || *mods.BackendName != target {
		t.Fatalf("mods = %#v, want UpstreamName and BackendName %q", mods, target)
	}
	if mods.BackendClusterName != nil {
		t.Fatalf("a fixed target checks no record, so it pins no revision: %q", *mods.BackendClusterName)
	}
	if len(mods.HeadersToRemove) != 0 {
		t.Fatalf("the policy must not remove headers: %#v", mods.HeadersToRemove)
	}
}

// mustKeepRoute expects no routing change: the route's own upstream serves the request.
func mustKeepRoute(t *testing.T, action policy.RequestHeaderAction) {
	t.Helper()
	if mods := mustModify(t, action); mods.UpstreamName != nil || mods.BackendName != nil || mods.BackendClusterName != nil {
		t.Fatalf("mods = %#v, want no routing change", mods)
	}
}

// rejectionBody is the one body every request the policy can't route gets.
const rejectionBody = `{"error":"Service Unavailable","message":"The request could not be processed."}`

func mustReject(t *testing.T, action policy.RequestHeaderAction) {
	t.Helper()
	resp, ok := action.(policy.ImmediateResponse)
	if !ok {
		t.Fatalf("expected a rejection, got %#v", action)
	}
	if resp.StatusCode != 503 {
		t.Fatalf("status = %d, want 503", resp.StatusCode)
	}
	if string(resp.Body) != rejectionBody {
		t.Fatalf("body = %s, want %s", resp.Body, rejectionBody)
	}
	if resp.Headers["Content-Type"] != "application/json" {
		t.Fatalf("headers = %v", resp.Headers)
	}
	if !resp.IsFault || resp.Fault == nil || resp.Fault.Code != policy.FaultCodeNoBackendAvailable ||
		resp.Fault.Type != policy.FaultTypeMediation || resp.Fault.Direction != policy.DirectionRequest ||
		resp.Fault.Message != rejectionMessage {
		t.Fatalf("IsFault = %v, fault = %#v", resp.IsFault, resp.Fault)
	}
}

func TestGetPolicy_ParameterRules(t *testing.T) {
	bad := map[string]map[string]interface{}{
		"nothing set":                  {},
		"expression without allowlist": {"backendExpression": headerExpression},
		// backendSelector is gone: a configuration that still carries it has no availableBackends.
		"label selector instead of a list": {"backendExpression": headerExpression,
			"backendSelector": map[string]interface{}{"matchLabels": map[string]interface{}{"team": "orders"}}},
		"list without expression":      {"targetUpstream": "tenant-a", "availableBackends": allowing("tenant-a")},
		"onNoMatch without expression": {"targetUpstream": "tenant-a", "onNoMatch": "reject"},
		"unknown onNoMatch":            expressionMode(map[string]interface{}{"onNoMatch": "drop"}),
		"expression does not compile":  expressionMode(map[string]interface{}{"backendExpression": `request.Headers["x-backend"`}),
		"unknown variable":             expressionMode(map[string]interface{}{"backendExpression": `response.Status`}),
		"expression returns an int":    expressionMode(map[string]interface{}{"backendExpression": `size(request.Path)`}),
		"expression returns a list":    expressionMode(map[string]interface{}{"backendExpression": `request.Headers["x-backend"]`}),
		"expression too long":          expressionMode(map[string]interface{}{"backendExpression": `"` + strings.Repeat("a", maxExpressionLength-1) + `"`}), // 1025 characters
		"non-string parameter":         {"targetUpstream": 3},
		"empty list":                   listMode(headerExpression, nil, nil),
		"null list":                    {"backendExpression": headerExpression, "availableBackends": nil},
		"list is not a list":           {"backendExpression": headerExpression, "availableBackends": "tenant-a"},
		"non-string list item":         {"backendExpression": headerExpression, "availableBackends": []interface{}{"tenant-a", 7}},
		"invalid name in list":         listMode(headerExpression, []string{"tenant-a", "Tenant_B"}, nil),
		"name too short in list":       listMode(headerExpression, []string{"ab"}, nil),
		"duplicate name in list":       listMode(headerExpression, []string{"tenant-a", "tenant-a"}, nil),
		"empty entry":                  listMode(headerExpression, []string{""}, nil),
		// A pattern must keep a letter or digit: these would allow every Backend.
		"star alone":          listMode(headerExpression, []string{"*"}, nil),
		"star hyphen star":    listMode(headerExpression, []string{"*-*"}, nil),
		"double star":         listMode(headerExpression, []string{"**"}, nil),
		"double star in name": listMode(headerExpression, []string{"orders-**"}, nil),
		"upper-case pattern":  listMode(headerExpression, []string{"Orders-*"}, nil),
		"pattern too long":    listMode(headerExpression, []string{"orders-" + strings.Repeat("a", 33) + "*"}, nil), // 41 characters
		"double hyphen":       listMode(headerExpression, []string{"orders--*"}, nil),
		"leading hyphen":      listMode(headerExpression, []string{"-orders*"}, nil),
		"path in pattern":     listMode(headerExpression, []string{"orders/*"}, nil),
		"duplicate pattern":   listMode(headerExpression, []string{"orders-*", "orders-*"}, nil),
	}
	for name, params := range bad {
		if _, err := GetPolicy(policy.PolicyMetadata{}, params); err == nil {
			t.Errorf("%s: GetPolicy(%v) accepted an invalid configuration", name, params)
		}
	}
	good := []map[string]interface{}{
		{"targetUpstream": "alt"},
		{"targetUpstream": "Not_A_Backend_Name"},
		{"targetUpstream": ""},
		expressionMode(nil),
		expressionMode(map[string]interface{}{"targetUpstream": "alt", "onNoMatch": "reject"}),
		expressionMode(map[string]interface{}{"targetUpstream": "alt", "onNoMatch": "fallback"}),
		expressionMode(map[string]interface{}{"onNoMatch": "fallback"}),
		expressionMode(map[string]interface{}{"backendExpression": `request.Metadata["tenant"]`}),
		listMode(`auth.Properties["tenant_id"]`, []string{"tenant-a", "tenant-b"}, nil),
		{"backendExpression": headerExpression, "availableBackends": []string{"tenant-a"}},
		listMode(headerExpression, []string{"tenant-a"}, map[string]interface{}{"targetUpstream": "alt", "onNoMatch": "fallback"}),
		listMode(headerExpression, []string{"orders-*"}, nil),
		listMode(headerExpression, []string{"orders-eu", "orders-*", "*-eu", "tenant-*-prod", "a*"}, nil),
		// A 40-character pattern.
		listMode(headerExpression, []string{"orders-" + strings.Repeat("a", 32) + "*"}, nil),
		// Exactly 1024 characters.
		expressionMode(map[string]interface{}{"backendExpression": `"` + strings.Repeat("a", maxExpressionLength-2) + `"`}),
		// 1024 characters, but more than 1024 UTF-8 bytes: the limit counts characters.
		expressionMode(map[string]interface{}{"backendExpression": `"` + strings.Repeat("é", maxExpressionLength-2) + `"`}),
	}
	for _, params := range good {
		if _, err := GetPolicy(policy.PolicyMetadata{}, params); err != nil {
			t.Errorf("GetPolicy(%v): %v", params, err)
		}
	}
}

// onNoMatch defaults to reject: a configuration that doesn't choose still never sends a request
// it can't route anywhere.
func TestGetPolicy_OnNoMatchDefaultsToReject(t *testing.T) {
	if p := newPolicy(t, expressionMode(nil)); p.fallbackOnNoMatch {
		t.Fatal("onNoMatch must default to reject")
	}
	if p := newPolicy(t, expressionMode(fallback)); !p.fallbackOnNoMatch {
		t.Fatal("onNoMatch: fallback was not applied")
	}
}

// An empty targetUpstream leaves the route's own upstream in place, as in v1.0, and a name is
// passed on exactly as written.
func TestOnRequestHeaders_TargetUpstreamAsWritten(t *testing.T) {
	p := newPolicy(t, map[string]interface{}{"targetUpstream": ""})
	mustKeepRoute(t, p.OnRequestHeaders(context.Background(), request(nil), nil))
	p = newPolicy(t, map[string]interface{}{"targetUpstream": "Alt-Upstream "})
	mustTarget(t, p.OnRequestHeaders(context.Background(), request(nil), nil), "Alt-Upstream ")
}

// targetUpstream keeps its v1.0 meaning when it names one of the API's upstream definitions: the
// policy engine resolves the definition first. Otherwise it names a gateway-wide Backend.
func TestOnRequestHeaders_TargetUpstream(t *testing.T) {
	for _, target := range []string{"alt", "tenant-a"} {
		p := newPolicy(t, map[string]interface{}{"targetUpstream": target})
		mustTarget(t, p.OnRequestHeaders(context.Background(), request(nil), nil), target)
	}
}

// valuesThatNameNoAllowedBackend are x-backend values expressionMode can't route: a Backend
// outside availableBackends, an unknown one the tenant-* pattern matches, and values that aren't
// valid Backend names.
var valuesThatNameNoAllowedBackend = []string{"billing-internal", "tenant-z", "Tenant-A", "tenant-a,tenant-b", "../tenant-a"}

func TestOnRequestHeaders_ExpressionChoosesAnAllowedBackend(t *testing.T) {
	withBackends(t, map[string]map[string]string{
		"tenant-a": {},
		// Labels don't widen what an API reaches: this Backend is outside availableBackends.
		"billing-internal": {"team": "orders"},
	})
	p := newPolicy(t, expressionMode(nil))

	mustRouteTo(t, p.OnRequestHeaders(context.Background(), request(map[string][]string{"x-backend": {" tenant-a "}}), nil), "tenant-a")
	// The expression decides which value counts: [0] takes the first of several.
	mustRouteTo(t, p.OnRequestHeaders(context.Background(), request(map[string][]string{"x-backend": {"tenant-a", "tenant-z"}}), nil), "tenant-a")

	// One response for every value that cannot be routed.
	for _, value := range valuesThatNameNoAllowedBackend {
		mustReject(t, p.OnRequestHeaders(context.Background(), request(map[string][]string{"x-backend": {value}}), nil))
	}
}

// With onNoMatch: fallback, a value that names no allowed Backend goes to targetUpstream, or
// the route's own upstream when there is none, exactly as no value does.
func TestOnRequestHeaders_NoMatchFallsBack(t *testing.T) {
	withBackends(t, map[string]map[string]string{
		"tenant-a":         {},
		"billing-internal": {},
	})
	toTarget := newPolicy(t, expressionMode(map[string]interface{}{"onNoMatch": "fallback", "targetUpstream": "tenant-default"}))
	toRoute := newPolicy(t, expressionMode(fallback))
	for _, value := range valuesThatNameNoAllowedBackend {
		req := request(map[string][]string{"x-backend": {value}})
		mustTarget(t, toTarget.OnRequestHeaders(context.Background(), req, nil), "tenant-default")
		mustKeepRoute(t, toRoute.OnRequestHeaders(context.Background(), req, nil))
	}
	// An allowed Backend is still routed to.
	mustRouteTo(t, toTarget.OnRequestHeaders(context.Background(), request(map[string][]string{"x-backend": {"tenant-a"}}), nil), "tenant-a")
}

// availableBackends allows Backends by exact name; any other name is a no-match, including one of
// an existing Backend, and a listed name whose Backend doesn't exist yet.
func TestOnRequestHeaders_AvailableBackends(t *testing.T) {
	withBackends(t, map[string]map[string]string{
		"orders-eu":   {},
		"orders-us":   {"team": "orders"},
		"orders-apac": {"team": "orders"},
	})
	p := newPolicy(t, listMode(headerExpression, []string{"orders-eu", "orders-us", "orders-qa"}, nil))
	for _, name := range []string{"orders-eu", "orders-us"} {
		mustRouteTo(t, p.OnRequestHeaders(context.Background(), request(map[string][]string{"x-backend": {name}}), nil), name)
	}
	for _, value := range []string{"orders-apac", "orders-qa", "Orders-EU", "orders-eu,orders-us"} {
		mustReject(t, p.OnRequestHeaders(context.Background(), request(map[string][]string{"x-backend": {value}}), nil))
	}

	withFallback := newPolicy(t, listMode(headerExpression, []string{"orders-eu"}, map[string]interface{}{"onNoMatch": "fallback", "targetUpstream": "orders-default"}))
	mustTarget(t, withFallback.OnRequestHeaders(context.Background(), request(map[string][]string{"x-backend": {"orders-apac"}}), nil), "orders-default")
	mustRouteTo(t, withFallback.OnRequestHeaders(context.Background(), request(map[string][]string{"x-backend": {"orders-eu"}}), nil), "orders-eu")
}

// A name pattern allows every Backend whose whole name it matches, including one created after
// the policy was configured: * stands for any run of name characters, and the rest is literal and
// anchored at both ends.
func TestOnRequestHeaders_AvailableBackendPatterns(t *testing.T) {
	route := func(p *DynamicEndpointPolicy, name string) policy.RequestHeaderAction {
		return p.OnRequestHeaders(context.Background(), request(map[string][]string{"x-backend": {name}}), nil)
	}
	mixed := newPolicy(t, listMode(headerExpression, []string{"orders-*", "*-eu", "tenant-*-prod", "catalog"}, nil))
	prefix := newPolicy(t, listMode(headerExpression, []string{"orders-*"}, nil))

	// Created after both policies were configured.
	withBackends(t, map[string]map[string]string{
		"orders-eu": {}, "orders-apac": {}, "billing-eu": {}, "tenant-a-prod": {}, "tenant-prod": {},
		"tenant-b-dev": {}, "catalog": {}, "catalog-v2": {}, "ordersx": {}, "xorders-eu": {}, "my-orders-us": {},
	})
	for _, name := range []string{"orders-eu", "orders-apac", "billing-eu", "tenant-a-prod", "catalog"} {
		mustRouteTo(t, route(mixed, name), name)
	}
	// The hyphens around * are literal, so tenant-*-prod needs something between them.
	for _, name := range []string{"tenant-prod", "tenant-b-dev", "catalog-v2", "ordersx", "my-orders-us"} {
		mustReject(t, route(mixed, name))
	}
	// orders-* is anchored: it allows neither a longer prefix nor a name that only contains it.
	mustRouteTo(t, route(prefix, "orders-apac"), "orders-apac")
	for _, name := range []string{"ordersx", "xorders-eu", "my-orders-us", "billing-eu"} {
		mustReject(t, route(prefix, name))
	}
}

func TestOnRequestHeaders_ExpressionReadsTheRequestContext(t *testing.T) {
	names := []string{"tenant-a", "orders-eu", "orders-v1", "orders-route", "catalog-v2", "tenant-from-jwt"}
	backends := map[string]map[string]string{}
	for _, name := range names {
		backends[name] = map[string]string{}
	}
	withBackends(t, backends)
	ctx := &policy.RequestHeaderContext{
		SharedContext: &policy.SharedContext{
			Metadata:   map[string]interface{}{"tenant": "tenant-a", "count": 3},
			APIName:    "catalog",
			APIVersion: "v2",
			AuthContext: &policy.AuthContext{
				Authenticated: true,
				Subject:       "alice",
				Properties:    map[string]string{"tenant_id": "tenant-from-jwt"},
			},
		},
		Headers: policy.NewHeaders(map[string][]string{"x-region": {"EU"}}),
		Path:    "/orders/v1/items",
		Method:  "GET",
	}
	cases := map[string]string{
		`request.Metadata["tenant"]`:                              "tenant-a",
		`auth.Properties["tenant_id"]`:                            "tenant-from-jwt",
		`"orders-" + request.Headers["x-region"][0].lowerAscii()`: "orders-eu",
		`"orders-" + request.Path.split("/")[2]`:                  "orders-v1",
		`route.Name`:                                              "orders-route",
		`api.Name + "-" + api.Version`:                            "catalog-v2",
	}
	for expression, want := range cases {
		p := newPolicy(t, listMode(expression, names, nil))
		mustRouteTo(t, p.OnRequestHeaders(context.Background(), ctx, nil), want)
	}

	// A metadata value that is not a string is malformed, not missing: it is rejected even with
	// onNoMatch: fallback.
	p := newPolicy(t, listMode(`request.Metadata["count"]`, names, map[string]interface{}{"onNoMatch": "fallback", "targetUpstream": "tenant-default"}))
	mustReject(t, p.OnRequestHeaders(context.Background(), ctx, nil))
}

func TestOnRequestHeaders_NoValue(t *testing.T) {
	withBackends(t, nil)
	noValue := map[string]*policy.RequestHeaderContext{
		"header absent":            request(nil),
		"header empty":             request(map[string][]string{"x-backend": {"  "}}),
		"no shared context at all": {Headers: policy.NewHeaders(nil)},
		"nil request":              nil,
	}

	t.Run("fallback to targetUpstream", func(t *testing.T) {
		p := newPolicy(t, expressionMode(map[string]interface{}{"onNoMatch": "fallback", "targetUpstream": "tenant-default"}))
		for name, req := range noValue {
			t.Run(name, func(t *testing.T) {
				mustTarget(t, p.OnRequestHeaders(context.Background(), req, nil), "tenant-default")
			})
		}
	})
	t.Run("fallback to the route's own upstream", func(t *testing.T) {
		p := newPolicy(t, expressionMode(fallback))
		mustKeepRoute(t, p.OnRequestHeaders(context.Background(), request(nil), nil))
	})
	t.Run("absent metadata and auth context", func(t *testing.T) {
		for _, expression := range []string{`request.Metadata["tenant"]`, `auth.Properties["tenant_id"]`, `auth.Subject`} {
			p := newPolicy(t, listMode(expression, []string{"tenant-a"}, map[string]interface{}{"onNoMatch": "fallback", "targetUpstream": "tenant-default"}))
			mustTarget(t, p.OnRequestHeaders(context.Background(), request(nil), nil), "tenant-default")
		}
	})
	// reject is the default, and targetUpstream doesn't change it: the target is only for
	// fallback.
	for name, params := range map[string]map[string]interface{}{
		"reject by default": expressionMode(map[string]interface{}{"targetUpstream": "tenant-default"}),
		"reject":            expressionMode(map[string]interface{}{"onNoMatch": "reject", "targetUpstream": "tenant-default"}),
	} {
		t.Run(name, func(t *testing.T) {
			p := newPolicy(t, params)
			for name, req := range noValue {
				t.Run(name, func(t *testing.T) {
					mustReject(t, p.OnRequestHeaders(context.Background(), req, nil))
				})
			}
		})
	}
}

// Only a missing input or a value that names no allowed Backend falls back. A present value that
// makes the expression fail, such as a header that isn't a number, is always rejected.
func TestOnRequestHeaders_EvaluationErrorsThatAreNotMissingInputsAreRejected(t *testing.T) {
	withBackends(t, map[string]map[string]string{"tenant-7": {}})
	p := newPolicy(t, listMode(`"tenant-" + string(int(request.Headers["x-tenant-no"][0]))`, []string{"tenant-7"},
		map[string]interface{}{"onNoMatch": "fallback", "targetUpstream": "tenant-default"}))
	mustRouteTo(t, p.OnRequestHeaders(context.Background(), request(map[string][]string{"x-tenant-no": {"7"}}), nil), "tenant-7")
	mustTarget(t, p.OnRequestHeaders(context.Background(), request(nil), nil), "tenant-default")
	mustReject(t, p.OnRequestHeaders(context.Background(), request(map[string][]string{"x-tenant-no": {"seven"}}), nil))
}

// The query-parameter expression the policy docs show matches the parameter name at a parameter
// boundary only, and only in the query string: a path without "?" yields no value.
func TestOnRequestHeaders_QueryParameterExpressionMatchesWholeNames(t *testing.T) {
	withBackends(t, map[string]map[string]string{"tenant-b": {}})
	p := newPolicy(t, listMode(queryParameterExpression, []string{"tenant-b"},
		map[string]interface{}{"onNoMatch": "fallback", "targetUpstream": "tenant-default"}))
	at := func(path string) *policy.RequestHeaderContext {
		r := request(nil)
		r.Path = path
		return r
	}
	mustRouteTo(t, p.OnRequestHeaders(context.Background(), at("/orders/items?tenant=tenant-b"), nil), "tenant-b")
	mustRouteTo(t, p.OnRequestHeaders(context.Background(), at("/orders/items?page=2&tenant=tenant-b&sort=asc"), nil), "tenant-b")
	mustRouteTo(t, p.OnRequestHeaders(context.Background(), at("/orders/items?next=/help?view=1&tenant=tenant-b"), nil), "tenant-b")
	for _, path := range []string{"/orders/items?previous_tenant=tenant-b", "/orders/items?page=2", "/orders/items",
		"/orders/items&tenant=tenant-b"} {
		mustTarget(t, p.OnRequestHeaders(context.Background(), at(path), nil), "tenant-default")
	}
}

// queryParameterExpression is the tenant query-parameter example in the policy docs.
const queryParameterExpression = `request.Path.indexOf("?") >= 0 ? ("&" + request.Path.substring(request.Path.indexOf("?") + 1)).split("&tenant=")[1].split("&")[0] : ""`

// Only the CEL errors for an absent key, attribute or list index are missing inputs, and only when
// the message starts with them: an error that quotes a request value containing the same words is
// an evaluation error.
func TestIsMissingInput(t *testing.T) {
	missing := []string{
		"no such key: x-backend",
		"no such attribute(s): request.Headers",
		"index out of bounds: 1",
		"index '3' out of range in list size '2'",
	}
	for _, msg := range missing {
		if !isMissingInput(errors.New(msg)) {
			t.Errorf("isMissingInput(%q) = false, want true", msg)
		}
	}
	notMissing := []string{
		`invalid RFC 3339 timestamp "no such key: x"`,
		`invalid RFC 3339 timestamp "index out of bounds: 1"`,
		"type conversion error from 'string' to 'int'",
		"index 'x' out of range in list size '2' and more",
	}
	for _, msg := range notMissing {
		if isMissingInput(errors.New(msg)) {
			t.Errorf("isMissingInput(%q) = true, want false", msg)
		}
	}
}

// A present header whose value merely contains a missing-input phrase is not a missing input: the
// conversion error that quotes it is rejected, not sent to the fallback.
func TestOnRequestHeaders_AnErrorQuotingTheRequestValueIsNotAMissingInput(t *testing.T) {
	withBackends(t, nil)
	p := newPolicy(t, listMode(`string(timestamp(request.Headers["x-ts"][0]))`, []string{"tenant-a"},
		map[string]interface{}{"onNoMatch": "fallback", "targetUpstream": "tenant-default"}))
	mustTarget(t, p.OnRequestHeaders(context.Background(), request(nil), nil), "tenant-default")
	for _, value := range []string{"no such key", "no such key: x-ts", "index out of bounds: 1"} {
		mustReject(t, p.OnRequestHeaders(context.Background(), request(map[string][]string{"x-ts": {value}}), nil))
	}
}

// wrongTypeGuardExpression is the wrong-type guard in the policy docs: for a tenant that isn't a
// map it makes the expression fail, so the request is rejected even with onNoMatch: fallback,
// while an absent tenant still falls back.
const wrongTypeGuardExpression = `type(request.Metadata["tenant"]) == map ? request.Metadata["tenant"].id : string(int("not a map"))`

// The wrong-type guard the policy docs show tells a value of the wrong type apart from an absent
// one: a string where a map is expected is rejected, an absent key follows onNoMatch.
func TestOnRequestHeaders_WrongTypeGuardFromTheDocs(t *testing.T) {
	withBackends(t, map[string]map[string]string{"tenant-a": {}})
	p := newPolicy(t, listMode(wrongTypeGuardExpression, []string{"tenant-a"},
		map[string]interface{}{"onNoMatch": "fallback", "targetUpstream": "tenant-default"}))
	withMetadata := func(metadata map[string]interface{}) *policy.RequestHeaderContext {
		r := request(nil)
		r.SharedContext = &policy.SharedContext{Metadata: metadata}
		return r
	}
	mustRouteTo(t, p.OnRequestHeaders(context.Background(), withMetadata(map[string]interface{}{"tenant": map[string]interface{}{"id": "tenant-a"}}), nil), "tenant-a")
	mustReject(t, p.OnRequestHeaders(context.Background(), withMetadata(map[string]interface{}{"tenant": "tenant-a"}), nil))
	mustTarget(t, p.OnRequestHeaders(context.Background(), withMetadata(map[string]interface{}{}), nil), "tenant-default")
	mustTarget(t, p.OnRequestHeaders(context.Background(), withMetadata(map[string]interface{}{"tenant": map[string]interface{}{}}), nil), "tenant-default")
}

// withTemplated adds templated Backends (name -> endpoint template) to the store withBackends
// uses, next to a plain Backend tenant-a.
func withTemplated(t *testing.T, templates map[string]string) {
	t.Helper()
	store := policy.NewLazyResourceStore()
	for name, template := range templates {
		if err := store.StoreResource(&policy.LazyResource{
			ID:           name,
			ResourceType: policy.LazyResourceTypeBackend,
			Resource: map[string]interface{}{"name": name, "clusterName": revisionCluster(name), "basePath": "",
				"urlTemplate": template},
		}); err != nil {
			t.Fatal(err)
		}
	}
	if err := store.StoreResource(&policy.LazyResource{
		ID:           "tenant-a",
		ResourceType: policy.LazyResourceTypeBackend,
		Resource:     map[string]interface{}{"name": "tenant-a", "clusterName": revisionCluster("tenant-a"), "basePath": "/v1"},
	}); err != nil {
		t.Fatal(err)
	}
	previous := lookupBackend
	lookupBackend = store.LookupBackend
	t.Cleanup(func() { lookupBackend = previous })
}

const envKeyExpression = `request.Headers["env"][0].lowerAscii()`

func envRequest(values ...string) *policy.RequestHeaderContext {
	if len(values) == 0 {
		return request(map[string][]string{})
	}
	return request(map[string][]string{"env": values})
}

func mustKey(t *testing.T, action policy.RequestHeaderAction, key string) {
	t.Helper()
	mods := mustModify(t, action)
	if mods.BackendKey == nil || *mods.BackendKey != key {
		t.Fatalf("BackendKey = %v, want %q", mods.BackendKey, key)
	}
}

func mustHaveNoKey(t *testing.T, action policy.RequestHeaderAction) {
	t.Helper()
	if mods := mustModify(t, action); mods.BackendKey != nil {
		t.Fatalf("BackendKey = %q, want none", *mods.BackendKey)
	}
}

func TestGetPolicy_BackendKeyExpressionRules(t *testing.T) {
	bad := map[string]map[string]interface{}{
		"alone":                        {"backendKeyExpression": envKeyExpression},
		"with an empty targetUpstream": {"targetUpstream": "", "backendKeyExpression": envKeyExpression},
		"does not compile":             {"targetUpstream": "env-router", "backendKeyExpression": `request.Headers[`},
		"not a string result":          {"targetUpstream": "env-router", "backendKeyExpression": `1 + 1`},
		"too long":                     {"targetUpstream": "env-router", "backendKeyExpression": `"` + strings.Repeat("a", 1023) + `"`},
		"not a string":                 {"targetUpstream": "env-router", "backendKeyExpression": 42},
	}
	for name, params := range bad {
		if _, err := GetPolicy(policy.PolicyMetadata{}, params); err == nil {
			t.Errorf("%s: GetPolicy accepted %v", name, params)
		}
	}
	for name, params := range map[string]map[string]interface{}{
		"with targetUpstream":    {"targetUpstream": "env-router", "backendKeyExpression": envKeyExpression},
		"with backendExpression": expressionMode(map[string]interface{}{"backendKeyExpression": envKeyExpression}),
	} {
		if _, err := GetPolicy(policy.PolicyMetadata{}, params); err != nil {
			t.Errorf("%s: GetPolicy rejected %v: %v", name, params, err)
		}
	}
}

// A fixed targetUpstream that names a templated Backend carries the request's key; the policy
// engine expands it into the host. A request without a valid key goes on without one: the policy
// can't see the API's upstream definitions, and one of that name needs no key. The policy engine
// answers 503 when it routes such a request to the templated Backend.
func TestOnRequestHeaders_TargetUpstreamTemplatedBackend(t *testing.T) {
	withTemplated(t, map[string]string{"env-router": "https://url-{env}.url.fr"})
	p := newPolicy(t, map[string]interface{}{"targetUpstream": "env-router", "backendKeyExpression": envKeyExpression})

	action := p.OnRequestHeaders(context.Background(), envRequest("DEV"), nil)
	mustTarget(t, action, "env-router")
	mustKey(t, action, "dev")

	for name, req := range map[string]*policy.RequestHeaderContext{
		"no env header":     envRequest(),
		"an empty key":      envRequest(""),
		"a dotted key":      envRequest("dev.evil.io"),
		"a key with a port": envRequest("dev:1"),
		"userinfo":          envRequest("x@169.254.169.254"),
		"a label too long":  envRequest(strings.Repeat("a", 60)),
	} {
		t.Run(name, func(t *testing.T) {
			action := p.OnRequestHeaders(context.Background(), req, nil)
			mustTarget(t, action, "env-router")
			mustHaveNoKey(t, action)
		})
	}
}

// The key is evaluated only for a templated Backend: a plain Backend, or an upstream definition
// of the API, is routed as before even when the request has no key.
func TestOnRequestHeaders_TheKeyIsOnlyForATemplatedBackend(t *testing.T) {
	withTemplated(t, map[string]string{"env-router": "https://url-{env}.url.fr"})
	for _, target := range []string{"tenant-a", "alt-upstream"} {
		p := newPolicy(t, map[string]interface{}{"targetUpstream": target, "backendKeyExpression": envKeyExpression})
		action := p.OnRequestHeaders(context.Background(), envRequest(), nil)
		mustTarget(t, action, target)
		mustHaveNoKey(t, action)
	}
}

// A templated Backend chosen by backendExpression gets the key next to its revision pin. Without
// backendKeyExpression, or without a valid key, it can't be reached, so the request is rejected,
// even with onNoMatch: fallback: the Backend matched, so it isn't a no-match. A plain Backend
// chosen the same way needs no key.
func TestOnRequestHeaders_ExpressionChoosesATemplatedBackend(t *testing.T) {
	withTemplated(t, map[string]string{"env-router": "http://env-{env}.testbench:3000"})
	withKey := newPolicy(t, expressionMode(map[string]interface{}{"backendKeyExpression": envKeyExpression}))
	req := request(map[string][]string{"x-backend": {"env-router"}, "env": {"prod"}})
	action := withKey.OnRequestHeaders(context.Background(), req, nil)
	mustRouteTo(t, action, "env-router")
	mustKey(t, action, "prod")

	withoutKey := newPolicy(t, expressionMode(map[string]interface{}{"onNoMatch": "fallback", "targetUpstream": "tenant-default"}))
	mustReject(t, withoutKey.OnRequestHeaders(context.Background(), req, nil))

	badKey := newPolicy(t, expressionMode(map[string]interface{}{"backendKeyExpression": envKeyExpression,
		"onNoMatch": "fallback", "targetUpstream": "tenant-default"}))
	for _, env := range [][]string{nil, {"dev.evil.io"}, {strings.Repeat("a", 60)}} {
		headers := map[string][]string{"x-backend": {"env-router"}}
		if env != nil {
			headers["env"] = env
		}
		mustReject(t, badKey.OnRequestHeaders(context.Background(), request(headers), nil))
	}

	plain := withKey.OnRequestHeaders(context.Background(), request(map[string][]string{"x-backend": {"tenant-a"}}), nil)
	mustRouteTo(t, plain, "tenant-a")
	mustHaveNoKey(t, plain)
}

// withTemplatedHostRule publishes the templated Backend env-router, whose host the network
// access control restricts, and registers a host check for the test: the policy engine registers
// its own at start-up.
func withTemplatedHostRule(t *testing.T, check policy.BackendHostCheck) {
	t.Helper()
	store := policy.NewLazyResourceStore()
	if err := store.StoreResource(&policy.LazyResource{
		ID:           "env-router",
		ResourceType: policy.LazyResourceTypeBackend,
		Resource: map[string]interface{}{"name": "env-router", "clusterName": revisionCluster("env-router"), "basePath": "",
			"urlTemplate": "https://env-{env}.example.com:8443",
			"hostRule":    map[string]interface{}{"mode": "deny", "hostnames": []interface{}{`env-admin\.example\.com`}}},
	}); err != nil {
		t.Fatal(err)
	}
	previous := lookupBackend
	lookupBackend = store.LookupBackend
	t.Cleanup(func() { lookupBackend = previous })
	policy.SetBackendHostCheck(check)
	t.Cleanup(func() { policy.SetBackendHostCheck(nil) })
}

// A templated Backend chosen by backendExpression is routed only when the host its key expands to
// passes the network access control, checked as the policy engine checks it. A refused host gets
// the policy's own rejection, as an unknown Backend does, and never falls back: the Backend
// matched. A fixed targetUpstream is left to the policy engine, which refuses the host itself.
func TestOnRequestHeaders_ExpressionRejectsAKeyWhoseHostIsRefused(t *testing.T) {
	var checked []string
	withTemplatedHostRule(t, func(rule *policy.BackendHostRule, authority string) bool {
		checked = append(checked, authority)
		return authority != "env-admin.example.com:8443"
	})
	p := newPolicy(t, expressionMode(map[string]interface{}{"backendKeyExpression": envKeyExpression,
		"onNoMatch": "fallback", "targetUpstream": "tenant-default"}))
	req := func(env string) *policy.RequestHeaderContext {
		return request(map[string][]string{"x-backend": {"env-router"}, "env": {env}})
	}

	action := p.OnRequestHeaders(context.Background(), req("dev"), nil)
	mustRouteTo(t, action, "env-router")
	mustKey(t, action, "dev")

	refused := p.OnRequestHeaders(context.Background(), req("admin"), nil)
	mustReject(t, refused)
	// An unknown Backend is a no-match, so this policy falls back for it; a refused host doesn't.
	mustTarget(t, p.OnRequestHeaders(context.Background(), request(map[string][]string{"x-backend": {"tenant-missing"}}), nil),
		"tenant-default")
	if got, want := refused.(policy.ImmediateResponse).Body, reject().Body; string(got) != string(want) {
		t.Fatalf("a refused host's body = %s, want the policy's rejection %s", got, want)
	}
	if strings.Join(checked, ",") != "env-dev.example.com:8443,env-admin.example.com:8443" {
		t.Fatalf("checked hosts %v, want each expanded host once", checked)
	}

	fixed := newPolicy(t, map[string]interface{}{"targetUpstream": "env-router", "backendKeyExpression": envKeyExpression})
	action = fixed.OnRequestHeaders(context.Background(), envRequest("admin"), nil)
	mustTarget(t, action, "env-router")
	mustKey(t, action, "admin")

	// Without a registered check, as outside the policy engine, a restricted host is never routed.
	policy.SetBackendHostCheck(nil)
	mustReject(t, p.OnRequestHeaders(context.Background(), req("dev"), nil))
}

// The placeholder is named by the Backend's author; backendKeyExpression fills it whatever its
// name, and {key} still works.
func TestOnRequestHeaders_PlaceholderNamedByTheAuthor(t *testing.T) {
	withTemplated(t, map[string]string{
		"tenant-router": "https://tenant-{tenant}.backends.demo:8443",
		"legacy-router": "https://legacy-{key}.backends.demo",
	})
	p := newPolicy(t, listMode(headerExpression, []string{"tenant-router", "legacy-router"},
		map[string]interface{}{"backendKeyExpression": `request.Headers["tenant"][0].lowerAscii()`}))
	for _, backend := range []string{"tenant-router", "legacy-router"} {
		action := p.OnRequestHeaders(context.Background(), request(map[string][]string{"x-backend": {backend}, "tenant": {"A"}}), nil)
		mustRouteTo(t, action, backend)
		mustKey(t, action, "a")
	}
}

// The key can come from the subscription plan an earlier policy stored, and CEL can restrict the
// keys a caller may use.
func TestOnRequestHeaders_KeyFromPlanMetadataAndARestrictedHeader(t *testing.T) {
	withTemplated(t, map[string]string{"plans": "https://backend-{plan}.internal"})

	plan := newPolicy(t, map[string]interface{}{"targetUpstream": "plans",
		"backendKeyExpression": `request.Metadata["x-wso2-subscription-plan-name"].lowerAscii().replace(" ", "-")`})
	ctx := &policy.RequestHeaderContext{
		SharedContext: &policy.SharedContext{Metadata: map[string]interface{}{"x-wso2-subscription-plan-name": "Gold Plus"}},
		Headers:       policy.NewHeaders(nil),
	}
	mustKey(t, plan.OnRequestHeaders(context.Background(), ctx, nil), "gold-plus")

	restricted := newPolicy(t, map[string]interface{}{"targetUpstream": "plans",
		"backendKeyExpression": `request.Headers["env"][0].matches("^(dev|prod)$") ? request.Headers["env"][0] : ""`})
	mustKey(t, restricted.OnRequestHeaders(context.Background(), envRequest("dev"), nil), "dev")
	// A disallowed value yields no key; the request goes on without one, and the policy engine
	// answers 503 for the templated Backend.
	mustHaveNoKey(t, restricted.OnRequestHeaders(context.Background(), envRequest("qa"), nil))
}

// A null result is not a string, so it is rejected even with onNoMatch fallback: it is not the
// request lacking a value, which is what fallback is for.
func TestOnRequestHeaders_ANullResultIsRejectedNotFallenBackFrom(t *testing.T) {
	withBackends(t, map[string]map[string]string{"tenant-a": {}})
	p := newPolicy(t, listMode(`dyn(null)`, []string{"tenant-a"},
		map[string]interface{}{"onNoMatch": "fallback", "targetUpstream": "tenant-default"}))
	mustReject(t, p.OnRequestHeaders(context.Background(), request(nil), nil))
}

// An evaluation's cost is bounded: comprehensions nested over request values stop at the limit
// and fail closed, whatever onNoMatch says, while an ordinary expression is well within it.
func TestOnRequestHeaders_EvaluationCostIsBounded(t *testing.T) {
	withBackends(t, map[string]map[string]string{"tenant-a": {}})
	headers := map[string][]string{"x-backend": {"tenant-a"}}
	for i := 0; i < 100; i++ {
		headers[fmt.Sprintf("x-filler-%03d", i)] = []string{"v"}
	}
	nested := `request.Headers.map(a, request.Headers.map(b, request.Headers.map(c, a))).size() > 0 ? request.Headers["x-backend"][0] : ""`
	p := newPolicy(t, listMode(nested, []string{"tenant-a"},
		map[string]interface{}{"onNoMatch": "fallback", "targetUpstream": "tenant-default"}))
	mustReject(t, p.OnRequestHeaders(context.Background(), request(headers), nil))

	simple := newPolicy(t, listMode(headerExpression, []string{"tenant-a"}, nil))
	mustRouteTo(t, simple.OnRequestHeaders(context.Background(), request(headers), nil), "tenant-a")
}

// A cancelled request stops its evaluation, which fails closed rather than falling back.
func TestOnRequestHeaders_ACancelledRequestStopsTheEvaluation(t *testing.T) {
	withBackends(t, map[string]map[string]string{"tenant-a": {}})
	headers := map[string][]string{"x-tenant": {"tenant-a"}}
	for i := 0; i < 300; i++ {
		headers[fmt.Sprintf("x-filler-%03d", i)] = []string{"v"}
	}
	expression := `request.Headers.map(a, a).size() > 0 ? request.Headers["x-tenant"][0] : ""`
	p := newPolicy(t, listMode(expression, []string{"tenant-a"},
		map[string]interface{}{"onNoMatch": "fallback", "targetUpstream": "tenant-default"}))
	mustRouteTo(t, p.OnRequestHeaders(context.Background(), request(headers), nil), "tenant-a")

	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	mustReject(t, p.OnRequestHeaders(cancelled, request(headers), nil))
}
