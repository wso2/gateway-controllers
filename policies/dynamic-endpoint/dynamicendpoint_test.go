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
	"testing"

	policy "github.com/wso2/api-platform/sdk/core/policy/v1alpha2"
)

func newPolicy(t *testing.T, params map[string]interface{}) *DynamicEndpointPolicy {
	t.Helper()
	p, err := GetPolicy(policy.PolicyMetadata{RouteName: "orders-route"}, params)
	if err != nil {
		t.Fatalf("GetPolicy(%v): %v", params, err)
	}
	return p.(*DynamicEndpointPolicy)
}

func request() *policy.RequestHeaderContext {
	return &policy.RequestHeaderContext{SharedContext: &policy.SharedContext{}, Headers: policy.NewHeaders(nil)}
}

func mustModify(t *testing.T, action policy.RequestHeaderAction) policy.UpstreamRequestHeaderModifications {
	t.Helper()
	mods, ok := action.(policy.UpstreamRequestHeaderModifications)
	if !ok {
		t.Fatalf("expected modifications, got %#v", action)
	}
	return mods
}

// mustTarget expects targetUpstream, named both ways so the policy engine prefers the API's
// upstream definition of that name and otherwise routes to the Backend.
func mustTarget(t *testing.T, action policy.RequestHeaderAction, target string) {
	t.Helper()
	mods := mustModify(t, action)
	if mods.UpstreamName == nil || *mods.UpstreamName != target || mods.BackendName == nil || *mods.BackendName != target {
		t.Fatalf("mods = %#v, want UpstreamName and BackendName %q", mods, target)
	}
	if mods.BackendClusterName != nil || mods.BackendKey != nil {
		t.Fatalf("a fixed target checks no record and carries no key: %#v", mods)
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

func TestGetPolicy_ParameterRules(t *testing.T) {
	bad := map[string]map[string]interface{}{
		"non-string targetUpstream": {"targetUpstream": 3},
		"list targetUpstream":       {"targetUpstream": []interface{}{"alt"}},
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
		{"targetUpstream": nil},
		{},
	}
	for _, params := range good {
		if _, err := GetPolicy(policy.PolicyMetadata{}, params); err != nil {
			t.Errorf("GetPolicy(%v): %v", params, err)
		}
	}
}

// An empty, blank or missing targetUpstream leaves the route's own upstream in place, as in v1.0.
// Space around a name is dropped, so the policy routes to the name the gateway controller reads
// when it decides which Backend the API holds; the name itself is passed on as written.
func TestOnRequestHeaders_TargetUpstreamAsWritten(t *testing.T) {
	for _, params := range []map[string]interface{}{{"targetUpstream": ""}, {"targetUpstream": "  "}, {}} {
		p := newPolicy(t, params)
		mustKeepRoute(t, p.OnRequestHeaders(context.Background(), request(), nil))
	}
	p := newPolicy(t, map[string]interface{}{"targetUpstream": " Alt-Upstream "})
	mustTarget(t, p.OnRequestHeaders(context.Background(), request(), nil), "Alt-Upstream")
}

// targetUpstream keeps its v1.0 meaning when it names one of the API's upstream definitions: the
// policy engine resolves the definition first. Otherwise it names a gateway-wide Backend.
func TestOnRequestHeaders_TargetUpstream(t *testing.T) {
	for _, target := range []string{"alt", "tenant-a"} {
		p := newPolicy(t, map[string]interface{}{"targetUpstream": target})
		mustTarget(t, p.OnRequestHeaders(context.Background(), request(), nil), target)
	}
}

// Each request gets its own copy of the target, so a later policy in the chain that changes the
// value it was handed can't change where the next request goes.
func TestOnRequestHeaders_EachRequestGetsItsOwnTarget(t *testing.T) {
	p := newPolicy(t, map[string]interface{}{"targetUpstream": "tenant-a"})
	first := mustModify(t, p.OnRequestHeaders(context.Background(), request(), nil))
	*first.UpstreamName = "changed"
	mustTarget(t, p.OnRequestHeaders(context.Background(), request(), nil), "tenant-a")
}
