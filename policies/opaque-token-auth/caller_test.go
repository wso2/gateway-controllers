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

package opaquetokenauth

import (
	"net/http"
	"sync/atomic"
	"testing"

	policy "github.com/wso2/api-platform/sdk/core/policy/v1alpha2"
)

var opaqueCaller = map[string]interface{}{
	"subjectTypeRules": []interface{}{map[string]interface{}{"type": "user", "match": []interface{}{map[string]interface{}{"claim": "$.sub_type", "values": []interface{}{"user"}}}}},
	"actorTypeRules":   []interface{}{map[string]interface{}{"type": "agent", "match": []interface{}{map[string]interface{}{"claim": "$.act.kind", "values": []interface{}{"agent"}}}}},
}

func delegatedIntrospection() map[string]interface{} {
	return map[string]interface{}{
		"active": true, "sub": "u-alice", "sub_type": "user", "iss": "https://as.example.com",
		"act": map[string]interface{}{"sub": "ag-travel", "kind": "agent"},
	}
}

// The caller is derived from the introspection response, cached with it (one introspection
// call for two requests), and set on the node after every check passes.
func TestOpaqueCallerContext(t *testing.T) {
	var calls atomic.Int32
	srv := newServer(t, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		activeResponder(delegatedIntrospection())(w, r)
	})
	prov := provider("as", srv.URL, nil)
	prov["caller"] = opaqueCaller
	params := baseParams(prov)
	p := newPolicy()
	for i := 0; i < 2; i++ {
		reqCtx, action := execute(t, p, params, bearerHeader("tok-1"))
		assertSuccess(t, reqCtx, action)
		c, ok := policy.ResolveCaller(reqCtx.SharedContext.AuthContext)
		if !ok || c.SubjectType != policy.CallerTypeUser || c.Actor == nil || c.Actor.Type != policy.CallerTypeAgent || c.KeyManager != "as" {
			t.Fatalf("request %d: %+v", i, c)
		}
		if layer := reqCtx.SharedContext.AuthContext; c.Subject == "" || c.Subject != layer.Subject || c.Issuer != layer.Issuer || c.User() != c.Subject {
			t.Fatalf("request %d: caller ids %q/%q, layer %q/%q", i, c.Subject, c.Issuer, layer.Subject, layer.Issuer)
		}
		reqCtx.SharedContext.AuthContext.Caller.Actor.Type = "mutated"
	}
	if calls.Load() != 1 {
		t.Fatalf("introspection calls = %d, want 1 (cached)", calls.Load())
	}
}

// D14: a refused provider fails the tokens that reach it with 960000; a provider listed before
// it still answers, and other providers' configuration keeps working.
func TestOpaqueRefusedProvider(t *testing.T) {
	good := newServer(t, activeResponder(delegatedIntrospection()))
	inactive := newServer(t, activeResponder(map[string]interface{}{"active": false}))
	bad := provider("bad", good.URL, nil)
	bad["caller"] = map[string]interface{}{"subjects": []interface{}{}}

	// The refused provider is reached: configuration fault, no fall-through to "later".
	p := newPolicy()
	reqCtx, action := execute(t, p, baseParams(provider("first", inactive.URL, nil), bad, provider("later", good.URL, nil)), bearerHeader("tok-2"))
	ir := assertFailure(t, reqCtx, action, 401)
	if ir.Fault == nil || ir.Fault.Code != policy.FaultCodeMediationFailed {
		t.Fatalf("fault %+v", ir.Fault)
	}
	if d := policy.TakeDecisions(reqCtx.SharedContext); len(d) != 1 || d[0].Outcome != policy.DecisionDeny || d[0].Reason != "caller_config_invalid" {
		t.Fatalf("decisions %+v, want one deny caller_config_invalid", d)
	}

	// A provider before it answers active: success, the refused one is never reached.
	p = newPolicy()
	reqCtx, action = execute(t, p, baseParams(provider("first", good.URL, nil), bad), bearerHeader("tok-3"))
	assertSuccess(t, reqCtx, action)
	if d := policy.TakeDecisions(reqCtx.SharedContext); len(d) != 0 {
		t.Fatalf("decisions %+v, want none when the refused provider is never reached", d)
	}
	if c, ok := policy.ResolveCaller(reqCtx.SharedContext.AuthContext); !ok || c.SubjectType != policy.CallerTypeUnknown || c.Actor == nil {
		t.Fatalf("no rules: structural chain, unknown types; got %+v", c)
	}
}

// A failed check leaves no caller behind.
func TestOpaqueCallerNotSetOnFailure(t *testing.T) {
	srv := newServer(t, activeResponder(delegatedIntrospection()))
	prov := provider("as", srv.URL, nil)
	prov["caller"] = opaqueCaller
	params := baseParams(prov)
	params["audiences"] = []interface{}{"other"}
	reqCtx, action := execute(t, newPolicy(), params, bearerHeader("tok-4"))
	assertFailure(t, reqCtx, action, 401)
	if reqCtx.SharedContext.AuthContext != nil && reqCtx.SharedContext.AuthContext.Caller != nil {
		t.Fatal("caller set on a rejected request")
	}
}

// The issuer the gateway compares actors with is the issuer the layer and the caller report:
// the response's iss, else the provider's configured issuer, else none. Checked on a fresh and a
// cached request, with an actor from the token's issuer and one from another issuer.
func TestOpaqueEffectiveIssuer(t *testing.T) {
	for _, tc := range []struct {
		name, respIss, providerIss, want string
	}{
		{"response iss", "https://as.example.com", "https://configured.example", "https://as.example.com"},
		{"configured fallback", "", "https://company.example", "https://company.example"},
		{"no issuer", "", "", ""},
	} {
		actorIssuers := map[string]string{"none": "", "partner": "https://partner.example"}
		if tc.want != "" {
			actorIssuers["same as token"] = tc.want // an explicit iss equal to the effective issuer is local
		}
		for label, actorIss := range actorIssuers {
			t.Run(tc.name+"/actor iss "+label, func(t *testing.T) {
				resp := map[string]interface{}{"active": true, "sub": "u-alice", "sub_type": "user"}
				act := map[string]interface{}{"sub": "ag-travel", "kind": "agent"}
				if actorIss != "" {
					act["iss"] = actorIss
				}
				resp["act"] = act
				if tc.respIss != "" {
					resp["iss"] = tc.respIss
				}
				var calls atomic.Int32
				srv := newServer(t, func(w http.ResponseWriter, r *http.Request) {
					calls.Add(1)
					activeResponder(resp)(w, r)
				})
				prov := provider("as", srv.URL, nil)
				prov["caller"] = opaqueCaller
				if tc.providerIss != "" {
					prov["issuer"] = tc.providerIss
				}
				params := baseParams(prov)
				p := newPolicy()
				// An actor is external only when its iss differs from a known token issuer.
				wantExternal := actorIss != "" && tc.want != "" && actorIss != tc.want
				for i := 0; i < 2; i++ { // fresh, then cached
					reqCtx, action := execute(t, p, params, bearerHeader("tok-iss"))
					assertSuccess(t, reqCtx, action)
					layer := reqCtx.SharedContext.AuthContext
					c, ok := policy.ResolveCaller(layer)
					if !ok || layer.Issuer != tc.want || c.Issuer != tc.want || c.ExternalActor() != wantExternal {
						t.Fatalf("request %d: layer issuer %q, caller issuer %q, external %v; want %q, external %v",
							i, layer.Issuer, c.Issuer, c.ExternalActor(), tc.want, wantExternal)
					}
				}
				if n := calls.Load(); n != 1 {
					t.Fatalf("introspection calls = %d, want 1 (the second request must use the cache)", n)
				}
			})
		}
	}
}

// With userIdClaim naming another claim, the layer's subject comes from that claim, and the
// caller carries the same value on fresh and cached requests.
func TestOpaqueCallerUserIDClaim(t *testing.T) {
	resp := delegatedIntrospection()
	resp["username"] = "alice@example.com"
	srv := newServer(t, activeResponder(resp))
	prov := provider("as", srv.URL, nil)
	prov["caller"] = opaqueCaller
	params := baseParams(prov)
	params["userIdClaim"] = "username"
	p := newPolicy()
	for i := 0; i < 2; i++ {
		reqCtx, action := execute(t, p, params, bearerHeader("tok-uid"))
		assertSuccess(t, reqCtx, action)
		layer := reqCtx.SharedContext.AuthContext
		c, ok := policy.ResolveCaller(layer)
		if !ok || layer.Subject != "alice@example.com" || c.Subject != layer.Subject || c.User() != "alice@example.com" || c.Agent() != "ag-travel" {
			t.Fatalf("request %d: layer subject %q, caller subject %q, user %q, agent %q", i, layer.Subject, c.Subject, c.User(), c.Agent())
		}
	}
}
