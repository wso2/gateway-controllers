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

package jwtauth

import (
	"context"
	"fmt"
	"testing"
	"time"

	policy "github.com/wso2/api-platform/sdk/core/policy/v1alpha2"
)

func callerParams(t *testing.T, jwksURI string, caller map[string]interface{}) map[string]interface{} {
	t.Helper()
	params := newRemoteParams(jwksURI)
	if caller != nil {
		params["keyManagers"].([]interface{})[0].(map[string]interface{})["caller"] = caller
	}
	return params
}

var auth0Caller = map[string]interface{}{
	"subjectTypeRules": []interface{}{
		map[string]interface{}{"type": "user", "match": []interface{}{map[string]interface{}{"claim": "$.sub_profile", "values": []interface{}{"user"}}}},
	},
	"actorTypeRules": []interface{}{
		map[string]interface{}{"type": "agent", "match": []interface{}{map[string]interface{}{"claim": "$.act.sub_profile", "pattern": "(^| )ai_agent( |$)"}}},
	},
}

func delegatedClaims() map[string]interface{} {
	return map[string]interface{}{
		"iss":         "https://issuer.example.com",
		"sub":         "u-alice",
		"sub_profile": "user",
		"exp":         time.Now().Add(time.Hour).Unix(),
		"act":         map[string]interface{}{"sub": "ag-travel", "sub_profile": "ai_agent"},
	}
}

// Classification through jwt-auth, on a verdict miss and then a hit; the cached verdict is not
// mutated by the per-request clone.
func TestCallerContextSetOnSuccess(t *testing.T) {
	resetJWTAuthSingletonCache(t)
	priv, pub := generateTestKeys(t)
	srv := createJWKSServer(t, pub, "k1")
	defer srv.Close()
	params := callerParams(t, srv.URL+"/jwks.json", auth0Caller)
	token := createRS256TokenWithKid(t, priv, delegatedClaims(), "k1")

	for i, label := range []string{"miss", "hit"} {
		reqCtx, action := executeOnRequestHeaders(t, params, authHeader("Authorization", "Bearer", token))
		assertAuthSuccess(t, reqCtx, action)
		c, ok := policy.ResolveCaller(reqCtx.SharedContext.AuthContext)
		if !ok || c.SubjectType != "user" || c.Actor == nil || c.Actor.Type != "agent" || c.Actor.Subject != "ag-travel" || c.KeyManager != "km-primary" || c.DelegationDepth != 1 {
			t.Fatalf("%s (%d): %+v", label, i, c)
		}
		// The caller carries the layer's own subject and issuer, so it is complete on its own.
		layer := reqCtx.SharedContext.AuthContext
		if c.Subject != layer.Subject || c.Issuer != layer.Issuer || c.User() != "u-alice" || c.Agent() != "ag-travel" || c.ActingType() != policy.CallerTypeAgent {
			t.Fatalf("%s (%d): ids %q/%q, layer %q/%q", label, i, c.Subject, c.Issuer, layer.Subject, layer.Issuer)
		}
		reqCtx.SharedContext.AuthContext.Caller.Actor.Type = "mutated"
	}
}

// With userIdClaim naming another claim, the layer's subject comes from that claim, and the
// caller carries the same value on a verdict miss and a hit.
func TestCallerUserIDClaim(t *testing.T) {
	resetJWTAuthSingletonCache(t)
	priv, pub := generateTestKeys(t)
	srv := createJWKSServer(t, pub, "k1")
	defer srv.Close()
	params := callerParams(t, srv.URL+"/jwks.json", auth0Caller)
	params["userIdClaim"] = "email"
	claims := delegatedClaims()
	claims["email"] = "alice@example.com"
	token := createRS256TokenWithKid(t, priv, claims, "k1")

	for _, label := range []string{"miss", "hit"} {
		reqCtx, action := executeOnRequestHeaders(t, params, authHeader("Authorization", "Bearer", token))
		assertAuthSuccess(t, reqCtx, action)
		layer := reqCtx.SharedContext.AuthContext
		c, ok := policy.ResolveCaller(layer)
		if !ok || layer.Subject != "alice@example.com" || c.Subject != layer.Subject || c.User() != "alice@example.com" || c.Agent() != "ag-travel" {
			t.Fatalf("%s: layer subject %q, caller subject %q, user %q, agent %q", label, layer.Subject, c.Subject, c.User(), c.Agent())
		}
	}
}

// Without a caller block the chain is still filled structurally and every type is unknown.
func TestCallerContextWithoutRules(t *testing.T) {
	resetJWTAuthSingletonCache(t)
	priv, pub := generateTestKeys(t)
	srv := createJWKSServer(t, pub, "k1")
	defer srv.Close()
	params := callerParams(t, srv.URL+"/jwks.json", nil)
	reqCtx, action := executeOnRequestHeaders(t, params, authHeader("Authorization", "Bearer", createRS256TokenWithKid(t, priv, delegatedClaims(), "k1")))
	assertAuthSuccess(t, reqCtx, action)
	c, ok := policy.ResolveCaller(reqCtx.SharedContext.AuthContext)
	if !ok || c.SubjectType != "unknown" || c.Actor == nil || c.Actor.Type != "unknown" || !c.Delegated {
		t.Fatalf("%+v", c)
	}
}

// D14: a refused caller block rejects the tokens its key manager verifies, with 900900.
func TestCallerConfigRefusedRejects(t *testing.T) {
	resetJWTAuthSingletonCache(t)
	priv, pub := generateTestKeys(t)
	srv := createJWKSServer(t, pub, "k1")
	defer srv.Close()
	params := callerParams(t, srv.URL+"/jwks.json", map[string]interface{}{"subjects": []interface{}{}})
	reqCtx, action := executeOnRequestHeaders(t, params, authHeader("Authorization", "Bearer", createRS256TokenWithKid(t, priv, delegatedClaims(), "k1")))
	assertAuthFailure(t, reqCtx, action, 401)
	if ir := action.(policy.ImmediateResponse); ir.Fault == nil || ir.Fault.Code != policy.FaultCodeAuthGeneral {
		t.Fatalf("fault %+v", ir.Fault)
	}
	// The refusal is reported as the policy's own decision, not inferred from the fault text.
	if d := policy.TakeDecisions(reqCtx.SharedContext); len(d) != 1 || d[0].Outcome != policy.DecisionDeny || d[0].Reason != "caller_config_invalid" {
		t.Fatalf("decisions %+v, want one deny caller_config_invalid", d)
	}
}

// D18: two key managers with the same issuer and different rules are both refused.
func TestCallerOverlapRefused(t *testing.T) {
	set := compileCallerSet([]interface{}{
		map[string]interface{}{"name": "a", "issuer": "https://i/", "caller": auth0Caller},
		map[string]interface{}{"name": "b", "issuer": "https://i", "caller": map[string]interface{}{}},
		map[string]interface{}{"name": "c", "issuer": "https://other", "caller": map[string]interface{}{}},
	})
	if !set["a"].refused || !set["b"].refused || set["c"].refused {
		t.Fatalf("%+v", set)
	}
	same := compileCallerSet([]interface{}{
		map[string]interface{}{"name": "a", "issuer": "https://i", "caller": auth0Caller},
		map[string]interface{}{"name": "b", "issuer": "https://i", "caller": auth0Caller},
	})
	if same["a"].refused || same["b"].refused {
		t.Fatal("identical rules do not overlap")
	}
	wild := compileCallerSet([]interface{}{
		map[string]interface{}{"name": "a", "issuer": "https://i"},
		map[string]interface{}{"name": "b", "caller": auth0Caller},
	})
	if !wild["a"].refused || !wild["b"].refused {
		t.Fatal("an issuer-less key manager overlaps every other")
	}
}

// An empty caller table defines no rules, like no table, so two key managers that differ only
// in that are not refused. Real rules against no rules still are.
func TestCallerEmptyTableIsNoRules(t *testing.T) {
	empty := map[string]interface{}{}
	for name, tc := range map[string]struct {
		second  map[string]interface{}
		refused bool
	}{
		"omitted vs omitted": {map[string]interface{}{"name": "b", "issuer": "https://i"}, false},
		"omitted vs {}":      {map[string]interface{}{"name": "b", "issuer": "https://i", "caller": empty}, false},
		"omitted vs rules":   {map[string]interface{}{"name": "b", "issuer": "https://i", "caller": auth0Caller}, true},
	} {
		set := compileCallerSet([]interface{}{map[string]interface{}{"name": "a", "issuer": "https://i"}, tc.second})
		if set["a"].refused != tc.refused || set["b"].refused != tc.refused {
			t.Errorf("%s: refused a=%v b=%v, want %v", name, set["a"].refused, set["b"].refused, tc.refused)
		}
	}
	// Two copies of one name: an empty table is not "caller rules" either.
	dup := compileCallerSet([]interface{}{
		map[string]interface{}{"name": "a", "issuer": "https://i"},
		map[string]interface{}{"name": "a", "issuer": "https://i", "caller": empty},
	})
	if dup["a"].refused {
		t.Error("duplicate name with an empty caller table was refused")
	}
}

// A failed audience check leaves no caller behind (step 7 runs only after every check).
func TestCallerNotSetOnFailure(t *testing.T) {
	resetJWTAuthSingletonCache(t)
	priv, pub := generateTestKeys(t)
	srv := createJWKSServer(t, pub, "k1")
	defer srv.Close()
	params := callerParams(t, srv.URL+"/jwks.json", auth0Caller)
	params["audiences"] = []interface{}{"other-api"}
	reqCtx, action := executeOnRequestHeaders(t, params, authHeader("Authorization", "Bearer", createRS256TokenWithKid(t, priv, delegatedClaims(), "k1")))
	if _, ok := action.(policy.ImmediateResponse); !ok {
		t.Fatalf("expected rejection, got %T", action)
	}
	if reqCtx.SharedContext.AuthContext != nil && reqCtx.SharedContext.AuthContext.Caller != nil {
		t.Fatal("no caller on a rejected request")
	}
}

// Two key managers with one name collapse at verification: with caller rules on either, the name
// is refused; without any caller rules nothing changes.
func TestCallerDuplicateNameRefused(t *testing.T) {
	dup := compileCallerSet([]interface{}{
		map[string]interface{}{"name": "a", "issuer": "https://i", "caller": auth0Caller},
		map[string]interface{}{"name": "a", "issuer": "https://other"},
	})
	if !dup["a"].refused {
		t.Fatal("a duplicated name with caller rules must be refused")
	}
	plain := compileCallerSet([]interface{}{
		map[string]interface{}{"name": "a", "issuer": "https://i"},
		map[string]interface{}{"name": "a", "issuer": "https://i"},
	})
	if plain["a"].refused {
		t.Fatal("duplicates without caller rules keep today's behaviour")
	}
}

// The compiled-set cache evicts its oldest entry instead of discarding every set.
func TestCompiledCallersEvictsOldest(t *testing.T) {
	kms := []interface{}{map[string]interface{}{"name": "a", "issuer": "https://i"}}
	first := fmt.Sprintf("evict-%d-0", time.Now().UnixNano())
	compiledCallers(first, kms)
	for i := 1; i <= maxCompiledCallerSets; i++ {
		compiledCallers(fmt.Sprintf("%s-%d", first, i), kms)
	}
	callerSetsMu.RLock()
	_, firstKept := callerSets[first]
	_, lastKept := callerSets[fmt.Sprintf("%s-%d", first, maxCompiledCallerSets)]
	n := len(callerSets)
	callerSetsMu.RUnlock()
	if firstKept || !lastKept || n != maxCompiledCallerSets {
		t.Fatalf("first kept=%v last kept=%v size=%d", firstKept, lastKept, n)
	}
}

// D18: with two key managers for one issuer, the first in config order verifies the token, every
// time; random map order would pick the wrong one about half the time.
func TestKeyManagerSelectionFollowsConfigOrder(t *testing.T) {
	privateKey, publicKey := generateTestKeys(t)
	_, otherPublic := generateTestKeys(t)
	good := createJWKSServer(t, publicKey, "test-kid")
	defer good.Close()
	bad := createJWKSServer(t, otherPublic, "test-kid")
	defer bad.Close()
	token := createTestToken(t, privateKey, map[string]interface{}{"sub": "u", "iss": "https://same.example.com"})
	km := func(name, url string) map[string]interface{} {
		return map[string]interface{}{"name": name, "issuer": "https://same.example.com",
			"jwks": map[string]interface{}{"remote": map[string]interface{}{"uri": url + "/jwks.json"}}}
	}
	params := map[string]interface{}{
		"headerName": "Authorization", "authHeaderScheme": "Bearer", "onFailureStatusCode": 401,
		"errorMessageFormat": "json", "tokenCaching": false,
		"keyManagers": []interface{}{km("first", good.URL), km("second", bad.URL), km("third", bad.URL)},
	}
	p, err := GetPolicy(policy.PolicyMetadata{}, params)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 30; i++ {
		ctx := createMockRequestHeaderContext(map[string][]string{"authorization": {"Bearer " + token}})
		p.(*JwtAuthPolicy).OnRequestHeaders(context.Background(), ctx, params)
		if ctx.SharedContext.AuthContext == nil || !ctx.SharedContext.AuthContext.Authenticated {
			t.Fatalf("attempt %d: the first key manager in config order must verify", i)
		}
	}
}
