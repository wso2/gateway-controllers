/*
 * Copyright (c) 2025, WSO2 LLC. (https://www.wso2.com).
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

package mcpauthn

import (
	"context"
	"fmt"
	"testing"

	policy "github.com/wso2/api-platform/sdk/core/policy/v1alpha2"
)

// A param outside the allowlist (here `requiredScopes`, which jwt-auth would enforce) is not forwarded,
// and the caller context jwt-auth builds reaches the MCP route.
func TestForwardAllowlistAndCaller(t *testing.T) {
	privateKey, publicKey := generateRSATestKeys(t)
	jwksServer := createMcpTestJWKSServer(t, publicKey, "test-kid")
	defer jwksServer.Close()

	token := createMcpTestToken(t, privateKey, map[string]interface{}{
		"sub": "u-alice",
		"iss": "https://issuer.example.com",
		"act": map[string]interface{}{"sub": "ag-travel", "kind": "agent"},
	})
	p := createTestPolicy()
	ctx := createMockRequestBodyContext(map[string][]string{"authorization": {fmt.Sprintf("Bearer %s", token)}})
	ctx.Method, ctx.Path, ctx.OperationPath = "POST", "/mcp", "/mcp"

	params := map[string]any{
		"headerName":          "Authorization",
		"authHeaderScheme":    "Bearer",
		"onFailureStatusCode": 401,
		"errorMessageFormat":  "json",
		"requiredScopes":      []any{"admin"},
		"keyManagers": []any{map[string]any{
			"name":   "test-issuer",
			"issuer": "https://issuer.example.com",
			"jwks":   map[string]any{"remote": map[string]any{"uri": jwksServer.URL + "/jwks.json"}},
			"caller": map[string]any{
				"actorTypeRules": []any{map[string]any{"type": "agent", "match": []any{map[string]any{"claim": "$.act.kind", "values": []any{"agent"}}}}},
			},
		}},
	}
	action := p.OnRequestBody(context.Background(), ctx, params)
	if ir, ok := action.(policy.ImmediateResponse); ok {
		t.Fatalf("a param outside the allowlist must not reach jwt-auth; got %d", ir.StatusCode)
	}
	c, ok := policy.ResolveCaller(ctx.SharedContext.AuthContext)
	if !ok || c.Actor == nil || c.Actor.Type != policy.CallerTypeAgent || c.Actor.Subject != "ag-travel" {
		t.Fatalf("caller %+v", c)
	}
	// mcp-auth relabels the layer's auth type only, so the caller's ids still match the layer.
	layer := policy.CallerLayer(ctx.SharedContext.AuthContext)
	if layer == nil || layer.AuthType != AuthType || c.Subject == "" || c.Subject != layer.Subject || c.Issuer != layer.Issuer || c.Agent() != "ag-travel" {
		t.Fatalf("caller ids %q/%q, layer %+v", c.Subject, c.Issuer, layer)
	}
}

func TestForwardableJWTParams(t *testing.T) {
	in := map[string]any{"keyManagers": 1, "requiredScopes": 2, "notDeclared": 3, "gatewayUrl": 4, "tools": 5, "cacheMaxSize": 6}
	out := forwardableJWTParams(in)
	if len(out) != 2 || out["keyManagers"] != 1 || out["cacheMaxSize"] != 6 {
		t.Fatalf("%v", out)
	}
	if len(in) != 6 {
		t.Fatal("input mutated")
	}
}

// mcp-auth requires an issuer on every key manager, as it always has. A key manager without
// one is a catch-all in jwt-auth (it accepts any iss), which must not apply to MCP routes.
func TestParseKeyManagersRequiresIssuer(t *testing.T) {
	issuers, kms, err := parseKeyManagers([]any{map[string]any{"name": "a", "issuer": "https://a"}})
	if err != nil || len(issuers) != 1 || issuers[0] != "https://a" || kms["a"] != "https://a" {
		t.Fatalf("%v %v %v", issuers, kms, err)
	}
	for name, km := range map[string]map[string]any{
		"no issuer": {"name": "b"},
		"no name":   {"issuer": "https://a"},
	} {
		if _, _, err := parseKeyManagers([]any{map[string]any{"name": "a", "issuer": "https://a"}, km}); err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
}
