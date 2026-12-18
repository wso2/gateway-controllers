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

package consentenforcement

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/lestrrat-go/jwx/v2/jwa"
	"github.com/lestrrat-go/jwx/v2/jws"
	policy "github.com/wso2/api-platform/sdk/core/policy/v1alpha2"
)

// --- fixtures -------------------------------------------------------------

func writeSigningKey(t *testing.T) (path string, key *rsa.PrivateKey) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	path = filepath.Join(t.TempDir(), "signing-key.pem")
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	return path, key
}

// bearer builds an unsigned-but-well-formed JWT. This policy reads claims
// without verifying it, so the signature is irrelevant.
func bearer(t *testing.T, claims map[string]any) string {
	t.Helper()
	payload, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	seg := func(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }
	return "Bearer " + seg([]byte(`{"alg":"none","typ":"JWT"}`)) + "." + seg(payload) + ".sig"
}

// stubConsentService records what the policy sent and replies with `reply`.
type capture struct {
	authorization string
	contentType   string
	accept        string
	claims        map[string]any
}

func stubConsentService(t *testing.T, reply map[string]any, got *capture) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		got.authorization = r.Header.Get("Authorization")
		got.contentType = r.Header.Get("Content-Type")
		got.accept = r.Header.Get("Accept")

		if msg, err := jws.Parse(body); err == nil {
			_ = json.Unmarshal(msg.Payload(), &got.claims)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(reply)
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

func params(t *testing.T, keyPath, serviceURL string, extra map[string]interface{}) map[string]interface{} {
	p := map[string]interface{}{
		"consentIdClaimName":                 "consent_id",
		"consentServiceBaseUrl":              serviceURL,
		"consentServiceBasicAuthCredentials": "YWRtaW46YWRtaW4=",
		"signingKeyPath":                     keyPath,
		"apiContext":                         "/open-banking/v3.1/aisp",
	}
	for k, v := range extra {
		p[k] = v
	}
	return p
}

func newPolicy(t *testing.T, p map[string]interface{}) *ConsentEnforcementPolicy {
	t.Helper()
	inst, err := GetPolicy(policy.PolicyMetadata{APIName: "Accounts"}, p)
	if err != nil {
		t.Fatalf("GetPolicy: %v", err)
	}
	return inst.(*ConsentEnforcementPolicy)
}

func reqCtx(method, path, auth string, body []byte, extraHeaders map[string][]string) *policy.RequestContext {
	h := map[string][]string{}
	if auth != "" {
		h["authorization"] = []string{auth}
	}
	for k, v := range extraHeaders {
		h[k] = v
	}
	return &policy.RequestContext{
		Headers: policy.NewHeaders(h),
		Body:    &policy.Body{Content: body, Present: len(body) > 0, EndOfStream: true},
		Method:  method,
		Path:    path,
	}
}

func assertRejected(t *testing.T, action policy.RequestAction, status int, description string) {
	t.Helper()
	resp, ok := action.(policy.ImmediateResponse)
	if !ok {
		t.Fatalf("expected ImmediateResponse, got %T", action)
	}
	if resp.StatusCode != status {
		t.Errorf("status = %d, want %d", resp.StatusCode, status)
	}
	var b map[string]string
	if err := json.Unmarshal(resp.Body, &b); err != nil {
		t.Fatalf("body is not JSON: %v", err)
	}
	if b["title"] != errTitle {
		t.Errorf("title = %q, want %q", b["title"], errTitle)
	}
	if description != "" && b["description"] != description {
		t.Errorf("description = %q, want %q", b["description"], description)
	}
}

// --- the happy path -------------------------------------------------------

func TestValidConsentForwardsRequest(t *testing.T) {
	keyPath, _ := writeSigningKey(t)
	got := &capture{}
	url := stubConsentService(t, map[string]any{"isValid": true}, got)
	p := params(t, keyPath, url, nil)

	action := newPolicy(t, p).OnRequestBody(context.Background(),
		reqCtx("POST", "/open-banking/v3.1/aisp/accounts",
			bearer(t, map[string]any{"consent_id": "c-123", "sub": "user-1", "client_id": "cli-9"}),
			[]byte(`{"Data":{"Permissions":["ReadAccountsDetail"]}}`), nil),
		p)

	mods, ok := action.(policy.UpstreamRequestModifications)
	if !ok {
		t.Fatalf("expected UpstreamRequestModifications, got %T", action)
	}
	if mods.Body != nil {
		t.Error("body must pass through untouched when no modifiedPayload is returned")
	}
}

// The headers and claim set the consent service receives are the contract.
func TestValidationRequestContents(t *testing.T) {
	keyPath, _ := writeSigningKey(t)
	got := &capture{}
	url := stubConsentService(t, map[string]any{"isValid": true}, got)
	p := params(t, keyPath, url, nil)

	newPolicy(t, p).OnRequestBody(context.Background(),
		reqCtx("POST", "/open-banking/v3.1/aisp/accounts/abc-1",
			bearer(t, map[string]any{"consent_id": "c-123", "sub": "user-1", "client_id": "cli-9"}),
			[]byte(`{"Data":{"x":1}}`), nil),
		p)

	if got.authorization != "Basic YWRtaW46YWRtaW4=" {
		t.Errorf("Authorization = %q", got.authorization)
	}
	if got.contentType != "application/jwt" {
		t.Errorf("Content-Type = %q, want application/jwt", got.contentType)
	}
	if got.accept != "application/json" {
		t.Errorf("Accept = %q, want application/json", got.accept)
	}

	want := map[string]any{
		tagConsentID:       "c-123",
		tagUserID:          "user-1",
		tagClientID:        "cli-9",
		tagElectedResource: "/accounts/abc-1",
	}
	for k, v := range want {
		if got.claims[k] != v {
			t.Errorf("claim %s = %#v, want %#v", k, got.claims[k], v)
		}
	}
	rp, ok := got.claims[tagResourceParams].(map[string]any)
	if !ok {
		t.Fatalf("resourceParams = %#v", got.claims[tagResourceParams])
	}
	if rp[tagHTTPMethod] != "POST" || rp[tagContext] != "/open-banking/v3.1/aisp" {
		t.Errorf("resourceParams = %#v", rp)
	}
	if rp[tagResource] != "/open-banking/v3.1/aisp/accounts/abc-1" {
		t.Errorf("resource = %#v", rp[tagResource])
	}
	body, ok := got.claims[tagBody].(map[string]any)
	if !ok || body["Data"] == nil {
		t.Errorf("body claim = %#v", got.claims[tagBody])
	}
	if hdrs, ok := got.claims[tagHeaders].(map[string]any); !ok || hdrs["authorization"] == nil {
		t.Errorf("headers claim = %#v", got.claims[tagHeaders])
	}
}

func TestModifiedPayloadReplacesBody(t *testing.T) {
	keyPath, _ := writeSigningKey(t)
	got := &capture{}

	t.Run("object", func(t *testing.T) {
		url := stubConsentService(t, map[string]any{
			"isValid": true, "modifiedPayload": map[string]any{"Data": "replaced"}}, got)
		p := params(t, keyPath, url, nil)
		action := newPolicy(t, p).OnRequestBody(context.Background(),
			reqCtx("POST", "/open-banking/v3.1/aisp/accounts",
				bearer(t, map[string]any{"consent_id": "c"}), []byte(`{"Data":"original"}`), nil), p)
		mods := action.(policy.UpstreamRequestModifications)
		if !strings.Contains(string(mods.Body), `"replaced"`) {
			t.Errorf("body = %s", mods.Body)
		}
	})

	// A JSON string holding JSON must be unwrapped; forwarding it as-is
	// would forward the quoted string.
	t.Run("json inside a string", func(t *testing.T) {
		url := stubConsentService(t, map[string]any{
			"isValid": true, "modifiedPayload": `{"Data":"from-string"}`}, got)
		p := params(t, keyPath, url, nil)
		action := newPolicy(t, p).OnRequestBody(context.Background(),
			reqCtx("POST", "/open-banking/v3.1/aisp/accounts",
				bearer(t, map[string]any{"consent_id": "c"}), []byte(`{"Data":"original"}`), nil), p)
		mods := action.(policy.UpstreamRequestModifications)
		if string(mods.Body) != `{"Data":"from-string"}` {
			t.Errorf("body = %s, want unwrapped JSON", mods.Body)
		}
	})
}

func TestConsentInformationBecomesAHeader(t *testing.T) {
	keyPath, _ := writeSigningKey(t)
	got := &capture{}
	url := stubConsentService(t, map[string]any{
		"isValid": true, "consentInformation": "eyJhbGciOiJub25lIn0"}, got)
	p := params(t, keyPath, url, nil)

	action := newPolicy(t, p).OnRequestBody(context.Background(),
		reqCtx("GET", "/open-banking/v3.1/aisp/accounts",
			bearer(t, map[string]any{"consent_id": "c"}), nil, nil), p)

	mods := action.(policy.UpstreamRequestModifications)
	if mods.HeadersToSet[defaultInfoHeader] != "eyJhbGciOiJub25lIn0" {
		t.Errorf("%s = %q", defaultInfoHeader, mods.HeadersToSet[defaultInfoHeader])
	}
}

// --- denial and failure ---------------------------------------------------

func TestInvalidConsentUsesTheServicesError(t *testing.T) {
	keyPath, _ := writeSigningKey(t)
	got := &capture{}
	url := stubConsentService(t, map[string]any{
		"isValid":      false,
		"errorCode":    "Forbidden",
		"errorMessage": "Consent is expired",
		"httpCode":     403,
	}, got)
	p := params(t, keyPath, url, nil)

	action := newPolicy(t, p).OnRequestBody(context.Background(),
		reqCtx("GET", "/open-banking/v3.1/aisp/accounts",
			bearer(t, map[string]any{"consent_id": "c"}), nil, nil), p)

	assertRejected(t, action, 403, "Consent is expired")
}

// A MISSING isValid is a service fault (500), not a denial -- the policy checks
// for null before the true/false branch.
func TestMissingIsValidIsAServiceFault(t *testing.T) {
	keyPath, _ := writeSigningKey(t)
	got := &capture{}
	for name, reply := range map[string]map[string]any{
		"absent": {"somethingElse": 1},
		"null":   {"isValid": nil},
	} {
		t.Run(name, func(t *testing.T) {
			url := stubConsentService(t, reply, got)
			p := params(t, keyPath, url, nil)
			action := newPolicy(t, p).OnRequestBody(context.Background(),
				reqCtx("GET", "/open-banking/v3.1/aisp/accounts",
					bearer(t, map[string]any{"consent_id": "c"}), nil, nil), p)
			assertRejected(t, action, 500, "Unexpected error occurred at the consent validation service")
		})
	}
}

func TestUnreachableServiceIsA500(t *testing.T) {
	keyPath, _ := writeSigningKey(t)
	got := &capture{}
	url := stubConsentService(t, map[string]any{"isValid": true}, got)
	p := params(t, keyPath, url, nil)
	inst := newPolicy(t, p)

	// Point at a closed port after construction so GetPolicy still succeeds.
	p["consentServiceBaseUrl"] = "http://127.0.0.1:1"
	action := inst.OnRequestBody(context.Background(),
		reqCtx("GET", "/open-banking/v3.1/aisp/accounts",
			bearer(t, map[string]any{"consent_id": "c"}), nil, nil), p)

	assertRejected(t, action, 500, "Unexpected error occurred at the consent validation service")
}

func TestConsentIDExtractionFailures(t *testing.T) {
	keyPath, _ := writeSigningKey(t)
	got := &capture{}
	url := stubConsentService(t, map[string]any{"isValid": true}, got)
	p := params(t, keyPath, url, nil)
	inst := newPolicy(t, p)

	t.Run("no authorization header", func(t *testing.T) {
		assertRejected(t, inst.OnRequestBody(context.Background(),
			reqCtx("GET", "/x", "", nil, nil), p), 401,
			"consent_id claim is not found in the JWT token")
	})

	t.Run("basic credentials are skipped", func(t *testing.T) {
		assertRejected(t, inst.OnRequestBody(context.Background(),
			reqCtx("GET", "/x", "Basic YWRtaW46YWRtaW4=", nil, nil), p), 401,
			"consent_id claim is not found in the JWT token")
	})

	t.Run("claim absent from the token", func(t *testing.T) {
		assertRejected(t, inst.OnRequestBody(context.Background(),
			reqCtx("GET", "/x", bearer(t, map[string]any{"sub": "u"}), nil, nil), p), 401,
			"consent_id claim is not found in the JWT token")
	})

	t.Run("claim present but blank", func(t *testing.T) {
		assertRejected(t, inst.OnRequestBody(context.Background(),
			reqCtx("GET", "/x", bearer(t, map[string]any{"consent_id": "  "}), nil, nil), p), 401,
			"consent_id claim is not found in the JWT token")
	})

	t.Run("undecodable payload segment", func(t *testing.T) {
		assertRejected(t, inst.OnRequestBody(context.Background(),
			reqCtx("GET", "/x", "Bearer aaa.!!!not-base64!!!.ccc", nil, nil), p), 400,
			"Failed to decode the JWT token payload. The token may be malformed or corrupted")
	})
}

func TestInvalidJSONBodyIsRejected(t *testing.T) {
	keyPath, _ := writeSigningKey(t)
	got := &capture{}
	url := stubConsentService(t, map[string]any{"isValid": true}, got)
	p := params(t, keyPath, url, nil)

	assertRejected(t, newPolicy(t, p).OnRequestBody(context.Background(),
		reqCtx("POST", "/open-banking/v3.1/aisp/accounts",
			bearer(t, map[string]any{"consent_id": "c"}), []byte("{not json"), nil), p),
		400, "Invalid JSON payload")
}

// --- client id resolution -------------------------------------------------

func TestClientIDPrefersTheHeaderFromExtractClientID(t *testing.T) {
	keyPath, _ := writeSigningKey(t)
	got := &capture{}
	url := stubConsentService(t, map[string]any{"isValid": true}, got)
	p := params(t, keyPath, url, nil)

	newPolicy(t, p).OnRequestBody(context.Background(),
		reqCtx("GET", "/open-banking/v3.1/aisp/accounts",
			bearer(t, map[string]any{"consent_id": "c", "client_id": "from-token"}), nil,
			map[string][]string{"x-wso2-client-id": {"from-header"}}), p)

	if got.claims[tagClientID] != "from-header" {
		t.Errorf("clientId = %#v, want from-header", got.claims[tagClientID])
	}
}

func TestClientIDFallsBackToTokenClaims(t *testing.T) {
	keyPath, _ := writeSigningKey(t)
	got := &capture{}
	url := stubConsentService(t, map[string]any{"isValid": true}, got)
	p := params(t, keyPath, url, nil)

	newPolicy(t, p).OnRequestBody(context.Background(),
		reqCtx("GET", "/open-banking/v3.1/aisp/accounts",
			bearer(t, map[string]any{"consent_id": "c", "azp": "from-azp"}), nil, nil), p)

	if got.claims[tagClientID] != "from-azp" {
		t.Errorf("clientId = %#v, want from-azp", got.claims[tagClientID])
	}
}

// --- configuration --------------------------------------------------------

func TestGetPolicyValidatesConfig(t *testing.T) {
	keyPath, _ := writeSigningKey(t)
	got := &capture{}
	url := stubConsentService(t, map[string]any{"isValid": true}, got)

	cases := []struct {
		name    string
		mutate  func(map[string]interface{})
		wantErr bool
	}{
		{"valid", func(map[string]interface{}) {}, false},
		{"missing consentIdClaimName", func(p map[string]interface{}) { delete(p, "consentIdClaimName") }, true},
		{"missing base url", func(p map[string]interface{}) { delete(p, "consentServiceBaseUrl") }, true},
		{"relative base url", func(p map[string]interface{}) { p["consentServiceBaseUrl"] = "consent:9443" }, true},
		{"missing credentials", func(p map[string]interface{}) { delete(p, "consentServiceBasicAuthCredentials") }, true},
		{"missing signing key", func(p map[string]interface{}) { delete(p, "signingKeyPath") }, true},
		{"unreadable signing key", func(p map[string]interface{}) { p["signingKeyPath"] = "/nope/key.pem" }, true},
		{"endpoint without a slash", func(p map[string]interface{}) { p["consentValidateEndpoint"] = "api/validate" }, true},
		{"bad algorithm", func(p map[string]interface{}) { p["signingAlgorithm"] = "HS256" }, true},
		{"zero timeout", func(p map[string]interface{}) { p["timeoutMs"] = 0 }, true},
		{"custom algorithm", func(p map[string]interface{}) { p["signingAlgorithm"] = "PS256" }, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := params(t, keyPath, url, nil)
			tc.mutate(p)
			_, err := GetPolicy(policy.PolicyMetadata{}, p)
			if (err != nil) != tc.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tc.wantErr)
			}
		})
	}
}

// The signed JWT must use RS512 with typ=JWT, which is what the service expects.
func TestSignedJWTHeader(t *testing.T) {
	keyPath, key := writeSigningKey(t)
	signed, err := signValidationRequest(map[string]any{"a": "b"}, key, "RS512")
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	_ = keyPath

	msg, err := jws.Parse([]byte(signed))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	sig := msg.Signatures()[0]
	if sig.ProtectedHeaders().Algorithm() != jwa.RS512 {
		t.Errorf("alg = %v, want RS512", sig.ProtectedHeaders().Algorithm())
	}
	if sig.ProtectedHeaders().Type() != "JWT" {
		t.Errorf("typ = %q, want JWT", sig.ProtectedHeaders().Type())
	}
	// And it must verify against the public half.
	if _, err := jws.Verify([]byte(signed), jws.WithKey(jwa.RS512, key.Public())); err != nil {
		t.Errorf("signature does not verify: %v", err)
	}
}

func TestElectedResource(t *testing.T) {
	cases := []struct{ path, ctx, want string }{
		{"/open-banking/v3.1/aisp/accounts", "/open-banking/v3.1/aisp", "/accounts"},
		{"/open-banking/v3.1/aisp/accounts/a-1/balances", "/open-banking/v3.1/aisp", "/accounts/a-1/balances"},
		{"/open-banking/v3.1/aisp", "/open-banking/v3.1/aisp", "/"},
		{"/open-banking/v3.1/aisp/accounts?x=1", "/open-banking/v3.1/aisp", "/accounts"},
		{"/accounts", "", "/accounts"},
		{"/other/accounts", "/open-banking/v3.1/aisp", "/other/accounts"},
	}
	for _, tc := range cases {
		if got := electedResource(tc.path, tc.ctx); got != tc.want {
			t.Errorf("electedResource(%q, %q) = %q, want %q", tc.path, tc.ctx, got, tc.want)
		}
	}
}

func TestModeBuffersTheRequestBodyOnly(t *testing.T) {
	keyPath, _ := writeSigningKey(t)
	got := &capture{}
	url := stubConsentService(t, map[string]any{"isValid": true}, got)
	m := newPolicy(t, params(t, keyPath, url, nil)).Mode()
	if m.RequestBodyMode != policy.BodyModeBuffer {
		t.Errorf("RequestBodyMode = %q, want BUFFER", m.RequestBodyMode)
	}
	if m.ResponseBodyMode != policy.BodyModeSkip {
		t.Errorf("ResponseBodyMode = %q, want SKIP", m.ResponseBodyMode)
	}
}

// The token must be read from the client request as it ARRIVED, not from the
// live headers a header-phase policy may already have rewritten. Every
// header-phase policy runs before any body-phase policy, so on the Accounts
// chain set-headers has replaced Authorization with the gateway's own Basic
// credential by the time this policy executes.
func TestTokenIsReadFromTheDownstreamSnapshot(t *testing.T) {
	keyPath, _ := writeSigningKey(t)
	got := &capture{}
	url := stubConsentService(t, map[string]any{"isValid": true}, got)
	p := params(t, keyPath, url, nil)

	clientToken := bearer(t, map[string]any{"consent_id": "from-client", "sub": "user-1"})

	ctx := reqCtx("GET", "/open-banking/v3.1/aisp/accounts", "", nil, nil)
	// Live headers: what set-headers left behind.
	ctx.Headers = policy.NewHeaders(map[string][]string{
		"authorization": {"Basic aXNfYWRtaW5Ad3NvMi5jb206d3NvMjEyMw=="},
	})
	// Snapshot: the client request as it arrived.
	ctx.Downstream = &policy.DownstreamContext{
		Request: &policy.DownstreamRequest{
			Headers: policy.NewHeaders(map[string][]string{"authorization": {clientToken}}),
			Path:    "/open-banking/v3.1/aisp/accounts",
			Method:  "GET",
		},
	}

	action := newPolicy(t, p).OnRequestBody(context.Background(), ctx, p)
	if _, ok := action.(policy.UpstreamRequestModifications); !ok {
		t.Fatalf("expected the request to pass, got %T", action)
	}
	if got.claims[tagConsentID] != "from-client" {
		t.Errorf("consentId = %#v, want from-client (the snapshot, not the live header)",
			got.claims[tagConsentID])
	}
}

// With no snapshot the live headers are still used, so the policy works on a
// route where the gateway supplies none.
func TestFallsBackToLiveHeadersWithoutASnapshot(t *testing.T) {
	keyPath, _ := writeSigningKey(t)
	got := &capture{}
	url := stubConsentService(t, map[string]any{"isValid": true}, got)
	p := params(t, keyPath, url, nil)

	action := newPolicy(t, p).OnRequestBody(context.Background(),
		reqCtx("GET", "/open-banking/v3.1/aisp/accounts",
			bearer(t, map[string]any{"consent_id": "live"}), nil, nil), p)

	if _, ok := action.(policy.UpstreamRequestModifications); !ok {
		t.Fatalf("expected the request to pass, got %T", action)
	}
	if got.claims[tagConsentID] != "live" {
		t.Errorf("consentId = %#v, want live", got.claims[tagConsentID])
	}
}
