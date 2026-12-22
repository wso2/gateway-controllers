package hmacsigner

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"

	policy "github.com/wso2/api-platform/sdk/core/policy/v1alpha2"
)

// ─── helpers ──────────────────────────────────────────────────────────────────

func makeHeaders(h map[string]string) *policy.Headers {
	m := make(map[string][]string, len(h))
	for k, v := range h {
		m[k] = []string{v}
	}
	return policy.NewHeaders(m)
}

// buildReqCtx builds a RequestContext with the given method, path, headers, body,
// and request ID. Set method/path/requestID to "" when the test does not need them.
// The downstream snapshot mirrors the same method/path/headers so tests that read
// either the live value or the snapshot see the same data.
func buildReqCtx(method, path string, headers map[string]string, body []byte, requestID string) *policy.RequestContext {
	var b *policy.Body
	if body != nil {
		b = &policy.Body{Content: body, Present: true}
	}
	hdrs := makeHeaders(headers)
	return &policy.RequestContext{
		SharedContext: &policy.SharedContext{
			Metadata:  map[string]interface{}{},
			RequestID: requestID,
		},
		Headers: hdrs,
		Method:  method,
		Path:    path,
		Body:    b,
		Downstream: &policy.DownstreamContext{
			Request: &policy.DownstreamRequest{
				Headers: hdrs,
				Method:  method,
				Path:    path,
			},
		},
	}
}

// buildReqCtxMutated builds a RequestContext where the downstream snapshot
// differs from the live values, to test that the policy reads the snapshot.
func buildReqCtxMutated(origMethod, origPath string, origHeaders map[string]string,
	liveMethod, livePath string, liveHeaders map[string]string,
	body []byte,
) *policy.RequestContext {
	var b *policy.Body
	if body != nil {
		b = &policy.Body{Content: body, Present: true}
	}
	return &policy.RequestContext{
		SharedContext: &policy.SharedContext{Metadata: map[string]interface{}{}},
		Headers:       makeHeaders(liveHeaders),
		Method:        liveMethod,
		Path:          livePath,
		Body:          b,
		Downstream: &policy.DownstreamContext{
			Request: &policy.DownstreamRequest{
				Headers: makeHeaders(origHeaders),
				Method:  origMethod,
				Path:    origPath,
			},
		},
	}
}

// newPolicy returns a body-only policy with defaults — matches pre-signedContent behaviour.
func newPolicy(secret string) *HmacSignerPolicy {
	return &HmacSignerPolicy{cfg: PolicyConfig{
		Secret:        secret,
		OutputHeader:  defaultOutputHeader,
		Algorithm:     defaultAlgorithm,
		Encoding:      defaultEncoding,
		SignedContent: []string{tokenBody},
		Delimiter:     defaultDelimiter,
	}}
}

// sig computes the expected HMAC-SHA256-hex over message.
func sig(secret string, message []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(message)
	return hex.EncodeToString(mac.Sum(nil))
}

// getHeader extracts the output header from a RequestAction.
func getHeader(t *testing.T, action policy.RequestAction) string {
	t.Helper()
	mods, ok := action.(policy.UpstreamRequestModifications)
	if !ok {
		t.Fatalf("expected UpstreamRequestModifications, got %T", action)
	}
	return mods.HeadersToSet[defaultOutputHeader]
}

// ─── GetPolicy tests ──────────────────────────────────────────────────────────

func TestGetPolicy_MissingSecret_ReturnsError(t *testing.T) {
	_, err := GetPolicy(policy.PolicyMetadata{}, map[string]interface{}{})
	if err == nil {
		t.Fatal("expected error when secret is missing")
	}
}

func TestGetPolicy_EmptySecret_ReturnsError(t *testing.T) {
	_, err := GetPolicy(policy.PolicyMetadata{}, map[string]interface{}{"secret": "   "})
	if err == nil {
		t.Fatal("expected error for empty/whitespace secret")
	}
}

func TestGetPolicy_Defaults(t *testing.T) {
	p, err := GetPolicy(policy.PolicyMetadata{}, map[string]interface{}{"secret": "test-key"})
	if err != nil {
		t.Fatalf("GetPolicy error: %v", err)
	}
	hp := p.(*HmacSignerPolicy)
	if hp.cfg.Secret != "test-key" {
		t.Errorf("secret: got %q", hp.cfg.Secret)
	}
	if hp.cfg.OutputHeader != defaultOutputHeader {
		t.Errorf("outputHeader: got %q", hp.cfg.OutputHeader)
	}
	if hp.cfg.Algorithm != defaultAlgorithm {
		t.Errorf("algorithm: got %q", hp.cfg.Algorithm)
	}
	if hp.cfg.Encoding != defaultEncoding {
		t.Errorf("encoding: got %q", hp.cfg.Encoding)
	}
	if hp.cfg.Delimiter != defaultDelimiter {
		t.Errorf("delimiter: got %q", hp.cfg.Delimiter)
	}
	if len(hp.cfg.SignedContent) != 1 || hp.cfg.SignedContent[0] != tokenBody {
		t.Errorf("signedContent default: got %v", hp.cfg.SignedContent)
	}
}

func TestGetPolicy_CustomParams(t *testing.T) {
	p, err := GetPolicy(policy.PolicyMetadata{}, map[string]interface{}{
		"secret":        "my-signing-key",
		"outputHeader":  "X-Hmac-Sig",
		"algorithm":     "sha512",
		"encoding":      "base64",
		"delimiter":     "|",
		"signedContent": []interface{}{"method", "path", "body"},
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	hp := p.(*HmacSignerPolicy)
	if hp.cfg.Secret != "my-signing-key" {
		t.Errorf("secret: got %q", hp.cfg.Secret)
	}
	if hp.cfg.OutputHeader != "x-hmac-sig" {
		t.Errorf("outputHeader: got %q", hp.cfg.OutputHeader)
	}
	if hp.cfg.Algorithm != "sha512" {
		t.Errorf("algorithm: got %q", hp.cfg.Algorithm)
	}
	if hp.cfg.Encoding != "base64" {
		t.Errorf("encoding: got %q", hp.cfg.Encoding)
	}
	if hp.cfg.Delimiter != "|" {
		t.Errorf("delimiter: got %q", hp.cfg.Delimiter)
	}
	if len(hp.cfg.SignedContent) != 3 {
		t.Errorf("signedContent len: got %d", len(hp.cfg.SignedContent))
	}
}

func TestGetPolicy_OutputHeaderLowercased(t *testing.T) {
	p, err := GetPolicy(policy.PolicyMetadata{}, map[string]interface{}{
		"secret":       "key",
		"outputHeader": "X-Signature",
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if p.(*HmacSignerPolicy).cfg.OutputHeader != "x-signature" {
		t.Errorf("outputHeader not lowercased")
	}
}

// ─── parseSignedContent tests ─────────────────────────────────────────────────

func TestParseSignedContent_ValidTokens(t *testing.T) {
	cases := [][]interface{}{
		{"body"},
		{"method"},
		{"path"},
		{"query"},
		{"request-id"},
		{"header:x-request-id"},
		{"header:Authorization"},
		{"method", "path", "body"},
		{"method", "path", "query", "header:x-ts", "body"},
	}
	for _, tokens := range cases {
		if _, err := parseSignedContent(tokens); err != nil {
			t.Errorf("parseSignedContent(%v) unexpected error: %v", tokens, err)
		}
	}
}

func TestParseSignedContent_InvalidTokens(t *testing.T) {
	cases := []struct {
		raw interface{}
		msg string
	}{
		{"not-an-array", "not an array"},
		{[]interface{}{}, "empty array"},
		{[]interface{}{"unknown-token"}, "unknown token"},
		{[]interface{}{"header:"}, "empty header name"},
		{[]interface{}{42}, "non-string element"},
		{[]interface{}{"BODY"}, "wrong case"},
	}
	for _, tc := range cases {
		if _, err := parseSignedContent(tc.raw); err == nil {
			t.Errorf("parseSignedContent(%v): expected error (%s)", tc.raw, tc.msg)
		}
	}
}

func TestGetPolicy_InvalidSignedContent_ReturnsError(t *testing.T) {
	_, err := GetPolicy(policy.PolicyMetadata{}, map[string]interface{}{
		"secret":        "key",
		"signedContent": []interface{}{"bad-token"},
	})
	if err == nil {
		t.Fatal("expected error for invalid signedContent")
	}
}

// ─── Mode test ────────────────────────────────────────────────────────────────

func TestMode(t *testing.T) {
	p := newPolicy("secret")
	m := p.Mode()
	if m.RequestHeaderMode != policy.HeaderModeSkip {
		t.Error("expected RequestHeaderMode Skip")
	}
	if m.RequestBodyMode != policy.BodyModeBuffer {
		t.Error("expected RequestBodyMode Buffer")
	}
	if m.ResponseHeaderMode != policy.HeaderModeSkip {
		t.Error("expected ResponseHeaderMode Skip")
	}
	if m.ResponseBodyMode != policy.BodyModeSkip {
		t.Error("expected ResponseBodyMode Skip")
	}
}

// ─── body-only tests (backward-compatibility) ─────────────────────────────────

func TestOnRequestBody_KnownHMAC(t *testing.T) {
	secret := "my-secret"
	body := []byte("hello world")
	p := newPolicy(secret)
	action := p.OnRequestBody(context.Background(), buildReqCtx("", "", map[string]string{}, body, ""), nil)
	got := getHeader(t, action)
	if got != sig(secret, body) {
		t.Errorf("signature mismatch: got %q, want %q", got, sig(secret, body))
	}
}

func TestOnRequestBody_EmptyBody(t *testing.T) {
	p := newPolicy("secret")
	action := p.OnRequestBody(context.Background(), buildReqCtx("", "", map[string]string{}, nil, ""), nil)
	if getHeader(t, action) == "" {
		t.Error("expected signature even for empty body")
	}
}

func TestOnRequestBody_NilContext_NoPanic(t *testing.T) {
	p := newPolicy("secret")
	defer func() {
		if r := recover(); r != nil {
			t.Errorf("panic on nil context: %v", r)
		}
	}()
	p.OnRequestBody(context.Background(), nil, nil)
}

func TestOnRequestBody_DifferentSecrets(t *testing.T) {
	body := []byte("same body")
	ctx := buildReqCtx("", "", map[string]string{}, body, "")
	s1 := getHeader(t, newPolicy("secret-a").OnRequestBody(context.Background(), ctx, nil))
	s2 := getHeader(t, newPolicy("secret-b").OnRequestBody(context.Background(), ctx, nil))
	if s1 == s2 {
		t.Error("different secrets must produce different signatures")
	}
}

func TestOnRequestBody_DifferentBodies(t *testing.T) {
	p := newPolicy("secret")
	s1 := getHeader(t, p.OnRequestBody(context.Background(), buildReqCtx("", "", map[string]string{}, []byte("body-a"), ""), nil))
	s2 := getHeader(t, p.OnRequestBody(context.Background(), buildReqCtx("", "", map[string]string{}, []byte("body-b"), ""), nil))
	if s1 == s2 {
		t.Error("different bodies must produce different signatures")
	}
}

func TestOnRequestBody_Base64Encoding(t *testing.T) {
	p := &HmacSignerPolicy{cfg: PolicyConfig{
		Secret: "s", OutputHeader: defaultOutputHeader,
		Algorithm: "sha256", Encoding: "base64",
		SignedContent: []string{tokenBody}, Delimiter: defaultDelimiter,
	}}
	got := getHeader(t, p.OnRequestBody(context.Background(), buildReqCtx("", "", map[string]string{}, []byte("data"), ""), nil))
	for _, c := range got {
		if !strings.ContainsRune("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=", c) {
			t.Errorf("non-base64 character %q in %q", c, got)
		}
	}
}

func TestOnRequestBody_SHA512_HexLength(t *testing.T) {
	p := &HmacSignerPolicy{cfg: PolicyConfig{
		Secret: "s", OutputHeader: defaultOutputHeader,
		Algorithm: "sha512", Encoding: "hex",
		SignedContent: []string{tokenBody}, Delimiter: defaultDelimiter,
	}}
	got := getHeader(t, p.OnRequestBody(context.Background(), buildReqCtx("", "", map[string]string{}, []byte("data"), ""), nil))
	if len(got) != 128 {
		t.Errorf("sha512 hex digest must be 128 chars, got %d", len(got))
	}
}

func TestOnRequestBody_OutputHeaderIsLowercased(t *testing.T) {
	p := newPolicy("key")
	mods := p.OnRequestBody(context.Background(), buildReqCtx("", "", map[string]string{}, []byte("d"), ""), nil).(policy.UpstreamRequestModifications)
	for k := range mods.HeadersToSet {
		if k != strings.ToLower(k) {
			t.Errorf("header key %q must be lowercase", k)
		}
	}
}

// ─── signedContent token tests ────────────────────────────────────────────────

func TestOnRequestBody_Token_Method(t *testing.T) {
	p := &HmacSignerPolicy{cfg: PolicyConfig{
		Secret: "key", OutputHeader: defaultOutputHeader,
		Algorithm: defaultAlgorithm, Encoding: defaultEncoding,
		SignedContent: []string{tokenMethod}, Delimiter: defaultDelimiter,
	}}
	got := getHeader(t, p.OnRequestBody(context.Background(),
		buildReqCtx("POST", "/api/orders", map[string]string{}, []byte("{}"), ""), nil))
	want := sig("key", []byte("POST"))
	if got != want {
		t.Errorf("method token: got %q, want %q", got, want)
	}
}

func TestOnRequestBody_Token_Method_AlwaysUppercase(t *testing.T) {
	p := &HmacSignerPolicy{cfg: PolicyConfig{
		Secret: "key", OutputHeader: defaultOutputHeader,
		Algorithm: defaultAlgorithm, Encoding: defaultEncoding,
		SignedContent: []string{tokenMethod}, Delimiter: defaultDelimiter,
	}}
	got := getHeader(t, p.OnRequestBody(context.Background(),
		buildReqCtx("get", "/", map[string]string{}, nil, ""), nil))
	want := sig("key", []byte("GET"))
	if got != want {
		t.Errorf("method token: lowercase method must be uppercased: got %q, want %q", got, want)
	}
}

func TestOnRequestBody_Token_Path(t *testing.T) {
	// No APIContext set — path is used as-is (minus the query string).
	p := &HmacSignerPolicy{cfg: PolicyConfig{
		Secret: "key", OutputHeader: defaultOutputHeader,
		Algorithm: defaultAlgorithm, Encoding: defaultEncoding,
		SignedContent: []string{tokenPath}, Delimiter: defaultDelimiter,
	}}
	got := getHeader(t, p.OnRequestBody(context.Background(),
		buildReqCtx("GET", "/orders?limit=10", map[string]string{}, nil, ""), nil))
	want := sig("key", []byte("/orders"))
	if got != want {
		t.Errorf("path token (no context): got %q, want %q", got, want)
	}
}

func TestOnRequestBody_Token_Path_ContextStripped(t *testing.T) {
	// APIContext "/api" is stripped from the downstream path before signing.
	// The backend receives "/orders", not "/api/orders".
	p := &HmacSignerPolicy{cfg: PolicyConfig{
		Secret: "key", OutputHeader: defaultOutputHeader,
		Algorithm: defaultAlgorithm, Encoding: defaultEncoding,
		SignedContent: []string{tokenPath}, Delimiter: defaultDelimiter,
	}}
	ctx := buildReqCtx("GET", "/api/orders?limit=10", map[string]string{}, nil, "")
	ctx.SharedContext.APIContext = "/api"
	got := getHeader(t, p.OnRequestBody(context.Background(), ctx, nil))
	want := sig("key", []byte("/orders"))
	if got != want {
		t.Errorf("path token (context stripped): got %q, want %q", got, want)
	}
}

func TestOnRequestBody_Token_Path_PercentEncodingPreserved(t *testing.T) {
	// Percent-encoding in the path is preserved — /a%2Fb and /a/b must differ.
	p := &HmacSignerPolicy{cfg: PolicyConfig{
		Secret: "key", OutputHeader: defaultOutputHeader,
		Algorithm: defaultAlgorithm, Encoding: defaultEncoding,
		SignedContent: []string{tokenPath}, Delimiter: defaultDelimiter,
	}}
	got1 := getHeader(t, p.OnRequestBody(context.Background(),
		buildReqCtx("GET", "/a%2Fb", map[string]string{}, nil, ""), nil))
	got2 := getHeader(t, p.OnRequestBody(context.Background(),
		buildReqCtx("GET", "/a/b", map[string]string{}, nil, ""), nil))
	if got1 == got2 {
		t.Error("path token: /a%%2Fb and /a/b must produce different signatures")
	}
}

func TestOnRequestBody_Token_Path_SpaceEncoded(t *testing.T) {
	// /a%20b must be signed as-is, not decoded to /a b.
	p := &HmacSignerPolicy{cfg: PolicyConfig{
		Secret: "key", OutputHeader: defaultOutputHeader,
		Algorithm: defaultAlgorithm, Encoding: defaultEncoding,
		SignedContent: []string{tokenPath}, Delimiter: defaultDelimiter,
	}}
	got := getHeader(t, p.OnRequestBody(context.Background(),
		buildReqCtx("GET", "/a%20b", map[string]string{}, nil, ""), nil))
	want := sig("key", []byte("/a%20b"))
	if got != want {
		t.Errorf("path token: /a%%20b signed as %q, want %q (decoded form would be %q)", got, want, sig("key", []byte("/a b")))
	}
}

func TestOnRequestBody_Token_Path_AccentEncoded(t *testing.T) {
	// /caf%C3%A9 must be signed as-is, not decoded to /café — percent-encoded paths must not be decoded before signing.
	p := &HmacSignerPolicy{cfg: PolicyConfig{
		Secret: "key", OutputHeader: defaultOutputHeader,
		Algorithm: defaultAlgorithm, Encoding: defaultEncoding,
		SignedContent: []string{tokenPath}, Delimiter: defaultDelimiter,
	}}
	got := getHeader(t, p.OnRequestBody(context.Background(),
		buildReqCtx("GET", "/caf%C3%A9", map[string]string{}, nil, ""), nil))
	want := sig("key", []byte("/caf%C3%A9"))
	if got != want {
		t.Errorf("path token: /caf%%C3%%A9 signed as %q, want %q (decoded form would be %q)", got, want, sig("key", []byte("/café")))
	}
}

func TestOnRequestBody_Token_Query(t *testing.T) {
	p := &HmacSignerPolicy{cfg: PolicyConfig{
		Secret: "key", OutputHeader: defaultOutputHeader,
		Algorithm: defaultAlgorithm, Encoding: defaultEncoding,
		SignedContent: []string{tokenQuery}, Delimiter: defaultDelimiter,
	}}
	got := getHeader(t, p.OnRequestBody(context.Background(),
		buildReqCtx("GET", "/api/orders?limit=10&page=2", map[string]string{}, nil, ""), nil))
	want := sig("key", []byte("limit=10&page=2"))
	if got != want {
		t.Errorf("query token: got %q, want %q", got, want)
	}
}

func TestOnRequestBody_Token_Query_AbsentQuery(t *testing.T) {
	p := &HmacSignerPolicy{cfg: PolicyConfig{
		Secret: "key", OutputHeader: defaultOutputHeader,
		Algorithm: defaultAlgorithm, Encoding: defaultEncoding,
		SignedContent: []string{tokenQuery}, Delimiter: defaultDelimiter,
	}}
	got := getHeader(t, p.OnRequestBody(context.Background(),
		buildReqCtx("GET", "/api/orders", map[string]string{}, nil, ""), nil))
	want := sig("key", []byte(""))
	if got != want {
		t.Errorf("absent query must be empty string: got %q, want %q", got, want)
	}
}

func TestOnRequestBody_Token_Header(t *testing.T) {
	p := &HmacSignerPolicy{cfg: PolicyConfig{
		Secret: "key", OutputHeader: defaultOutputHeader,
		Algorithm: defaultAlgorithm, Encoding: defaultEncoding,
		SignedContent: []string{"header:x-request-id"}, Delimiter: defaultDelimiter,
	}}
	got := getHeader(t, p.OnRequestBody(context.Background(),
		buildReqCtx("POST", "/", map[string]string{"x-request-id": "abc-123"}, []byte("{}"), ""), nil))
	want := sig("key", []byte("abc-123"))
	if got != want {
		t.Errorf("header token: got %q, want %q", got, want)
	}
}

func TestOnRequestBody_Token_Header_Absent(t *testing.T) {
	p := &HmacSignerPolicy{cfg: PolicyConfig{
		Secret: "key", OutputHeader: defaultOutputHeader,
		Algorithm: defaultAlgorithm, Encoding: defaultEncoding,
		SignedContent: []string{"header:x-missing"}, Delimiter: defaultDelimiter,
	}}
	got := getHeader(t, p.OnRequestBody(context.Background(),
		buildReqCtx("GET", "/", map[string]string{}, nil, ""), nil))
	want := sig("key", []byte(""))
	if got != want {
		t.Errorf("absent header must be empty string: got %q, want %q", got, want)
	}
}

func TestOnRequestBody_Token_RequestID(t *testing.T) {
	p := &HmacSignerPolicy{cfg: PolicyConfig{
		Secret: "key", OutputHeader: defaultOutputHeader,
		Algorithm: defaultAlgorithm, Encoding: defaultEncoding,
		SignedContent: []string{tokenRequestID}, Delimiter: defaultDelimiter,
	}}
	got := getHeader(t, p.OnRequestBody(context.Background(),
		buildReqCtx("GET", "/", map[string]string{}, nil, "req-id-xyz"), nil))
	want := sig("key", []byte("req-id-xyz"))
	if got != want {
		t.Errorf("request-id token: got %q, want %q", got, want)
	}
}

// ─── combined signedContent tests ─────────────────────────────────────────────

func TestOnRequestBody_Combined_MethodPathBody(t *testing.T) {
	secret := "key"
	method := "POST"
	path := "/api/orders"
	body := []byte(`{"amount":100}`)

	p := &HmacSignerPolicy{cfg: PolicyConfig{
		Secret: secret, OutputHeader: defaultOutputHeader,
		Algorithm: defaultAlgorithm, Encoding: defaultEncoding,
		SignedContent: []string{tokenMethod, tokenPath, tokenBody},
		Delimiter:     "\n",
	}}
	got := getHeader(t, p.OnRequestBody(context.Background(),
		buildReqCtx(method, path, map[string]string{}, body, ""), nil))

	canonical := strings.Join([]string{method, path, string(body)}, "\n")
	want := sig(secret, []byte(canonical))
	if got != want {
		t.Errorf("combined method+path+body: got %q, want %q", got, want)
	}
}

func TestOnRequestBody_Combined_CustomDelimiter(t *testing.T) {
	secret := "key"
	p := &HmacSignerPolicy{cfg: PolicyConfig{
		Secret: secret, OutputHeader: defaultOutputHeader,
		Algorithm: defaultAlgorithm, Encoding: defaultEncoding,
		SignedContent: []string{tokenMethod, tokenBody},
		Delimiter:     "|",
	}}
	got := getHeader(t, p.OnRequestBody(context.Background(),
		buildReqCtx("POST", "/", map[string]string{}, []byte("data"), ""), nil))
	want := sig(secret, []byte("POST|data"))
	if got != want {
		t.Errorf("custom delimiter: got %q, want %q", got, want)
	}
}

func TestOnRequestBody_Combined_EmptyDelimiter(t *testing.T) {
	secret := "key"
	p := &HmacSignerPolicy{cfg: PolicyConfig{
		Secret: secret, OutputHeader: defaultOutputHeader,
		Algorithm: defaultAlgorithm, Encoding: defaultEncoding,
		SignedContent: []string{tokenMethod, tokenPath},
		Delimiter:     "",
	}}
	got := getHeader(t, p.OnRequestBody(context.Background(),
		buildReqCtx("GET", "/health", map[string]string{}, nil, ""), nil))
	want := sig(secret, []byte("GET/health"))
	if got != want {
		t.Errorf("empty delimiter (concatenation): got %q, want %q", got, want)
	}
}

// Different paths in the combined content produce different signatures.
func TestOnRequestBody_Combined_PathChangesSignature(t *testing.T) {
	p := &HmacSignerPolicy{cfg: PolicyConfig{
		Secret: "key", OutputHeader: defaultOutputHeader,
		Algorithm: defaultAlgorithm, Encoding: defaultEncoding,
		SignedContent: []string{tokenMethod, tokenPath, tokenBody},
		Delimiter:     "\n",
	}}
	body := []byte("same")
	s1 := getHeader(t, p.OnRequestBody(context.Background(), buildReqCtx("POST", "/a", map[string]string{}, body, ""), nil))
	s2 := getHeader(t, p.OnRequestBody(context.Background(), buildReqCtx("POST", "/b", map[string]string{}, body, ""), nil))
	if s1 == s2 {
		t.Error("different paths must produce different signatures")
	}
}

// ─── downstream snapshot test ─────────────────────────────────────────────────

// TestOnRequestBody_UsesDownstreamSnapshot verifies that method and path are read
// from the pre-mutation downstream snapshot, not the (possibly mutated) live values.
func TestOnRequestBody_UsesDownstreamSnapshot(t *testing.T) {
	secret := "key"
	origMethod := "POST"
	origPath := "/original"

	p := &HmacSignerPolicy{cfg: PolicyConfig{
		Secret: secret, OutputHeader: defaultOutputHeader,
		Algorithm: defaultAlgorithm, Encoding: defaultEncoding,
		SignedContent: []string{tokenMethod, tokenPath},
		Delimiter:     "\n",
	}}

	// Live values differ from the snapshot (simulating an earlier policy mutation).
	reqCtx := buildReqCtxMutated(
		origMethod, origPath, map[string]string{},
		"GET", "/mutated-by-earlier-policy", map[string]string{},
		nil,
	)
	got := getHeader(t, p.OnRequestBody(context.Background(), reqCtx, nil))
	want := sig(secret, []byte(strings.Join([]string{origMethod, origPath}, "\n")))
	if got != want {
		t.Errorf("snapshot: got %q, want %q (should use original, not mutated values)", got, want)
	}
}

// TestOnRequestBody_Token_Header_LiveValue verifies that header:<name> is read from
// the live request, not the downstream snapshot. This covers the case where an earlier
// policy (e.g. header-transform) sets a header the backend should trust: the signature
// must cover the value the backend receives, not the client's original value.
func TestOnRequestBody_Token_Header_LiveValue(t *testing.T) {
	secret := "key"
	p := &HmacSignerPolicy{cfg: PolicyConfig{
		Secret: secret, OutputHeader: defaultOutputHeader,
		Algorithm: defaultAlgorithm, Encoding: defaultEncoding,
		SignedContent: []string{"header:x-gw-tenant"},
		Delimiter:     defaultDelimiter,
	}}

	// Downstream snapshot: client sent x-gw-tenant: evil (or absent).
	// Live headers: upstream policy set x-gw-tenant: tenant-a.
	reqCtx := buildReqCtxMutated(
		"POST", "/", map[string]string{"x-gw-tenant": "evil"},
		"POST", "/", map[string]string{"x-gw-tenant": "tenant-a"},
		nil,
	)
	got := getHeader(t, p.OnRequestBody(context.Background(), reqCtx, nil))
	want := sig(secret, []byte("tenant-a"))
	if got != want {
		t.Errorf("header token: got %q, want %q (should use live value 'tenant-a', not snapshot value 'evil')", got, want)
	}
}

// ─── security: empty-delimiter ambiguity ──────────────────────────────────────

func TestGetPolicy_EmptyDelimiter_SingleComponent_OK(t *testing.T) {
	// A single signed component with delimiter "" is unambiguous — no boundary to confuse.
	_, err := GetPolicy(policy.PolicyMetadata{}, map[string]interface{}{
		"secret":        "key",
		"delimiter":     "",
		"signedContent": []interface{}{"body"},
	})
	if err != nil {
		t.Fatalf("unexpected error for single component with empty delimiter: %v", err)
	}
}

func TestGetPolicy_EmptyDelimiter_MultipleComponents_ReturnsError(t *testing.T) {
	// Two or more components with delimiter "" allow bytes to be shuffled across the
	// boundary without changing the concatenated string — the same signature validates
	// two different requests.
	_, err := GetPolicy(policy.PolicyMetadata{}, map[string]interface{}{
		"secret":        "key",
		"delimiter":     "",
		"signedContent": []interface{}{"method", "path"},
	})
	if err == nil {
		t.Fatal("expected error: empty delimiter with multiple signed components is ambiguous")
	}
}

// ─── security: duplicate signed header ───────────────────────────────────────

// makeMultiValueHeaders builds a Headers object where one header carries multiple values.
func makeMultiValueHeaders(key string, vals []string, rest map[string]string) *policy.Headers {
	m := make(map[string][]string, len(rest)+1)
	m[key] = vals
	for k, v := range rest {
		m[k] = []string{v}
	}
	return policy.NewHeaders(m)
}

func TestOnRequestBody_DuplicateSignedHeader_Rejected(t *testing.T) {
	p := &HmacSignerPolicy{cfg: PolicyConfig{
		Secret: "key", OutputHeader: defaultOutputHeader,
		Algorithm: defaultAlgorithm, Encoding: defaultEncoding,
		SignedContent: []string{"header:x-tenant-id"},
		Delimiter:     defaultDelimiter,
	}}

	// x-tenant-id appears twice — signing only the first value while forwarding both
	// means a backend reading the second value verifies a string the gateway never signed.
	reqCtx := &policy.RequestContext{
		SharedContext: &policy.SharedContext{Metadata: map[string]interface{}{}},
		Headers:       makeMultiValueHeaders("x-tenant-id", []string{"tenant-a", "tenant-b"}, map[string]string{}),
		Body:          nil,
		Downstream: &policy.DownstreamContext{
			Request: &policy.DownstreamRequest{
				Headers: makeMultiValueHeaders("x-tenant-id", []string{"tenant-a", "tenant-b"}, map[string]string{}),
				Method:  "GET",
				Path:    "/",
			},
		},
	}

	action := p.OnRequestBody(context.Background(), reqCtx, nil)
	if _, ok := action.(policy.ImmediateResponse); !ok {
		t.Fatalf("expected ImmediateResponse for duplicate signed header, got %T", action)
	}
	resp := action.(policy.ImmediateResponse)
	if resp.StatusCode != 400 {
		t.Errorf("expected status 400, got %d", resp.StatusCode)
	}
}

func TestOnRequestBody_DuplicateUnsignedHeader_Passes(t *testing.T) {
	// A header that appears twice but is NOT in signedContent must not trigger the check.
	p := &HmacSignerPolicy{cfg: PolicyConfig{
		Secret: "key", OutputHeader: defaultOutputHeader,
		Algorithm: defaultAlgorithm, Encoding: defaultEncoding,
		SignedContent: []string{tokenBody},
		Delimiter:     defaultDelimiter,
	}}

	reqCtx := &policy.RequestContext{
		SharedContext: &policy.SharedContext{Metadata: map[string]interface{}{}},
		Headers:       makeMultiValueHeaders("x-forwarded-for", []string{"1.2.3.4", "5.6.7.8"}, map[string]string{}),
		Body:          &policy.Body{Content: []byte("data"), Present: true},
		Downstream: &policy.DownstreamContext{
			Request: &policy.DownstreamRequest{
				Headers: makeMultiValueHeaders("x-forwarded-for", []string{"1.2.3.4", "5.6.7.8"}, map[string]string{}),
				Method:  "GET",
				Path:    "/",
			},
		},
	}

	action := p.OnRequestBody(context.Background(), reqCtx, nil)
	if _, ok := action.(policy.UpstreamRequestModifications); !ok {
		t.Fatalf("expected UpstreamRequestModifications for non-signed duplicate header, got %T", action)
	}
}

func TestGetPolicy_SignedHeaderMatchesOutputHeader_ReturnsError(t *testing.T) {
	// signing the output header is self-defeating: the policy overwrites it after signing
	_, err := GetPolicy(policy.PolicyMetadata{}, map[string]interface{}{
		"secret":        "key",
		"outputHeader":  "x-signature",
		"signedContent": []interface{}{"header:x-signature"},
	})
	if err == nil {
		t.Fatal("expected error: signedContent token names the output header")
	}
}

func TestGetPolicy_SignedHeaderMatchesOutputHeader_CaseInsensitive(t *testing.T) {
	_, err := GetPolicy(policy.PolicyMetadata{}, map[string]interface{}{
		"secret":        "key",
		"outputHeader":  "X-Signature",        // will be lowercased to x-signature
		"signedContent": []interface{}{"header:X-Signature"},
	})
	if err == nil {
		t.Fatal("expected error: case-insensitive match on output header name")
	}
}
