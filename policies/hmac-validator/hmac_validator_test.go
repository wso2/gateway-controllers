/*
 * Copyright (c) 2026, WSO2 LLC. (http://www.wso2.com) All Rights Reserved.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package hmacvalidator

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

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

func buildReqCtx(headers map[string]string, body []byte, requestID string) *policy.RequestContext {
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
		Method:  "POST",
		Path:    "/api/v1/resource",
		Body:    b,
		Downstream: &policy.DownstreamContext{
			Request: &policy.DownstreamRequest{
				Headers: hdrs,
				Method:  "POST",
				Path:    "/api/v1/resource",
			},
		},
	}
}

// sig computes HMAC-SHA256 over message with the given key and returns base64.
func sig(key, message string) string {
	h := hmac.New(sha256.New, []byte(key))
	h.Write([]byte(message))
	return base64.StdEncoding.EncodeToString(h.Sum(nil))
}

// sigHex computes HMAC-SHA256 and returns hex.
func sigHex(key, message string) string {
	h := hmac.New(sha256.New, []byte(key))
	h.Write([]byte(message))
	return hex.EncodeToString(h.Sum(nil))
}

// defaultCanonical builds the canonical string for the default signedContent (no delimiter).
func defaultCanonical(body, contentType, requestID string) string {
	return body + contentType + strconv.Itoa(len([]byte(body))) + requestID
}

// defaultPolicy returns a validator with two key entries and default settings.
func defaultPolicy() *HmacValidatorPolicy {
	return &HmacValidatorPolicy{
		cfg: PolicyConfig{
			KeyMap: map[string][]byte{
				"key-alpha": []byte("secret-alpha"),
				"key-beta":  []byte("secret-beta"),
			},
			SignatureHeader: defaultSignatureHeader,
			KeyHeader:       defaultKeyHeader,
			Algorithm:       defaultAlgorithm,
			Encoding:        defaultEncoding,
			SignedContent:   []string{tokenBody, "header:Content-Type", tokenBodyLength, "header:X-Request-Id"},
			Delimiter:       defaultDelimiter,
		},
	}
}

// isImmediate returns the ImmediateResponse if the action is one, plus ok.
func isImmediate(a policy.RequestAction) (policy.ImmediateResponse, bool) {
	r, ok := a.(policy.ImmediateResponse)
	return r, ok
}

// ─── tests ────────────────────────────────────────────────────────────────────

func TestOnRequestBody_ValidSignature(t *testing.T) {
	p := defaultPolicy()
	body := []byte(`{"amount":100}`)
	ct := "application/json"
	rid := "abc-123"
	canonical := defaultCanonical(string(body), ct, rid)
	signature := sig("secret-alpha", canonical)

	reqCtx := buildReqCtx(map[string]string{
		"key":          "key-alpha",
		"x-signature":  signature,
		"Content-Type": ct,
		"X-Request-Id": rid,
	}, body, rid)

	action := p.OnRequestBody(context.Background(), reqCtx, nil)
	if _, ok := isImmediate(action); ok {
		t.Fatal("expected pass-through, got ImmediateResponse")
	}
}

func TestOnRequestBody_ValidSignature_SecondKey(t *testing.T) {
	p := defaultPolicy()
	body := []byte(`{"order":"XYZ"}`)
	ct := "application/json"
	rid := "req-456"
	canonical := defaultCanonical(string(body), ct, rid)
	signature := sig("secret-beta", canonical)

	reqCtx := buildReqCtx(map[string]string{
		"key":          "key-beta",
		"x-signature":  signature,
		"Content-Type": ct,
		"X-Request-Id": rid,
	}, body, rid)

	action := p.OnRequestBody(context.Background(), reqCtx, nil)
	if _, ok := isImmediate(action); ok {
		t.Fatal("expected pass-through, got ImmediateResponse")
	}
}

func TestOnRequestBody_MissingKeyHeader(t *testing.T) {
	p := defaultPolicy()
	reqCtx := buildReqCtx(map[string]string{
		"x-signature":  "whatever",
		"Content-Type": "application/json",
		"X-Request-Id": "rid",
	}, []byte(`{}`), "rid")

	action := p.OnRequestBody(context.Background(), reqCtx, nil)
	r, ok := isImmediate(action)
	if !ok {
		t.Fatal("expected ImmediateResponse, got pass-through")
	}
	if r.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", r.StatusCode)
	}
}

func TestOnRequestBody_UnknownKey(t *testing.T) {
	p := defaultPolicy()
	reqCtx := buildReqCtx(map[string]string{
		"key":          "key-unknown",
		"x-signature":  "whatever",
		"Content-Type": "application/json",
		"X-Request-Id": "rid",
	}, []byte(`{}`), "rid")

	action := p.OnRequestBody(context.Background(), reqCtx, nil)
	r, ok := isImmediate(action)
	if !ok {
		t.Fatal("expected ImmediateResponse, got pass-through")
	}
	if r.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", r.StatusCode)
	}
}

func TestOnRequestBody_MissingSignatureHeader(t *testing.T) {
	p := defaultPolicy()
	reqCtx := buildReqCtx(map[string]string{
		"key":          "key-alpha",
		"Content-Type": "application/json",
		"X-Request-Id": "rid",
	}, []byte(`{}`), "rid")

	action := p.OnRequestBody(context.Background(), reqCtx, nil)
	r, ok := isImmediate(action)
	if !ok {
		t.Fatal("expected ImmediateResponse, got pass-through")
	}
	if r.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", r.StatusCode)
	}
}

func TestOnRequestBody_WrongSignature(t *testing.T) {
	p := defaultPolicy()
	body := []byte(`{"amount":100}`)
	reqCtx := buildReqCtx(map[string]string{
		"key":          "key-alpha",
		"x-signature":  "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		"Content-Type": "application/json",
		"X-Request-Id": "rid",
	}, body, "rid")

	action := p.OnRequestBody(context.Background(), reqCtx, nil)
	r, ok := isImmediate(action)
	if !ok {
		t.Fatal("expected ImmediateResponse, got pass-through")
	}
	if r.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", r.StatusCode)
	}
}

func TestOnRequestBody_WrongKey(t *testing.T) {
	p := defaultPolicy()
	body := []byte(`{"amount":100}`)
	ct := "application/json"
	rid := "rid-789"
	canonical := defaultCanonical(string(body), ct, rid)
	// Sign with beta secret but claim key-alpha.
	signature := sig("secret-beta", canonical)

	reqCtx := buildReqCtx(map[string]string{
		"key":          "key-alpha",
		"x-signature":  signature,
		"Content-Type": ct,
		"X-Request-Id": rid,
	}, body, rid)

	action := p.OnRequestBody(context.Background(), reqCtx, nil)
	r, ok := isImmediate(action)
	if !ok {
		t.Fatal("expected ImmediateResponse, got pass-through")
	}
	if r.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", r.StatusCode)
	}
}

func TestOnRequestBody_BodyLength_IsComputedNotHeader(t *testing.T) {
	// body-length must be computed from body bytes, not from a Content-Length header.
	p := defaultPolicy()
	body := []byte(`{"x":"hello"}`) // 13 bytes
	ct := "application/json"
	rid := "rid-len"

	// Canonical uses actual byte length (13), regardless of Content-Length header value.
	canonical := string(body) + ct + "13" + rid
	signature := sig("secret-alpha", canonical)

	reqCtx := buildReqCtx(map[string]string{
		"key":            "key-alpha",
		"x-signature":    signature,
		"Content-Type":   ct,
		"X-Request-Id":   rid,
		"Content-Length": "999", // deliberately wrong — must be ignored
	}, body, rid)

	action := p.OnRequestBody(context.Background(), reqCtx, nil)
	if _, ok := isImmediate(action); ok {
		t.Fatal("expected pass-through (body-length from bytes), got 401")
	}
}

func TestOnRequestBody_EmptyBody(t *testing.T) {
	p := defaultPolicy()
	ct := "application/json"
	rid := "rid-empty"
	// Empty body: body="", body-length="0".
	canonical := "" + ct + "0" + rid
	signature := sig("secret-alpha", canonical)

	reqCtx := buildReqCtx(map[string]string{
		"key":          "key-alpha",
		"x-signature":  signature,
		"Content-Type": ct,
		"X-Request-Id": rid,
	}, []byte{}, rid)

	action := p.OnRequestBody(context.Background(), reqCtx, nil)
	if _, ok := isImmediate(action); ok {
		t.Fatal("expected pass-through for empty body, got 401")
	}
}

func TestOnRequestBody_NilBody(t *testing.T) {
	p := defaultPolicy()
	ct := "application/json"
	rid := "rid-nil"
	// nil body treated as absent: body="", body-length="0".
	canonical := "" + ct + "0" + rid
	signature := sig("secret-alpha", canonical)

	reqCtx := buildReqCtx(map[string]string{
		"key":          "key-alpha",
		"x-signature":  signature,
		"Content-Type": ct,
		"X-Request-Id": rid,
	}, nil, rid)

	action := p.OnRequestBody(context.Background(), reqCtx, nil)
	if _, ok := isImmediate(action); ok {
		t.Fatal("expected pass-through for nil body, got 401")
	}
}

func TestOnRequestBody_HexEncoding(t *testing.T) {
	p := &HmacValidatorPolicy{
		cfg: PolicyConfig{
			KeyMap:          map[string][]byte{"k": []byte("s")},
			SignatureHeader: "x-signature",
			KeyHeader:       "key",
			Algorithm:       "sha256",
			Encoding:        "hex",
			SignedContent:   []string{tokenBody},
			Delimiter:       "",
		},
	}
	body := []byte("hello")
	signature := sigHex("s", "hello")

	reqCtx := buildReqCtx(map[string]string{
		"key":         "k",
		"x-signature": signature,
	}, body, "")

	action := p.OnRequestBody(context.Background(), reqCtx, nil)
	if _, ok := isImmediate(action); ok {
		t.Fatal("expected pass-through for hex encoding, got 401")
	}
}

func TestOnRequestBody_CustomDelimiter(t *testing.T) {
	p := &HmacValidatorPolicy{
		cfg: PolicyConfig{
			KeyMap:          map[string][]byte{"k": []byte("s")},
			SignatureHeader: "x-signature",
			KeyHeader:       "key",
			Algorithm:       "sha256",
			Encoding:        "base64",
			SignedContent:   []string{tokenBody, "header:Content-Type"},
			Delimiter:       "\n",
		},
	}
	body := []byte(`{"v":1}`)
	ct := "application/json"
	canonical := string(body) + "\n" + ct
	signature := sig("s", canonical)

	reqCtx := buildReqCtx(map[string]string{
		"key":          "k",
		"x-signature":  signature,
		"Content-Type": ct,
	}, body, "")

	action := p.OnRequestBody(context.Background(), reqCtx, nil)
	if _, ok := isImmediate(action); ok {
		t.Fatal("expected pass-through for custom delimiter, got 401")
	}
}

func TestOnRequestBody_NilContext(t *testing.T) {
	p := defaultPolicy()
	action := p.OnRequestBody(context.Background(), nil, nil)
	resp, ok := isImmediate(action)
	if !ok {
		t.Fatal("expected deny response for nil context, got pass-through")
	}
	if resp.StatusCode != 500 {
		t.Fatalf("expected 500 for nil context, got %d", resp.StatusCode)
	}
}

func TestGetPolicy_MissingKeys(t *testing.T) {
	_, err := GetPolicy(policy.PolicyMetadata{}, map[string]interface{}{})
	if err == nil {
		t.Fatal("expected error when keys is missing")
	}
}

func TestGetPolicy_EmptyKeys(t *testing.T) {
	_, err := GetPolicy(policy.PolicyMetadata{}, map[string]interface{}{
		"keys": []interface{}{},
	})
	if err == nil {
		t.Fatal("expected error when keys is empty")
	}
}

func TestGetPolicy_InvalidSignedContent(t *testing.T) {
	_, err := GetPolicy(policy.PolicyMetadata{}, map[string]interface{}{
		"keys": []interface{}{
			map[string]interface{}{"name": "k", "secret": "s"},
		},
		"signedContent": []interface{}{"unknown-token"},
	})
	if err == nil {
		t.Fatal("expected error for unknown token in signedContent")
	}
}

func TestGetPolicy_ValidMinimal(t *testing.T) {
	pol, err := GetPolicy(policy.PolicyMetadata{}, map[string]interface{}{
		"keys": []interface{}{
			map[string]interface{}{"name": "k", "secret": "s"},
		},
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if pol == nil {
		t.Fatal("expected non-nil policy")
	}
}

// ─── secretEncoding tests ─────────────────────────────────────────────────────

func TestSecretEncoding_UTF8Default_Passes(t *testing.T) {
	// No secretEncoding → raw UTF-8 bytes (default). Existing behaviour unchanged.
	params := map[string]interface{}{
		"keys": []interface{}{
			map[string]interface{}{"name": "k1", "secret": "my-secret"},
			// secretEncoding omitted → utf8
		},
	}
	pol, err := GetPolicy(policy.PolicyMetadata{}, params)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	v := pol.(*HmacValidatorPolicy)
	if string(v.cfg.KeyMap["k1"]) != "my-secret" {
		t.Errorf("expected raw UTF-8 bytes for utf8 encoding")
	}
}

func TestSecretEncoding_Base64_DecodedCorrectly(t *testing.T) {
	// Store the secret as base64; the policy decodes it and uses the raw bytes for HMAC.
	rawSecret := "binary\x00key\xFF"
	b64Secret := base64.StdEncoding.EncodeToString([]byte(rawSecret))

	params := map[string]interface{}{
		"keys": []interface{}{
			map[string]interface{}{"name": "k1", "secret": b64Secret, "secretEncoding": "base64"},
		},
	}
	pol, err := GetPolicy(policy.PolicyMetadata{}, params)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	v := pol.(*HmacValidatorPolicy)
	if string(v.cfg.KeyMap["k1"]) != rawSecret {
		t.Errorf("base64 secret not decoded correctly")
	}
}

func TestSecretEncoding_Base64_ValidSignature(t *testing.T) {
	// End-to-end: secret stored as base64 in config, client uses decoded raw bytes.
	rawSecret := "my-binary-key"
	b64Secret := base64.StdEncoding.EncodeToString([]byte(rawSecret))

	params := map[string]interface{}{
		"keys": []interface{}{
			map[string]interface{}{"name": "k1", "secret": b64Secret, "secretEncoding": "base64"},
		},
	}
	pol, _ := GetPolicy(policy.PolicyMetadata{}, params)
	p := pol.(*HmacValidatorPolicy)

	body := []byte(`{"amount":1}`)
	ct := "application/json"
	rid := "rid-b64"
	canonical := defaultCanonical(string(body), ct, rid)
	// Client signs with the decoded raw bytes (not the base64 string).
	sig := base64.StdEncoding.EncodeToString(computeHMACBytes("sha256", []byte(rawSecret), []byte(canonical)))

	ctx := buildReqCtx(map[string]string{
		"key":          "k1",
		"x-signature":  sig,
		"Content-Type": ct,
		"X-Request-Id": rid,
	}, body, rid)
	action := p.OnRequestBody(context.Background(), ctx, nil)
	if _, isImm := isImmediate(action); isImm {
		t.Error("expected pass-through for base64-encoded secret")
	}
}

func TestSecretEncoding_Hex_DecodedCorrectly(t *testing.T) {
	rawSecret := []byte{0xDE, 0xAD, 0xBE, 0xEF}
	hexSecret := hex.EncodeToString(rawSecret)

	params := map[string]interface{}{
		"keys": []interface{}{
			map[string]interface{}{"name": "k1", "secret": hexSecret, "secretEncoding": "hex"},
		},
	}
	pol, err := GetPolicy(policy.PolicyMetadata{}, params)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	v := pol.(*HmacValidatorPolicy)
	if string(v.cfg.KeyMap["k1"]) != string(rawSecret) {
		t.Errorf("hex secret not decoded correctly")
	}
}

func TestSecretEncoding_InvalidBase64_Error(t *testing.T) {
	params := map[string]interface{}{
		"keys": []interface{}{
			map[string]interface{}{"name": "k1", "secret": "not!!valid==base64", "secretEncoding": "base64"},
		},
	}
	_, err := GetPolicy(policy.PolicyMetadata{}, params)
	if err == nil {
		t.Fatal("expected error for invalid base64 secret")
	}
}

func TestSecretEncoding_InvalidHex_Error(t *testing.T) {
	params := map[string]interface{}{
		"keys": []interface{}{
			map[string]interface{}{"name": "k1", "secret": "ZZZZ", "secretEncoding": "hex"},
		},
	}
	_, err := GetPolicy(policy.PolicyMetadata{}, params)
	if err == nil {
		t.Fatal("expected error for invalid hex secret")
	}
}

func TestSecretEncoding_MixedKeys(t *testing.T) {
	// Different keys can use different encodings in the same policy.
	params := map[string]interface{}{
		"keys": []interface{}{
			map[string]interface{}{"name": "utf8-key", "secret": "plain-secret"},
			map[string]interface{}{"name": "b64-key", "secret": base64.StdEncoding.EncodeToString([]byte("decoded-secret")), "secretEncoding": "base64"},
		},
	}
	pol, err := GetPolicy(policy.PolicyMetadata{}, params)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	v := pol.(*HmacValidatorPolicy)
	if string(v.cfg.KeyMap["utf8-key"]) != "plain-secret" {
		t.Error("utf8-key decoded incorrectly")
	}
	if string(v.cfg.KeyMap["b64-key"]) != "decoded-secret" {
		t.Error("b64-key decoded incorrectly")
	}
}

func TestOnRequestBody_InvalidBase64Signature(t *testing.T) {
	p := defaultPolicy()
	reqCtx := buildReqCtx(map[string]string{
		"key":          "key-alpha",
		"x-signature":  "not-valid-base64!!!",
		"Content-Type": "application/json",
		"X-Request-Id": "rid",
	}, []byte(`{}`), "rid")

	action := p.OnRequestBody(context.Background(), reqCtx, nil)
	r, ok := isImmediate(action)
	if !ok {
		t.Fatal("expected ImmediateResponse, got pass-through")
	}
	if r.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", r.StatusCode)
	}
}

func TestParseSignedContent_ValidTokens(t *testing.T) {
	tokens := []interface{}{
		"body", "body-length", "method", "path", "query", "request-id",
		"header:Content-Type", "header:X-Request-Id",
	}
	got, err := parseSignedContent(tokens)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(got) != len(tokens) {
		t.Fatalf("expected %d tokens, got %d", len(tokens), len(got))
	}
}

func TestParseSignedContent_UnknownToken(t *testing.T) {
	_, err := parseSignedContent([]interface{}{"signature"})
	if err == nil {
		t.Fatal("expected error for unknown token")
	}
	if !strings.Contains(err.Error(), "unknown token") {
		t.Fatalf("expected 'unknown token' in error, got: %v", err)
	}
}

func TestParseSignedContent_EmptyHeaderName(t *testing.T) {
	_, err := parseSignedContent([]interface{}{"header:"})
	if err == nil {
		t.Fatal("expected error for empty header name")
	}
}

// ─── allowedContentTypes tests ────────────────────────────────────────────────

func policyWithAllowedCTs(cts []string) *HmacValidatorPolicy {
	act := make(map[string]struct{}, len(cts))
	for _, ct := range cts {
		act[normContentType(ct)] = struct{}{}
	}
	p := defaultPolicy()
	p.cfg.AllowedContentTypes = act
	return p
}

func TestAllowedContentTypes_AllowedCT_Passes(t *testing.T) {
	p := policyWithAllowedCTs([]string{"application/json", "application/xml"})
	body := []byte(`{"amount":100}`)
	canonical := defaultCanonical(string(body), "application/json", "rid-1")
	sig := base64.StdEncoding.EncodeToString(computeHMACBytes("sha256", []byte("secret-alpha"), []byte(canonical)))
	ctx := buildReqCtx(map[string]string{
		"key":          "key-alpha",
		"x-signature":  sig,
		"Content-Type": "application/json",
		"X-Request-Id": "rid-1",
	}, body, "rid-1")
	action := p.OnRequestBody(context.Background(), ctx, nil)
	if _, isImm := isImmediate(action); isImm {
		t.Errorf("expected pass-through for allowed CT, got immediate response")
	}
}

func TestAllowedContentTypes_AllowedCTWithParams_Passes(t *testing.T) {
	// "application/json; charset=utf-8" should match "application/json"
	p := policyWithAllowedCTs([]string{"application/json"})
	body := []byte(`{"x":1}`)
	// canonical uses the full header value (including params) for the signed component
	canonical := defaultCanonical(string(body), "application/json; charset=utf-8", "rid-2")
	sig := base64.StdEncoding.EncodeToString(computeHMACBytes("sha256", []byte("secret-alpha"), []byte(canonical)))
	ctx := buildReqCtx(map[string]string{
		"key":          "key-alpha",
		"x-signature":  sig,
		"Content-Type": "application/json; charset=utf-8",
		"X-Request-Id": "rid-2",
	}, body, "rid-2")
	action := p.OnRequestBody(context.Background(), ctx, nil)
	if _, isImm := isImmediate(action); isImm {
		t.Errorf("expected pass-through for allowed CT with params, got immediate response")
	}
}

func TestAllowedContentTypes_DisallowedCT_Returns415(t *testing.T) {
	p := policyWithAllowedCTs([]string{"application/json", "application/xml"})
	body := []byte(`data`)
	ctx := buildReqCtx(map[string]string{
		"key":          "key-alpha",
		"x-signature":  "AAAA",
		"Content-Type": "text/plain",
		"X-Request-Id": "rid-3",
	}, body, "rid-3")
	action := p.OnRequestBody(context.Background(), ctx, nil)
	resp, ok := isImmediate(action)
	if !ok {
		t.Fatal("expected immediate response for disallowed CT")
	}
	if resp.StatusCode != http.StatusUnsupportedMediaType {
		t.Errorf("expected 415, got %d", resp.StatusCode)
	}
}

func TestAllowedContentTypes_CollisionCTRejected(t *testing.T) {
	// The crafted CT that collides with {"amount":100}/application/json/14
	// body=`{"am` (4 bytes), CT=`ount":100}application/json1`
	// canonical: {"amount":100}application/json14rid  — same as legitimate
	p := policyWithAllowedCTs([]string{"application/json", "application/xml"})
	body := []byte(`{"am`)
	craftedCT := `ount":100}application/json1`
	ctx := buildReqCtx(map[string]string{
		"key":          "key-alpha",
		"x-signature":  "AAAA",
		"Content-Type": craftedCT,
		"X-Request-Id": "rid-4",
	}, body, "rid-4")
	action := p.OnRequestBody(context.Background(), ctx, nil)
	resp, ok := isImmediate(action)
	if !ok {
		t.Fatal("expected immediate response for crafted collision CT")
	}
	if resp.StatusCode != http.StatusUnsupportedMediaType {
		t.Errorf("expected 415 for collision CT, got %d", resp.StatusCode)
	}
}

func TestAllowedContentTypes_EmptyList_AnyAllowed(t *testing.T) {
	// nil AllowedContentTypes → any CT accepted
	p := defaultPolicy()
	body := []byte(`{}`)
	canonical := defaultCanonical(string(body), "text/plain", "rid-5")
	sig := base64.StdEncoding.EncodeToString(computeHMACBytes("sha256", []byte("secret-alpha"), []byte(canonical)))
	ctx := buildReqCtx(map[string]string{
		"key":          "key-alpha",
		"x-signature":  sig,
		"Content-Type": "text/plain",
		"X-Request-Id": "rid-5",
	}, body, "rid-5")
	action := p.OnRequestBody(context.Background(), ctx, nil)
	if _, isImm := isImmediate(action); isImm {
		t.Errorf("expected pass-through when allowedContentTypes not set")
	}
}

func TestGetPolicy_AllowedContentTypes_Parsed(t *testing.T) {
	params := map[string]interface{}{
		"keys": []interface{}{
			map[string]interface{}{"name": "k1", "secret": "s1"},
		},
		"allowedContentTypes": []interface{}{"application/json", "Application/XML"},
	}
	pol, err := GetPolicy(policy.PolicyMetadata{}, params)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	v := pol.(*HmacValidatorPolicy)
	if _, ok := v.cfg.AllowedContentTypes["application/json"]; !ok {
		t.Error("application/json not in AllowedContentTypes")
	}
	if _, ok := v.cfg.AllowedContentTypes["application/xml"]; !ok {
		t.Error("application/xml (lowercased) not in AllowedContentTypes")
	}
}

// ─── signature always required ────────────────────────────────────────────────

func TestMissingSignature_Returns401(t *testing.T) {
	// A missing signature is always rejected — there is no optional mode.
	p := defaultPolicy()
	ctx := buildReqCtx(map[string]string{
		"key":          "key-alpha",
		"Content-Type": "application/json",
		"X-Request-Id": "rid-nosig",
	}, []byte(`{"amount":1}`), "rid-nosig")
	action := p.OnRequestBody(context.Background(), ctx, nil)
	resp, ok := isImmediate(action)
	if !ok {
		t.Fatal("expected 401 when signature absent")
	}
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("expected 401, got %d", resp.StatusCode)
	}
}

// ─── nonce replay tests ───────────────────────────────────────────────────────

// policyWithNonce builds a validator with nonce-based replay detection enabled.
// nonceHeader must be in signedContent; the default signedContent already contains
// "header:X-Request-Id", so "X-Request-Id" works without overriding signedContent.
func policyWithNonce(nonceHeader string, replayWindow int) *HmacValidatorPolicy {
	p := defaultPolicy()
	p.cfg.NonceHeader = strings.ToLower(nonceHeader)
	p.cfg.ReplayWindow = replayWindow
	return p
}

// signedRequest returns a valid reqCtx + signature for the default policy.
func signedRequest(body []byte, rid string) (*policy.RequestContext, string) {
	ct := "application/json"
	canonical := defaultCanonical(string(body), ct, rid)
	sig := base64.StdEncoding.EncodeToString(computeHMACBytes("sha256", []byte("secret-alpha"), []byte(canonical)))
	hdrs := map[string]string{
		"key":          "key-alpha",
		"x-signature":  sig,
		"Content-Type": ct,
		"X-Request-Id": rid,
	}
	return buildReqCtx(hdrs, body, rid), sig
}

func TestNonce_FirstRequest_Passes(t *testing.T) {
	p := policyWithNonce("X-Request-Id", 300)
	body := []byte(`{"amount":1}`)
	nonce := "nonce-first-" + t.Name()
	ctx, _ := signedRequest(body, nonce)
	action := p.OnRequestBody(context.Background(), ctx, nil)
	if _, isImm := isImmediate(action); isImm {
		t.Error("expected pass-through for first (unseen) nonce")
	}
}

func TestNonce_ReplayDetected_Returns401(t *testing.T) {
	p := policyWithNonce("X-Request-Id", 300)
	body := []byte(`{"amount":1}`)
	nonce := "nonce-replay-" + t.Name()
	ctx, _ := signedRequest(body, nonce)

	// First request passes.
	action1 := p.OnRequestBody(context.Background(), ctx, nil)
	if _, isImm := isImmediate(action1); isImm {
		t.Fatal("first request should pass")
	}

	// Second request with same nonce is rejected.
	action2 := p.OnRequestBody(context.Background(), ctx, nil)
	resp, ok := isImmediate(action2)
	if !ok {
		t.Fatal("expected 401 for replayed nonce")
	}
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("expected 401, got %d", resp.StatusCode)
	}
}

func TestNonce_MissingNonce_Returns401(t *testing.T) {
	p := policyWithNonce("X-Request-Id", 300)
	body := []byte(`{"amount":1}`)
	ct := "application/json"
	canonical := defaultCanonical(string(body), ct, "")
	sig := base64.StdEncoding.EncodeToString(computeHMACBytes("sha256", []byte("secret-alpha"), []byte(canonical)))
	// No X-Request-Id header.
	ctx := buildReqCtx(map[string]string{
		"key":          "key-alpha",
		"x-signature":  sig,
		"Content-Type": ct,
	}, body, "")
	action := p.OnRequestBody(context.Background(), ctx, nil)
	resp, ok := isImmediate(action)
	if !ok {
		t.Fatal("expected 401 for missing nonce header")
	}
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("expected 401, got %d", resp.StatusCode)
	}
}

func TestNonce_DisabledWhenHeaderNotConfigured(t *testing.T) {
	// NonceHeader == "" → no replay check, same nonce can be used twice.
	p := defaultPolicy()
	body := []byte(`{"amount":1}`)
	nonce := "nonce-no-check-" + t.Name()
	ctx, _ := signedRequest(body, nonce)

	action1 := p.OnRequestBody(context.Background(), ctx, nil)
	if _, isImm := isImmediate(action1); isImm {
		t.Error("first request should pass when nonce check disabled")
	}
	action2 := p.OnRequestBody(context.Background(), ctx, nil)
	if _, isImm := isImmediate(action2); isImm {
		t.Error("second request with same nonce should also pass when nonce check disabled")
	}
}

func TestGetPolicy_NonceParams_Parsed(t *testing.T) {
	params := map[string]interface{}{
		"keys": []interface{}{
			map[string]interface{}{"name": "k1", "secret": "s1"},
		},
		"nonceHeader":  "X-Request-Id",
		"replayWindow": float64(120),
	}
	pol, err := GetPolicy(policy.PolicyMetadata{}, params)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	v := pol.(*HmacValidatorPolicy)
	if v.cfg.NonceHeader != "x-request-id" {
		t.Errorf("expected x-request-id, got %q", v.cfg.NonceHeader)
	}
	if v.cfg.ReplayWindow != 120 {
		t.Errorf("expected replayWindow 120, got %d", v.cfg.ReplayWindow)
	}
}

func TestGetPolicy_NonceHeader_NotInSignedContent_Error(t *testing.T) {
	// nonceHeader must appear in signedContent; policy creation should fail otherwise.
	params := map[string]interface{}{
		"keys": []interface{}{
			map[string]interface{}{"name": "k1", "secret": "s1"},
		},
		"nonceHeader":  "X-My-Nonce", // NOT in default signedContent
		"replayWindow": float64(300),
	}
	_, err := GetPolicy(policy.PolicyMetadata{}, params)
	if err == nil {
		t.Fatal("expected error when nonceHeader is not in signedContent")
	}
	if !strings.Contains(err.Error(), "signedContent") {
		t.Errorf("error should mention signedContent, got: %v", err)
	}
}

// ─── signaturePrefix tests ────────────────────────────────────────────────────

func TestSignaturePrefix_ValidPrefix_Passes(t *testing.T) {
	body := []byte(`{"amount":100}`)
	canonical := string(body) + "application/json" + strconv.Itoa(len(body)) + "req-001"
	rawSig := sig("secret-alpha", canonical)

	p := &HmacValidatorPolicy{cfg: PolicyConfig{
		KeyMap:          map[string][]byte{"key-alpha": []byte("secret-alpha")},
		SignatureHeader: defaultSignatureHeader,
		KeyHeader:       defaultKeyHeader,
		Algorithm:       defaultAlgorithm,
		Encoding:        defaultEncoding,
		SignedContent:   []string{tokenBody, "header:Content-Type", tokenBodyLength, "header:X-Request-Id"},
		Delimiter:       defaultDelimiter,
		SignaturePrefix: "sha256=",
	}}

	ctx := buildReqCtx(map[string]string{
		"key":          "key-alpha",
		"x-signature":  "sha256=" + rawSig,
		"Content-Type": "application/json",
		"X-Request-Id": "req-001",
	}, body, "")

	result := p.OnRequestBody(context.Background(), ctx, nil)
	if _, ok := result.(policy.UpstreamRequestModifications); !ok {
		t.Errorf("expected pass-through, got %T: %+v", result, result)
	}
}

func TestSignaturePrefix_MissingPrefix_Returns401(t *testing.T) {
	body := []byte(`{"amount":100}`)
	canonical := string(body) + "application/json" + strconv.Itoa(len(body)) + "req-001"
	rawSig := sig("secret-alpha", canonical) // no prefix

	p := &HmacValidatorPolicy{cfg: PolicyConfig{
		KeyMap:          map[string][]byte{"key-alpha": []byte("secret-alpha")},
		SignatureHeader: defaultSignatureHeader,
		KeyHeader:       defaultKeyHeader,
		Algorithm:       defaultAlgorithm,
		Encoding:        defaultEncoding,
		SignedContent:   []string{tokenBody, "header:Content-Type", tokenBodyLength, "header:X-Request-Id"},
		Delimiter:       defaultDelimiter,
		SignaturePrefix: "sha256=",
	}}

	ctx := buildReqCtx(map[string]string{
		"key":          "key-alpha",
		"x-signature":  rawSig, // missing "sha256=" prefix
		"Content-Type": "application/json",
		"X-Request-Id": "req-001",
	}, body, "")

	result := p.OnRequestBody(context.Background(), ctx, nil)
	resp, ok := result.(policy.ImmediateResponse)
	if !ok {
		t.Fatalf("expected ImmediateResponse, got %T", result)
	}
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("expected 401, got %d", resp.StatusCode)
	}
}

// ─── body-hash token tests ────────────────────────────────────────────────────

func TestBodyHashToken_ValidSignature(t *testing.T) {
	body := []byte(`{"amount":100}`)
	// body-hash is hex(sha256(body))
	bodyHash := computeBodyHash(defaultAlgorithm, body)
	canonical := bodyHash + "application/json"

	p := &HmacValidatorPolicy{cfg: PolicyConfig{
		KeyMap:          map[string][]byte{"key-alpha": []byte("secret-alpha")},
		SignatureHeader: defaultSignatureHeader,
		KeyHeader:       defaultKeyHeader,
		Algorithm:       defaultAlgorithm,
		Encoding:        defaultEncoding,
		SignedContent:   []string{tokenBodyHash, "header:Content-Type"},
		Delimiter:       defaultDelimiter,
	}}

	signature := sig("secret-alpha", canonical)
	ctx := buildReqCtx(map[string]string{
		"key":          "key-alpha",
		"x-signature":  signature,
		"Content-Type": "application/json",
	}, body, "")

	result := p.OnRequestBody(context.Background(), ctx, nil)
	if _, ok := result.(policy.UpstreamRequestModifications); !ok {
		t.Errorf("expected pass-through, got %T: %+v", result, result)
	}
}

func TestBodyHashToken_WrongBody_Returns401(t *testing.T) {
	// Sign over a different body — the hash won't match.
	wrongBodyHash := computeBodyHash(defaultAlgorithm, []byte(`{"amount":999}`))
	canonical := wrongBodyHash + "application/json"

	p := &HmacValidatorPolicy{cfg: PolicyConfig{
		KeyMap:          map[string][]byte{"key-alpha": []byte("secret-alpha")},
		SignatureHeader: defaultSignatureHeader,
		KeyHeader:       defaultKeyHeader,
		Algorithm:       defaultAlgorithm,
		Encoding:        defaultEncoding,
		SignedContent:   []string{tokenBodyHash, "header:Content-Type"},
		Delimiter:       defaultDelimiter,
	}}

	signature := sig("secret-alpha", canonical)
	ctx := buildReqCtx(map[string]string{
		"key":          "key-alpha",
		"x-signature":  signature,
		"Content-Type": "application/json",
	}, []byte(`{"amount":100}`), "") // different body sent

	result := p.OnRequestBody(context.Background(), ctx, nil)
	resp, ok := result.(policy.ImmediateResponse)
	if !ok || resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("expected 401, got %T / %+v", result, result)
	}
}

// ─── query-param token tests ──────────────────────────────────────────────────

func buildReqCtxWithPath(headers map[string]string, body []byte, path string) *policy.RequestContext {
	hdrs := makeHeaders(headers)
	return &policy.RequestContext{
		SharedContext: &policy.SharedContext{Metadata: map[string]interface{}{}},
		Headers:       hdrs,
		Method:        "GET",
		Path:          path,
		Body:          nil,
		Downstream: &policy.DownstreamContext{
			Request: &policy.DownstreamRequest{
				Headers: hdrs,
				Method:  "GET",
				Path:    path,
			},
		},
	}
}

func TestQueryParamToken_ValidSignature(t *testing.T) {
	// canonical = "txn-99"
	p := &HmacValidatorPolicy{cfg: PolicyConfig{
		KeyMap:          map[string][]byte{"key-alpha": []byte("secret-alpha")},
		SignatureHeader: defaultSignatureHeader,
		KeyHeader:       defaultKeyHeader,
		Algorithm:       defaultAlgorithm,
		Encoding:        defaultEncoding,
		SignedContent:   []string{"query-param:txnId"},
		Delimiter:       defaultDelimiter,
	}}

	canonical := "txn-99"
	signature := sig("secret-alpha", canonical)

	ctx := buildReqCtxWithPath(map[string]string{
		"key":         "key-alpha",
		"x-signature": signature,
	}, nil, "/api/v1/resource?txnId=txn-99&other=abc")

	result := p.OnRequestBody(context.Background(), ctx, nil)
	if _, ok := result.(policy.UpstreamRequestModifications); !ok {
		t.Errorf("expected pass-through, got %T: %+v", result, result)
	}
}

func TestQueryParamToken_MissingParam_EmptyString(t *testing.T) {
	// canonical = "" (param absent → empty string)
	p := &HmacValidatorPolicy{cfg: PolicyConfig{
		KeyMap:          map[string][]byte{"key-alpha": []byte("secret-alpha")},
		SignatureHeader: defaultSignatureHeader,
		KeyHeader:       defaultKeyHeader,
		Algorithm:       defaultAlgorithm,
		Encoding:        defaultEncoding,
		SignedContent:   []string{"query-param:txnId"},
		Delimiter:       defaultDelimiter,
	}}

	canonical := "" // absent param → ""
	signature := sig("secret-alpha", canonical)

	ctx := buildReqCtxWithPath(map[string]string{
		"key":         "key-alpha",
		"x-signature": signature,
	}, nil, "/api/v1/resource") // no query string

	result := p.OnRequestBody(context.Background(), ctx, nil)
	if _, ok := result.(policy.UpstreamRequestModifications); !ok {
		t.Errorf("expected pass-through, got %T: %+v", result, result)
	}
}

// ─── autoSelectKey tests ──────────────────────────────────────────────────────

func TestAutoSelectKey_MatchesSecondKey(t *testing.T) {
	body := []byte(`{}`)
	canonical := string(body) + "application/json" + strconv.Itoa(len(body)) + "req-002"

	p := &HmacValidatorPolicy{cfg: PolicyConfig{
		KeyMap: map[string][]byte{
			"key-wrong": []byte("wrong-secret"),
			"key-right": []byte("right-secret"),
		},
		SignatureHeader: defaultSignatureHeader,
		KeyHeader:       defaultKeyHeader,
		Algorithm:       defaultAlgorithm,
		Encoding:        defaultEncoding,
		SignedContent:   []string{tokenBody, "header:Content-Type", tokenBodyLength, "header:X-Request-Id"},
		Delimiter:       defaultDelimiter,
		AutoSelectKey:   true,
	}}

	signature := sig("right-secret", canonical)

	// No key header sent — autoSelectKey mode.
	ctx := buildReqCtx(map[string]string{
		"x-signature":  signature,
		"Content-Type": "application/json",
		"X-Request-Id": "req-002",
	}, body, "")

	result := p.OnRequestBody(context.Background(), ctx, nil)
	if _, ok := result.(policy.UpstreamRequestModifications); !ok {
		t.Errorf("expected pass-through, got %T: %+v", result, result)
	}
}

func TestAutoSelectKey_NoMatchReturns401(t *testing.T) {
	body := []byte(`{}`)
	canonical := string(body) + "application/json" + strconv.Itoa(len(body)) + "req-003"

	p := &HmacValidatorPolicy{cfg: PolicyConfig{
		KeyMap: map[string][]byte{
			"key-a": []byte("secret-a"),
			"key-b": []byte("secret-b"),
		},
		SignatureHeader: defaultSignatureHeader,
		KeyHeader:       defaultKeyHeader,
		Algorithm:       defaultAlgorithm,
		Encoding:        defaultEncoding,
		SignedContent:   []string{tokenBody, "header:Content-Type", tokenBodyLength, "header:X-Request-Id"},
		Delimiter:       defaultDelimiter,
		AutoSelectKey:   true,
	}}

	signature := sig("unknown-secret", canonical) // not in KeyMap

	ctx := buildReqCtx(map[string]string{
		"x-signature":  signature,
		"Content-Type": "application/json",
		"X-Request-Id": "req-003",
	}, body, "")

	result := p.OnRequestBody(context.Background(), ctx, nil)
	resp, ok := result.(policy.ImmediateResponse)
	if !ok || resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("expected 401, got %T / %+v", result, result)
	}
}

func TestParseSignedContent_BodyHashToken_Valid(t *testing.T) {
	tokens, err := parseSignedContent([]interface{}{"body-hash", "header:Content-Type"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(tokens) != 2 || tokens[0] != "body-hash" {
		t.Errorf("unexpected tokens: %v", tokens)
	}
}

func TestParseSignedContent_QueryParamToken_Valid(t *testing.T) {
	tokens, err := parseSignedContent([]interface{}{"query-param:txnId"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(tokens) != 1 || tokens[0] != "query-param:txnId" {
		t.Errorf("unexpected tokens: %v", tokens)
	}
}

func TestParseSignedContent_QueryParamToken_EmptyName_Error(t *testing.T) {
	_, err := parseSignedContent([]interface{}{"query-param:"})
	if err == nil {
		t.Fatal("expected error for empty query param name")
	}
}

// ─── bodyless request with allowedContentTypes ───────────────────────────────

func TestAllowedContentTypes_BodylessRequest_CTCheckSkipped(t *testing.T) {
	// GET with no body and no Content-Type: allowedContentTypes must NOT fire.
	// The canonical string has empty body, empty CT, length "0", and X-Request-Id.
	p := policyWithAllowedCTs([]string{"application/json", "application/xml"})
	canonical := defaultCanonical("", "", "hc-rid-1")
	sig := base64.StdEncoding.EncodeToString(computeHMACBytes("sha256", []byte("secret-alpha"), []byte(canonical)))

	hdrs := makeHeaders(map[string]string{
		"key":          "key-alpha",
		"x-signature":  sig,
		"X-Request-Id": "hc-rid-1",
		// no Content-Type header
	})
	ctx := &policy.RequestContext{
		SharedContext: &policy.SharedContext{Metadata: map[string]interface{}{}},
		Headers:       hdrs,
		Method:        "GET",
		Path:          "/api/healthcheck",
		Body:          nil, // bodyless
		Downstream: &policy.DownstreamContext{
			Request: &policy.DownstreamRequest{
				Headers: hdrs,
				Method:  "GET",
				Path:    "/api/healthcheck",
			},
		},
	}

	action := p.OnRequestBody(context.Background(), ctx, nil)
	if _, isImm := isImmediate(action); isImm {
		t.Errorf("expected pass-through for bodyless GET with allowedContentTypes set, got immediate response")
	}
}

func TestAllowedContentTypes_BodylessEmptyContent_CTCheckSkipped(t *testing.T) {
	// Body present but zero bytes: also treated as bodyless → CT check skipped.
	p := policyWithAllowedCTs([]string{"application/json", "application/xml"})
	canonical := defaultCanonical("", "", "hc-rid-2")
	sig := base64.StdEncoding.EncodeToString(computeHMACBytes("sha256", []byte("secret-alpha"), []byte(canonical)))

	hdrs := makeHeaders(map[string]string{
		"key":          "key-alpha",
		"x-signature":  sig,
		"X-Request-Id": "hc-rid-2",
	})
	ctx := &policy.RequestContext{
		SharedContext: &policy.SharedContext{Metadata: map[string]interface{}{}},
		Headers:       hdrs,
		Method:        "GET",
		Path:          "/api/healthcheck",
		Body:          &policy.Body{Content: []byte{}, Present: true}, // zero-byte body
		Downstream: &policy.DownstreamContext{
			Request: &policy.DownstreamRequest{
				Headers: hdrs,
				Method:  "GET",
				Path:    "/api/healthcheck",
			},
		},
	}

	action := p.OnRequestBody(context.Background(), ctx, nil)
	if _, isImm := isImmediate(action); isImm {
		t.Errorf("expected pass-through for zero-byte body with allowedContentTypes set, got immediate response")
	}
}

// ─── Fix 1: downstream snapshot tests ────────────────────────────────────────

// TestDownstreamSnapshot_LiveCTMutated verifies that the content-type check uses
// the downstream (pre-mutation) snapshot, not the live header that an earlier
// policy may have altered.  The live header carries a disallowed type; the
// downstream snapshot carries the original allowed type.  The request must pass
// because the HMAC was computed with the original CT.
func TestDownstreamSnapshot_LiveCTMutated(t *testing.T) {
	p := policyWithAllowedCTs([]string{"application/json"})

	body := []byte(`{"amount":1}`)
	originalCT := "application/json"
	rid := "ds-rid-1"
	canonical := defaultCanonical(string(body), originalCT, rid)
	signature := base64.StdEncoding.EncodeToString(computeHMACBytes("sha256", []byte("secret-alpha"), []byte(canonical)))

	// Downstream snapshot has the original CT; live header has been mutated by a
	// prior policy to a type that is not in allowedContentTypes.
	downstreamHdrs := makeHeaders(map[string]string{
		"key":          "key-alpha",
		"x-signature":  signature,
		"Content-Type": originalCT,
		"X-Request-Id": rid,
	})
	liveHdrs := makeHeaders(map[string]string{
		"key":          "key-alpha",
		"x-signature":  signature,
		"Content-Type": "text/xml", // mutated by an earlier policy
		"X-Request-Id": rid,
	})

	ctx := &policy.RequestContext{
		SharedContext: &policy.SharedContext{Metadata: map[string]interface{}{}, RequestID: rid},
		Headers:       liveHdrs,
		Method:        "POST",
		Path:          "/api/v1/resource",
		Body:          &policy.Body{Content: body, Present: true},
		Downstream: &policy.DownstreamContext{
			Request: &policy.DownstreamRequest{
				Headers: downstreamHdrs,
				Method:  "POST",
				Path:    "/api/v1/resource",
			},
		},
	}

	action := p.OnRequestBody(context.Background(), ctx, nil)
	if _, isImm := isImmediate(action); isImm {
		t.Error("expected pass-through: HMAC and CT check must use downstream snapshot, not mutated live headers")
	}
}

// ─── Fix 2: expired-nonce acceptance ─────────────────────────────────────────

// TestNonce_ExpiredEntry_Accepted verifies that a nonce whose cache entry has
// already expired is NOT treated as a replay — it should be re-recorded and pass.
func TestNonce_ExpiredEntry_Accepted(t *testing.T) {
	p := policyWithNonce("X-Request-Id", 300)
	body := []byte(`{"amount":1}`)
	nonce := "nonce-expired-" + t.Name()

	// Seed the cache with an already-expired entry for this nonce.
	pastExpiry := time.Now().Add(-10 * time.Second) // expired 10 seconds ago
	_nonceCache.Store(nonce, pastExpiry)

	ctx, _ := signedRequest(body, nonce)
	action := p.OnRequestBody(context.Background(), ctx, nil)
	if _, isImm := isImmediate(action); isImm {
		t.Error("expected pass-through: nonce with expired cache entry must not be treated as replay")
	}
}

// ─── Fix 3a: query-param semicolon handling ───────────────────────────────────

// TestQueryParamToken_SemicolonInQuery_Returns401 verifies that a semicolon in
// the query string causes the request to be rejected.  url.ParseQuery (Go 1.17+)
// returns an empty map (not partial results) when a semicolon is present, so the
// signed param cannot be extracted.  The policy must NOT silently treat the
// missing value as "" and accept a request that signed over ""; it must reject it.
func TestQueryParamToken_SemicolonInQuery_Returns401(t *testing.T) {
	p := &HmacValidatorPolicy{cfg: PolicyConfig{
		KeyMap:          map[string][]byte{"key-alpha": []byte("secret-alpha")},
		SignatureHeader: defaultSignatureHeader,
		KeyHeader:       defaultKeyHeader,
		Algorithm:       defaultAlgorithm,
		Encoding:        defaultEncoding,
		SignedContent:   []string{"query-param:txnId"},
		Delimiter:       defaultDelimiter,
	}}

	// Client signed over "txn-42", but the query string contains a semicolon so
	// url.ParseQuery returns an empty map — the param cannot be extracted and
	// the signature comparison fails.
	canonical := "txn-42"
	signature := sig("secret-alpha", canonical)

	ctx := buildReqCtxWithPath(map[string]string{
		"key":         "key-alpha",
		"x-signature": signature,
	}, nil, "/api/v1/resource?txnId=txn-42;other=foo")

	result := p.OnRequestBody(context.Background(), ctx, nil)
	resp, ok := result.(policy.ImmediateResponse)
	if !ok || resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("expected 401 for semicolon-malformed query string, got %T: %+v", result, result)
	}
}

// ─── Fix 3b: duplicate query param rejection ──────────────────────────────────

// TestQueryParamToken_DuplicateParam_Returns401 verifies that when the signed
// query parameter appears more than once the request is rejected with 401.
// Signing only the first value would let an attacker inject extra values.
func TestQueryParamToken_DuplicateParam_Returns401(t *testing.T) {
	p := &HmacValidatorPolicy{cfg: PolicyConfig{
		KeyMap:          map[string][]byte{"key-alpha": []byte("secret-alpha")},
		SignatureHeader: defaultSignatureHeader,
		KeyHeader:       defaultKeyHeader,
		Algorithm:       defaultAlgorithm,
		Encoding:        defaultEncoding,
		SignedContent:   []string{"query-param:amount"},
		Delimiter:       defaultDelimiter,
	}}

	// Client signed over "100" but sent amount=100&amount=999.
	canonical := "100"
	signature := sig("secret-alpha", canonical)

	ctx := buildReqCtxWithPath(map[string]string{
		"key":         "key-alpha",
		"x-signature": signature,
	}, nil, "/api/v1/pay?amount=100&amount=999")

	result := p.OnRequestBody(context.Background(), ctx, nil)
	resp, ok := result.(policy.ImmediateResponse)
	if !ok || resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("expected 401 for duplicate signed query param, got %T / %+v", result, result)
	}
}

// ── Fault metadata tests ──────────────────────────────────────────────────────

// TestFaultMetadata_Unauthorized verifies that unauthorizedResponse sets IsFault,
// uses FaultCodeAuthInvalidCredentials, and preserves the JSON response body.
func TestFaultMetadata_Unauthorized(t *testing.T) {
	resp := unauthorizedResponse("signature mismatch")
	imm, ok := resp.(policy.ImmediateResponse)
	if !ok {
		t.Fatalf("expected ImmediateResponse, got %T", resp)
	}
	if imm.StatusCode != http.StatusUnauthorized {
		t.Errorf("expected 401, got %d", imm.StatusCode)
	}
	if !imm.IsFault {
		t.Error("expected IsFault=true for unauthorized response")
	}
	if imm.Fault == nil {
		t.Fatal("expected non-nil Fault")
	}
	if imm.Fault.Code != policy.FaultCodeAuthInvalidCredentials {
		t.Errorf("expected FaultCodeAuthInvalidCredentials, got %q", imm.Fault.Code)
	}
	if imm.Fault.Type != policy.FaultTypeAuthentication {
		t.Errorf("expected FaultTypeAuthentication, got %q", imm.Fault.Type)
	}
	if len(imm.Body) == 0 {
		t.Error("expected non-empty response body")
	}
}

// TestFaultMetadata_UnsupportedMediaType verifies that unsupportedMediaTypeResponse sets
// IsFault, uses FaultCodeInvalidRequestBody, and preserves the JSON response body.
func TestFaultMetadata_UnsupportedMediaType(t *testing.T) {
	resp := unsupportedMediaTypeResponse("text/plain")
	imm, ok := resp.(policy.ImmediateResponse)
	if !ok {
		t.Fatalf("expected ImmediateResponse, got %T", resp)
	}
	if imm.StatusCode != http.StatusUnsupportedMediaType {
		t.Errorf("expected 415, got %d", imm.StatusCode)
	}
	if !imm.IsFault {
		t.Error("expected IsFault=true for unsupported-media-type response")
	}
	if imm.Fault == nil {
		t.Fatal("expected non-nil Fault")
	}
	if imm.Fault.Code != policy.FaultCodeInvalidRequestBody {
		t.Errorf("expected FaultCodeInvalidRequestBody, got %q", imm.Fault.Code)
	}
	if imm.Fault.Type != policy.FaultTypeValidation {
		t.Errorf("expected FaultTypeValidation, got %q", imm.Fault.Type)
	}
	if len(imm.Body) == 0 {
		t.Error("expected non-empty response body")
	}
}

// TestFaultMetadata_InternalError verifies that internalServerErrorResponse sets
// IsFault, uses FaultCodeMediationFailed, and preserves the JSON response body.
func TestFaultMetadata_InternalError(t *testing.T) {
	resp := internalServerErrorResponse("nil request context")
	imm, ok := resp.(policy.ImmediateResponse)
	if !ok {
		t.Fatalf("expected ImmediateResponse, got %T", resp)
	}
	if imm.StatusCode != http.StatusInternalServerError {
		t.Errorf("expected 500, got %d", imm.StatusCode)
	}
	if !imm.IsFault {
		t.Error("expected IsFault=true for internal error response")
	}
	if imm.Fault == nil {
		t.Fatal("expected non-nil Fault")
	}
	if imm.Fault.Code != policy.FaultCodeMediationFailed {
		t.Errorf("expected FaultCodeMediationFailed, got %q", imm.Fault.Code)
	}
	if imm.Fault.Type != policy.FaultTypeMediation {
		t.Errorf("expected FaultTypeMediation, got %q", imm.Fault.Type)
	}
	if len(imm.Body) == 0 {
		t.Error("expected non-empty response body")
	}
}
