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

package mtlsenforcement

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/url"
	"strings"
	"testing"
	"time"

	policy "github.com/wso2/api-platform/sdk/core/policy/v1alpha2"
)

// testCert returns a real self-signed certificate in PEM form plus its DER.
func testCert(t *testing.T) (pemStr string, der []byte) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(42),
		Subject:      pkix.Name{CommonName: "tpp-client", Organization: []string{"TPP"}},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
	}
	der, err = x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), der
}

func newPolicy(t *testing.T, params map[string]interface{}) *MTLSEnforcementPolicy {
	t.Helper()
	p, err := GetPolicy(policy.PolicyMetadata{APIName: "Accounts"}, params)
	if err != nil {
		t.Fatalf("GetPolicy: %v", err)
	}
	return p.(*MTLSEnforcementPolicy)
}

func headerCtx(headers map[string][]string) *policy.RequestHeaderContext {
	return &policy.RequestHeaderContext{
		Headers: policy.NewHeaders(headers),
		Method:  "GET",
		Path:    "/open-banking/v3.1/aisp/accounts",
	}
}

func connCtx(tls *policy.DownstreamTLS) *policy.RequestHeaderContext {
	return &policy.RequestHeaderContext{
		Headers:    policy.NewHeaders(map[string][]string{}),
		Method:     "GET",
		Path:       "/open-banking/v3.1/aisp/accounts",
		Downstream: &policy.DownstreamContext{TLS: tls},
	}
}

func assertRejected(t *testing.T, action policy.RequestHeaderAction, wantDescription string) {
	t.Helper()
	resp, ok := action.(policy.ImmediateResponse)
	if !ok {
		t.Fatalf("expected ImmediateResponse, got %T", action)
	}
	if resp.StatusCode != 401 {
		t.Errorf("status = %d, want 401", resp.StatusCode)
	}
	var body map[string]string
	if err := json.Unmarshal(resp.Body, &body); err != nil {
		t.Fatalf("body is not JSON: %v", err)
	}
	if body["code"] != "Unauthorized" || body["title"] != "MTLS Enforcement Error" {
		t.Errorf("error shape = %#v", body)
	}
	if body["description"] != wantDescription {
		t.Errorf("description = %q, want %q", body["description"], wantDescription)
	}
	if resp.Fault == nil || resp.Fault.Type != policy.FaultTypeAuthentication {
		t.Error("expected authentication fault details")
	}
}

// --- header mode ----------------------------------------------------------

func headerParams(encoded bool) map[string]interface{} {
	return map[string]interface{}{
		"transportCertAsHeaderEnabled": true,
		"transportCertHeaderName":      "x-wso2-mutual-auth-cert",
		"isClientCertificateEncoded":   encoded,
	}
}

// isClientCertificateEncoded=false: the PEM arrives with its line breaks
// flattened to spaces, which is what a proxy putting a PEM in a header does.
func TestHeaderModeFlattenedPEM(t *testing.T) {
	pemStr, _ := testCert(t)
	params := headerParams(false)
	p := newPolicy(t, params)

	// The mangling this mode expects: newlines flattened to spaces in transit.
	flattened := strings.ReplaceAll(strings.TrimSpace(pemStr), "\n", " ")

	action := p.OnRequestHeaders(context.Background(),
		headerCtx(map[string][]string{"x-wso2-mutual-auth-cert": {flattened}}), params)
	if action != nil {
		t.Fatalf("a valid flattened PEM should pass, got %T", action)
	}
}

// A normal multi-line PEM must also work -- some proxies preserve the breaks.
func TestHeaderModeIntactPEM(t *testing.T) {
	pemStr, _ := testCert(t)
	params := headerParams(false)
	p := newPolicy(t, params)

	action := p.OnRequestHeaders(context.Background(),
		headerCtx(map[string][]string{"x-wso2-mutual-auth-cert": {pemStr}}), params)
	if action != nil {
		t.Fatalf("an intact PEM should pass, got %T", action)
	}
}

// isClientCertificateEncoded=true: URL-encoded base64, with or without markers.
func TestHeaderModeEncoded(t *testing.T) {
	pemStr, der := testCert(t)
	params := headerParams(true)
	p := newPolicy(t, params)

	b64 := base64.StdEncoding.EncodeToString(der)
	cases := map[string]string{
		// Bare base64 is the case unconditional URL decoding corrupts: "+"
		// into a space and the digit is lost. This port decodes only when a
		// percent-escape is actually present, so it survives.
		"bare base64":          b64,
		"url-encoded base64":   url.QueryEscape(b64),
		"url-encoded full PEM": url.QueryEscape(pemStr),
	}
	for name, value := range cases {
		t.Run(name, func(t *testing.T) {
			action := p.OnRequestHeaders(context.Background(),
				headerCtx(map[string][]string{"x-wso2-mutual-auth-cert": {value}}), params)
			if action != nil {
				t.Fatalf("should pass, got %T", action)
			}
		})
	}
}

// Pins the divergence: a bare base64 certificate containing "+" must parse.
// Generate certificates until one encodes with a "+", so the case is real
// rather than hypothetical.
func TestBareBase64WithPlusSurvives(t *testing.T) {
	params := headerParams(true)
	p := newPolicy(t, params)

	var b64 string
	for i := 0; i < 40; i++ {
		_, der := testCert(t)
		if candidate := base64.StdEncoding.EncodeToString(der); strings.Contains(candidate, "+") {
			b64 = candidate
			break
		}
	}
	if b64 == "" {
		t.Skip("no certificate encoded with a '+' in 40 attempts")
	}

	action := p.OnRequestHeaders(context.Background(),
		headerCtx(map[string][]string{"x-wso2-mutual-auth-cert": {b64}}), params)
	if action != nil {
		t.Fatalf("bare base64 containing '+' should parse, got %T", action)
	}
}

func TestHeaderModeRejections(t *testing.T) {
	params := headerParams(false)
	p := newPolicy(t, params)

	t.Run("header absent", func(t *testing.T) {
		action := p.OnRequestHeaders(context.Background(), headerCtx(map[string][]string{}), params)
		assertRejected(t, action, "Certificate not found in the header")
	})

	t.Run("header empty", func(t *testing.T) {
		action := p.OnRequestHeaders(context.Background(),
			headerCtx(map[string][]string{"x-wso2-mutual-auth-cert": {"   "}}), params)
		assertRejected(t, action, "Certificate not found in the header")
	})

	t.Run("header is not a certificate", func(t *testing.T) {
		action := p.OnRequestHeaders(context.Background(),
			headerCtx(map[string][]string{"x-wso2-mutual-auth-cert": {"definitely not a cert"}}), params)
		assertRejected(t, action, "Error parsing the certificate from the header")
	})

	t.Run("truncated PEM body", func(t *testing.T) {
		pemStr, _ := testCert(t)
		half := pemStr[:len(pemStr)/2]
		action := p.OnRequestHeaders(context.Background(),
			headerCtx(map[string][]string{"x-wso2-mutual-auth-cert": {half}}), params)
		assertRejected(t, action, "Error parsing the certificate from the header")
	})
}

// The header name is matched case-insensitively, as HTTP header names are.
func TestHeaderNameIsCaseInsensitive(t *testing.T) {
	pemStr, _ := testCert(t)
	params := headerParams(false)
	p := newPolicy(t, params)

	action := p.OnRequestHeaders(context.Background(),
		headerCtx(map[string][]string{"X-WSO2-Mutual-Auth-Cert": {pemStr}}), params)
	if action != nil {
		t.Fatalf("header lookup should be case-insensitive, got %T", action)
	}
}

// --- connection mode -------------------------------------------------------

func boolPtr(b bool) *bool { return &b }

func TestConnectionModeAcceptsVerifiedCertificate(t *testing.T) {
	p := newPolicy(t, nil) // defaults: connection mode, requireValidPeerCert=true

	action := p.OnRequestHeaders(context.Background(), connCtx(&policy.DownstreamTLS{
		MTLS:          true,
		SubjectDN:     "CN=tpp-client",
		PeerCertValid: boolPtr(true),
	}), nil)
	if action != nil {
		t.Fatalf("a verified client certificate should pass, got %T", action)
	}
}

func TestConnectionModeRejections(t *testing.T) {
	p := newPolicy(t, nil)

	// "No certificate" and "a certificate that did not verify" are different
	// problems, and now report differently.
	cases := map[string]struct {
		tls  *policy.DownstreamTLS
		want string
	}{
		"no TLS facts at all":    {nil, failConnectionCertMissing.description},
		"TLS but no client cert": {&policy.DownstreamTLS{MTLS: false}, failConnectionCertMissing.description},
		"cert present but invalid": {
			&policy.DownstreamTLS{MTLS: true, PeerCertValid: boolPtr(false)},
			failConnectionCertUnverified.description},
		// The SDK is explicit: a missing verdict must be a deny, never
		// "not checked, therefore fine".
		"cert present, no verdict reported": {
			&policy.DownstreamTLS{MTLS: true, PeerCertValid: nil},
			failConnectionCertUnverified.description},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			action := p.OnRequestHeaders(context.Background(), connCtx(tc.tls), nil)
			assertRejected(t, action, tc.want)
		})
	}
}

// A nil Downstream entirely -- the gateway reported nothing -- must deny.
func TestConnectionModeNilDownstreamDenies(t *testing.T) {
	p := newPolicy(t, nil)
	ctx := &policy.RequestHeaderContext{
		Headers: policy.NewHeaders(map[string][]string{}),
		Method:  "GET",
		Path:    "/x",
	}
	assertRejected(t, p.OnRequestHeaders(context.Background(), ctx, nil),
		"Certificate not found in the request")
}

// requireValidPeerCert=false accepts mere presence,
// which only tested presence.
func TestRequireValidPeerCertFalseChecksPresenceOnly(t *testing.T) {
	params := map[string]interface{}{"requireValidPeerCert": false}
	p := newPolicy(t, params)

	t.Run("invalid cert now passes", func(t *testing.T) {
		action := p.OnRequestHeaders(context.Background(),
			connCtx(&policy.DownstreamTLS{MTLS: true, PeerCertValid: boolPtr(false)}), params)
		if action != nil {
			t.Fatalf("expected pass-through with validity checking off, got %T", action)
		}
	})

	t.Run("absent cert still rejected", func(t *testing.T) {
		assertRejected(t, p.OnRequestHeaders(context.Background(),
			connCtx(&policy.DownstreamTLS{MTLS: false}), params),
			"Certificate not found in the request")
	})
}

// --- configuration --------------------------------------------------------

func TestGetPolicyValidatesConfig(t *testing.T) {
	cases := []struct {
		name    string
		params  map[string]interface{}
		wantErr bool
	}{
		{"defaults (connection mode)", nil, false},
		{"header mode with a name", headerParams(false), false},
		{"header mode without a name", map[string]interface{}{
			"transportCertAsHeaderEnabled": true}, true},
		{"header mode with a blank name", map[string]interface{}{
			"transportCertAsHeaderEnabled": true, "transportCertHeaderName": "  "}, true},
		// Every field of the error body is rendered as a string.
		{"string booleans", map[string]interface{}{
			"transportCertAsHeaderEnabled": "true",
			"transportCertHeaderName":      "x-cert",
			"isClientCertificateEncoded":   "false"}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := GetPolicy(policy.PolicyMetadata{}, tc.params)
			if (err != nil) != tc.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tc.wantErr)
			}
		})
	}
}

// The status is not configurable: every rejection, in either mode, is a 401.
// An API that wants a different status shapes the rejection in a fault policy,
// which the fault details declared here reach.
func TestRejectionStatusIsAlways401(t *testing.T) {
	cases := map[string]struct {
		params map[string]interface{}
		ctx    *policy.RequestHeaderContext
	}{
		"connection mode, no certificate": {nil, connCtx(nil)},
		"connection mode, unverified certificate": {
			nil, connCtx(&policy.DownstreamTLS{MTLS: true, PeerCertValid: boolPtr(false)})},
		"header mode, header absent": {
			headerParams(false), headerCtx(map[string][]string{})},
		"header mode, header unparseable": {
			headerParams(false),
			headerCtx(map[string][]string{"x-wso2-mutual-auth-cert": {"not a cert"}})},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			p := newPolicy(t, tc.params)
			action := p.OnRequestHeaders(context.Background(), tc.ctx, tc.params)
			resp, ok := action.(policy.ImmediateResponse)
			if !ok {
				t.Fatalf("expected ImmediateResponse, got %T", action)
			}
			if resp.StatusCode != 401 {
				t.Errorf("status = %d, want 401", resp.StatusCode)
			}
		})
	}
}

func TestModeIsHeadersOnly(t *testing.T) {
	m := newPolicy(t, nil).Mode()
	if m.RequestHeaderMode != policy.HeaderModeProcess {
		t.Errorf("RequestHeaderMode = %q, want PROCESS", m.RequestHeaderMode)
	}
	if m.RequestBodyMode != policy.BodyModeSkip || m.ResponseBodyMode != policy.BodyModeSkip {
		t.Errorf("no body phase should be requested: %+v", m)
	}
}
