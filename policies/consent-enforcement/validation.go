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
	"bytes"
	"context"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/lestrrat-go/jwx/v2/jwa"
	"github.com/lestrrat-go/jwx/v2/jws"
)

// --- consent id extraction ------------------------------------------------

// extractConsentID reads the consent id claim out of the bearer token.
//
// It does NOT verify the token's signature. That is safe only behind jwt-auth,
// which is where this policy belongs in a chain.
func extractConsentID(authHeader, claimName string) (string, *consentError) {
	if strings.TrimSpace(authHeader) == "" {
		return "", failNoAuthHeader.raise(claimName)
	}
	// A Basic credential is skipped rather than decoded as a JWT -- a
	// set-headers policy may have put one on this header.
	if strings.Contains(authHeader, "Basic ") {
		return "", failBasicCredential.raise(claimName)
	}

	token := strings.TrimSpace(strings.Replace(authHeader, "Bearer ", "", 1))
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		// Anything that is not a three-part JWT is reported as the claim
		// being absent, not as a distinct error.
		return "", failNotAJWT.raise(claimName)
	}

	claims, err := decodeJWTSegment(parts[1])
	if err != nil {
		return "", failPayloadUndecodable.raise()
	}

	v, ok := claims[claimName]
	if !ok {
		return "", failClaimAbsent.raise(claimName)
	}
	s, ok := v.(string)
	if !ok || strings.TrimSpace(s) == "" {
		return "", failClaimNotString.raise(claimName)
	}
	return s, nil
}

// decodeJWTSegment base64url-decodes a JWT segment. JWT segments are unpadded
// base64url; the standard decoder is tried as a fallback because some issuers
// pad them.
func decodeJWTSegment(seg string) (map[string]any, error) {
	raw, err := base64.RawURLEncoding.DecodeString(seg)
	if err != nil {
		raw, err = base64.URLEncoding.DecodeString(seg)
		if err != nil {
			return nil, err
		}
	}
	var claims map[string]any
	if err := json.Unmarshal(raw, &claims); err != nil {
		return nil, err
	}
	return claims, nil
}

// --- JWT signing ----------------------------------------------------------

// signingKeys caches parsed private keys per path, so the PEM is read and
// parsed once rather than on every request.
type signingKeys struct {
	mu   sync.RWMutex
	keys map[string]*rsa.PrivateKey
}

func newSigningKeys() *signingKeys { return &signingKeys{keys: map[string]*rsa.PrivateKey{}} }

func (s *signingKeys) load(path string) (*rsa.PrivateKey, error) {
	s.mu.RLock()
	k, ok := s.keys[path]
	s.mu.RUnlock()
	if ok {
		return k, nil
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("cannot read signingKeyPath %q: %w", path, err)
	}
	key, err := parseRSAPrivateKey(raw)
	if err != nil {
		return nil, fmt.Errorf("signingKeyPath %q: %w", path, err)
	}

	s.mu.Lock()
	s.keys[path] = key
	s.mu.Unlock()
	return key, nil
}

// parseRSAPrivateKey accepts PKCS#1 ("RSA PRIVATE KEY") or PKCS#8
// ("PRIVATE KEY") PEM.
//
// The key is supplied as a PEM file mounted into the gateway-runtime
// container. To take it out of a WSO2 keystore:
//
//	keytool -importkeystore -srckeystore wso2carbon.jks -destkeystore k.p12 \
//	        -deststoretype PKCS12
//	openssl pkcs12 -in k.p12 -nodes -nocerts -legacy -out signing-key.pem
//
// -legacy is required: the keystores use RC2-40-CBC, which OpenSSL 3 refuses
// without it.
func parseRSAPrivateKey(pemBytes []byte) (*rsa.PrivateKey, error) {
	rest := pemBytes
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			return nil, fmt.Errorf("no PEM private key block found")
		}
		switch block.Type {
		case "RSA PRIVATE KEY":
			return x509.ParsePKCS1PrivateKey(block.Bytes)
		case "PRIVATE KEY":
			parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
			if err != nil {
				return nil, err
			}
			rsaKey, ok := parsed.(*rsa.PrivateKey)
			if !ok {
				return nil, fmt.Errorf("PKCS#8 key is %T, not RSA", parsed)
			}
			return rsaKey, nil
		}
		// Not a private key block (a certificate, say) -- keep looking.
	}
}

// signValidationRequest makes the validation request the claim set of a JWT
// signed with the configured key. The consent service expects RS512 and
// typ=JWT.
func signValidationRequest(claims map[string]any, key *rsa.PrivateKey, algorithm string) (string, error) {
	payload, err := json.Marshal(claims)
	if err != nil {
		return "", fmt.Errorf("marshal validation request: %w", err)
	}

	alg, ok := signingAlgorithm(algorithm)
	if !ok {
		return "", fmt.Errorf("unsupported signing algorithm %q", algorithm)
	}

	hdrs := jws.NewHeaders()
	if err := hdrs.Set(jws.TypeKey, "JWT"); err != nil {
		return "", err
	}

	signed, err := jws.Sign(payload, jws.WithKey(alg, key, jws.WithProtectedHeaders(hdrs)))
	if err != nil {
		return "", fmt.Errorf("sign validation request: %w", err)
	}
	return string(signed), nil
}

func signingAlgorithm(name string) (jwa.SignatureAlgorithm, bool) {
	switch strings.ToUpper(name) {
	case "RS256":
		return jwa.RS256, true
	case "RS384":
		return jwa.RS384, true
	case "", "RS512":
		return jwa.RS512, true
	case "PS256":
		return jwa.PS256, true
	case "PS384":
		return jwa.PS384, true
	case "PS512":
		return jwa.PS512, true
	}
	return "", false
}

// --- the callout ----------------------------------------------------------

// validationVerdict is the consent service's answer.
type validationVerdict struct {
	// isValidPresent distinguishes "the service said false" from "the service
	// did not say": a missing isValid is a 500, not a denial.
	isValidPresent  bool
	isValid         bool
	modifiedPayload json.RawMessage
	consentInfo     string

	errorCode    string
	errorMessage string
	httpCode     int
}

type consentClient struct {
	mu      sync.Mutex
	clients map[string]*http.Client
}

func newConsentClient() *consentClient { return &consentClient{clients: map[string]*http.Client{}} }

// httpClient returns a client for this configuration, built once.
//
// A CA bundle may be supplied for a consent service behind a private CA. The
// certificate chain is ALWAYS verified; consentServiceVerifyHostName only
// controls whether the server's name must also match, mirroring the gateway's
// own upstream tls.verifyHostName flag.
func (c *consentClient) httpClient(cfg config) (*http.Client, error) {
	key := fmt.Sprintf("%s|%d|%t", cfg.consentServiceCACertPath, cfg.timeoutMS,
		cfg.consentServiceVerifyHostName)

	c.mu.Lock()
	defer c.mu.Unlock()
	if cl, ok := c.clients[key]; ok {
		return cl, nil
	}

	timeout := time.Duration(cfg.timeoutMS) * time.Millisecond
	transport := &http.Transport{}

	// The trust anchors: the system roots, plus the supplied bundle if any.
	// Built whenever either a bundle is given or the name check is off, since
	// the name-skipping path has to run the chain check itself.
	var pool *x509.CertPool
	if cfg.consentServiceCACertPath != "" || !cfg.consentServiceVerifyHostName {
		var err error
		pool, err = x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		if cfg.consentServiceCACertPath != "" {
			pemBytes, err := os.ReadFile(cfg.consentServiceCACertPath)
			if err != nil {
				return nil, fmt.Errorf("cannot read consentServiceCACertPath %q: %w",
					cfg.consentServiceCACertPath, err)
			}
			if !pool.AppendCertsFromPEM(pemBytes) {
				return nil, fmt.Errorf("consentServiceCACertPath %q holds no usable certificate",
					cfg.consentServiceCACertPath)
			}
		}
	}

	switch {
	case cfg.consentServiceVerifyHostName && pool != nil:
		transport.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}

	case !cfg.consentServiceVerifyHostName:
		// InsecureSkipVerify disables Go's BUILT-IN check so that the callback
		// below can run the same chain verification with DNSName left empty.
		// This is NOT "trust anything": VerifyPeerCertificate still rejects a
		// chain that does not lead to pool, and still enforces validity dates
		// and key usage. Only the name match is given up.
		//
		// Needed for a server certificate that carries no subjectAltName -- Go
		// refuses the legacy Common Name fallback outright, so no name the URL
		// could use would ever match.
		transport.TLSClientConfig = &tls.Config{
			MinVersion:            tls.VersionTLS12,
			InsecureSkipVerify:    true, //nolint:gosec // chain verified below
			VerifyPeerCertificate: verifyChainIgnoringName(pool),
		}
	}

	cl := &http.Client{Timeout: timeout, Transport: transport}
	c.clients[key] = cl
	return cl, nil
}

// verifyChainIgnoringName verifies the presented chain against pool, without
// checking the server's name.
func verifyChainIgnoringName(pool *x509.CertPool) func([][]byte, [][]*x509.Certificate) error {
	return func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
		if len(rawCerts) == 0 {
			return fmt.Errorf("consent service presented no certificate")
		}
		certs := make([]*x509.Certificate, 0, len(rawCerts))
		for _, raw := range rawCerts {
			cert, err := x509.ParseCertificate(raw)
			if err != nil {
				return fmt.Errorf("consent service certificate unparseable: %w", err)
			}
			certs = append(certs, cert)
		}
		intermediates := x509.NewCertPool()
		for _, cert := range certs[1:] {
			intermediates.AddCert(cert)
		}
		// DNSName is deliberately left empty -- that is the whole point.
		_, err := certs[0].Verify(x509.VerifyOptions{
			Roots:         pool,
			Intermediates: intermediates,
			KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		})
		if err != nil {
			return fmt.Errorf("consent service certificate not trusted: %w", err)
		}
		return nil
	}
}

// validate POSTs the signed JWT to the consent validation service and parses
// the verdict. This is a BLOCKING call on the request path.
func (c *consentClient) validate(
	ctx context.Context, cfg config, signedJWT string,
) (*validationVerdict, *consentError) {

	client, err := c.httpClient(cfg)
	if err != nil {
		return nil, failClientUnbuildable.raise()
	}

	url := strings.TrimRight(cfg.consentServiceBaseUrl, "/") + cfg.consentValidateEndpoint
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader([]byte(signedJWT)))
	if err != nil {
		return nil, failRequestUnbuildable.raise()
	}
	req.Header.Set("Authorization", "Basic "+cfg.consentServiceBasicAuthCredentials)
	req.Header.Set("Content-Type", "application/jwt")
	req.Header.Set("Accept", "application/json")

	resp, err := client.Do(req)
	if err != nil {
		return nil, failServiceUnreachable.raise()
	}
	defer func() { _ = resp.Body.Close() }()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return nil, failResponseUnreadable.raise()
	}

	var parsed map[string]json.RawMessage
	if err := json.Unmarshal(body, &parsed); err != nil {
		// Not JSON at all, so there is no isValid to read: a service fault.
		return nil, failResponseNotJSON.raise()
	}

	v := &validationVerdict{}
	if raw, ok := parsed[respIsValid]; ok && string(raw) != "null" {
		// The service may send a JSON boolean or a quoted string; both are
		// accepted, and anything else counts as not having said.
		var b bool
		if err := json.Unmarshal(raw, &b); err == nil {
			v.isValidPresent, v.isValid = true, b
		} else {
			var s string
			if err := json.Unmarshal(raw, &s); err == nil {
				v.isValidPresent, v.isValid = true, strings.EqualFold(s, "true")
			}
		}
	}
	if raw, ok := parsed[respModifiedPayload]; ok && string(raw) != "null" {
		v.modifiedPayload = raw
	}
	v.consentInfo = rawString(parsed[respConsentInfo])
	v.errorCode = rawString(parsed[respErrorCode])
	v.errorMessage = rawString(parsed[respErrorMessage])
	if raw, ok := parsed[respHTTPCode]; ok {
		var n int
		if err := json.Unmarshal(raw, &n); err == nil {
			v.httpCode = n
		} else {
			var s string
			if err := json.Unmarshal(raw, &s); err == nil {
				_, _ = fmt.Sscanf(s, "%d", &n)
				v.httpCode = n
			}
		}
	}
	return v, nil
}

// rawString renders a JSON value as a string: an actual JSON string unquoted,
// anything else as its raw JSON text. consentInformation is documented as a
// string but services have been seen to send an object.
func rawString(raw json.RawMessage) string {
	if len(raw) == 0 || string(raw) == "null" {
		return ""
	}
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		return s
	}
	return string(raw)
}
