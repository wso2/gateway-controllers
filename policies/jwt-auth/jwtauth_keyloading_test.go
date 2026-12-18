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

package jwtauth

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// certificatePEM returns a self-signed PEM certificate for the key pair.
func certificatePEM(t *testing.T, public crypto.PublicKey, private crypto.Signer) string {
	t.Helper()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "jwt-auth-test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, public, private)
	if err != nil {
		t.Fatalf("failed to create certificate: %v", err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

// publicKeyPEM returns the key as a PEM "PUBLIC KEY" block.
func publicKeyPEM(t *testing.T, public crypto.PublicKey) string {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(public)
	if err != nil {
		t.Fatalf("failed to marshal public key: %v", err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}

// writeFile writes data to a new file in a test directory and returns its path.
func writeFile(t *testing.T, name, data string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
		t.Fatalf("failed to write %s: %v", name, err)
	}
	return path
}

func TestParsePublicKeyFromStringUncached(t *testing.T) {
	rsaKey, _ := generateTestKeys(t)
	ecKey, _ := generateTestECKeys(t)
	edPublic, edPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("failed to generate Ed25519 key: %v", err)
	}

	tests := []struct {
		name    string
		pem     string
		want    string // "rsa", "ecdsa", or "" for an error
		errPart string
	}{
		{name: "not PEM", pem: "not a PEM block", errPart: "failed to decode PEM block"},
		{name: "PEM that is neither a certificate nor a key",
			pem:     string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: []byte("garbage")})),
			errPart: "failed to parse public key"},
		{name: "RSA public key", pem: publicKeyPEM(t, &rsaKey.PublicKey), want: "rsa"},
		{name: "EC public key", pem: publicKeyPEM(t, &ecKey.PublicKey), want: "ecdsa"},
		{name: "Ed25519 public key", pem: publicKeyPEM(t, edPublic),
			errPart: "does not contain a supported public key"},
		{name: "RSA certificate", pem: certificatePEM(t, &rsaKey.PublicKey, rsaKey), want: "rsa"},
		{name: "EC certificate", pem: certificatePEM(t, &ecKey.PublicKey, ecKey), want: "ecdsa"},
		{name: "Ed25519 certificate", pem: certificatePEM(t, edPublic, edPrivate),
			errPart: "certificate does not contain a supported public key"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			key, err := parsePublicKeyFromStringUncached(tc.pem)
			if tc.want == "" {
				if err == nil || !strings.Contains(err.Error(), tc.errPart) {
					t.Fatalf("want an error containing %q, got key %T and error %v", tc.errPart, key, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			switch key.(type) {
			case *rsa.PublicKey:
				if tc.want != "rsa" {
					t.Fatalf("got an RSA key, want %s", tc.want)
				}
			case *ecdsa.PublicKey:
				if tc.want != "ecdsa" {
					t.Fatalf("got an ECDSA key, want %s", tc.want)
				}
			default:
				t.Fatalf("got key type %T, want %s", key, tc.want)
			}
		})
	}
}

func TestLoadPublicKeyFromCertificate(t *testing.T) {
	ecKey, _ := generateTestECKeys(t)

	key, err := loadPublicKeyFromCertificate(writeFile(t, "cert.pem", certificatePEM(t, &ecKey.PublicKey, ecKey)))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if _, ok := key.(*ecdsa.PublicKey); !ok {
		t.Fatalf("got key type %T, want *ecdsa.PublicKey", key)
	}

	if _, err := loadPublicKeyFromCertificate(filepath.Join(t.TempDir(), "missing.pem")); err == nil ||
		!strings.Contains(err.Error(), "failed to read certificate file") {
		t.Fatalf("want a read error for a missing file, got %v", err)
	}
}

func TestLoadTLSConfig(t *testing.T) {
	rsaKey, _ := generateTestKeys(t)

	cfg, err := loadTLSConfig(writeFile(t, "ca.pem", certificatePEM(t, &rsaKey.PublicKey, rsaKey)))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.RootCAs == nil || cfg.InsecureSkipVerify {
		t.Fatalf("want a config that trusts the CA and verifies certificates, got %+v", cfg)
	}

	if _, err := loadTLSConfig(filepath.Join(t.TempDir(), "missing.pem")); err == nil ||
		!strings.Contains(err.Error(), "failed to read certificate file") {
		t.Fatalf("want a read error for a missing file, got %v", err)
	}
	if _, err := loadTLSConfig(writeFile(t, "ca.pem", "not a certificate")); err == nil ||
		!strings.Contains(err.Error(), "failed to parse PEM certificate") {
		t.Fatalf("want a parse error for a file without a certificate, got %v", err)
	}
}

// Unparseable durations fall back to their defaults, so the policy still verifies tokens.
func TestJWTAuthPolicy_UnparseableDurationsFallBackToDefaults(t *testing.T) {
	resetJWTAuthSingletonCache(t)

	privateKey, publicKey := generateTestKeys(t)
	jwksServer := createJWKSServer(t, publicKey, "test-kid")
	defer jwksServer.Close()

	params := newRemoteParams(jwksServer.URL + "/jwks.json")
	for _, name := range []string{"leeway", "jwksCacheTtl", "jwksFetchTimeout", "jwksFetchRetryInterval",
		"tokenCacheTtl", "negativeCacheTtl"} {
		params[name] = "not-a-duration"
	}
	params["issuers"] = []interface{}{"km-primary"}

	// Expired 10s ago: inside the default 30s leeway.
	token := createTestTokenWithExpiry(t, privateKey, map[string]interface{}{
		"sub": "user-123",
		"iss": "https://issuer.example.com",
	}, time.Now().Add(-10*time.Second))

	ctx, action := executeOnRequestHeaders(t, params, authHeader("Authorization", "Bearer", token))
	assertAuthSuccess(t, ctx, action)
}
