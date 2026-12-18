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
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// legacyCNServer starts a TLS server whose certificate carries ONLY a Common
// Name and no subjectAltName -- the shape of the WSO2 Identity Server's
// default self-signed certificate. It returns the server and the path to a PEM
// file holding that certificate, usable as consentServiceCACertPath.
func legacyCNServer(t *testing.T) (*httptest.Server, string) {
	t.Helper()

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		// CommonName only. No DNSNames, no IPAddresses: no SAN extension.
		Subject:               pkix.Name{CommonName: "localhost", Organization: []string{"WSO2"}},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("cert: %v", err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if len(parsed.DNSNames) != 0 || len(parsed.IPAddresses) != 0 {
		t.Fatalf("test certificate unexpectedly carries a SAN")
	}

	path := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(path,
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}

	srv := httptest.NewUnstartedServer(http.HandlerFunc(
		func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }))
	srv.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv, path
}

// writeUnrelatedCA writes a self-signed certificate that signed nothing in
// this test, used to prove the chain really is checked when the name check is
// off.
func writeUnrelatedCA(t *testing.T, path string) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: "unrelated"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("cert: %v", err)
	}
	if err := os.WriteFile(path,
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
}

func TestHTTPClientVerifyHostName(t *testing.T) {
	srv, caPath := legacyCNServer(t)

	otherCA := filepath.Join(t.TempDir(), "other.pem")
	writeUnrelatedCA(t, otherCA)

	cases := []struct {
		name     string
		cfg      config
		wantErr  string
		wantCall bool
	}{
		{
			name: "name check on, no SAN: rejected",
			cfg: config{consentServiceCACertPath: caPath, timeoutMS: 5000,
				consentServiceVerifyHostName: true},
			wantErr: "certificate",
		},
		{
			name: "name check off, correct CA: accepted",
			cfg: config{consentServiceCACertPath: caPath, timeoutMS: 5000,
				consentServiceVerifyHostName: false},
			wantCall: true,
		},
		{
			name: "name check off, unrelated CA: still rejected",
			cfg: config{consentServiceCACertPath: otherCA, timeoutMS: 5000,
				consentServiceVerifyHostName: false},
			wantErr: "not trusted",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			client, err := newConsentClient().httpClient(tc.cfg)
			if err != nil {
				t.Fatalf("building the client failed: %v", err)
			}
			resp, err := client.Get(srv.URL)
			if tc.wantCall {
				if err != nil {
					t.Fatalf("want the call to succeed, got %v", err)
				}
				resp.Body.Close()
				return
			}
			if err == nil {
				resp.Body.Close()
				t.Fatalf("want the call rejected, it succeeded")
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("want an error mentioning %q, got %v", tc.wantErr, err)
			}
		})
	}
}
