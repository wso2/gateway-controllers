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

// Package mtlsenforcement - mTLS enforcement policy, for the WSO2 API Platform
// Gateway.
//
//	transportCertAsHeaderEnabled = true   the client certificate arrives in a
//	                                      HEADER, put there by a TLS-terminating
//	                                      proxy in front of the gateway. Parse it
//	                                      and reject if it is absent or unparseable.
//	transportCertAsHeaderEnabled = false  the client certificate is on the TLS
//	                                      CONNECTION itself. Reject if absent.
//
// Both reject with 401 and the Open Banking error shape.
//
// The policy only requires that a certificate is there; it does not decide
// which issuers are acceptable. Authenticating the caller against a set of
// client certificate authorities is the mtls-auth policy's job.
package mtlsenforcement

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"log/slog"
	"net/url"
	"strings"

	policy "github.com/wso2/api-platform/sdk/core/policy/v1alpha2"
)

const (
	beginCertificate = "-----BEGIN CERTIFICATE-----"
	endCertificate   = "-----END CERTIFICATE-----"

	errTitle = "MTLS Enforcement Error"
	errCode  = "Unauthorized"

	// statusCode is the status every rejection carries. It is not
	// configurable: the one thing this policy decides is whether the caller
	// presented a client certificate, and a caller who did not is
	// unauthenticated, which is what 401 means. An API that wants a different
	// status shapes the rejection in a fault policy, where the fault details
	// this policy declares are available.
	statusCode = 401
)

// MTLSEnforcementPolicy is stateless: GetPolicy returns one instance per
// attachment and the gateway runs it on every goroutine serving that route.
type MTLSEnforcementPolicy struct{}

var (
	_ policy.Policy              = (*MTLSEnforcementPolicy)(nil)
	_ policy.RequestHeaderPolicy = (*MTLSEnforcementPolicy)(nil)
)

type config struct {
	transportCertAsHeaderEnabled bool
	transportCertHeaderName      string
	isClientCertificateEncoded   bool
	requireValidPeerCert         bool
}

// GetPolicy is the required exported factory, called once per attachment at
// configuration time. An error here rejects the deployment, so a missing
// header name surfaces then rather than when a real request arrives.
func GetPolicy(metadata policy.PolicyMetadata, params map[string]interface{}) (policy.Policy, error) {
	cfg, err := parseConfig(params)
	if err != nil {
		return nil, err
	}

	slog.Debug("[mtls-enforcement]: policy attached",
		"api", metadata.APIName,
		"apiVersion", metadata.APIVersion,
		"route", metadata.RouteName,
		"transportCertAsHeaderEnabled", cfg.transportCertAsHeaderEnabled,
		"transportCertHeaderName", cfg.transportCertHeaderName,
		"isClientCertificateEncoded", cfg.isClientCertificateEncoded,
		"requireValidPeerCert", cfg.requireValidPeerCert)

	return &MTLSEnforcementPolicy{}, nil
}

func parseConfig(params map[string]interface{}) (config, error) {
	cfg := config{
		transportCertAsHeaderEnabled: boolParam(params, "transportCertAsHeaderEnabled", false),
		transportCertHeaderName:      stringParam(params, "transportCertHeaderName", ""),
		isClientCertificateEncoded:   boolParam(params, "isClientCertificateEncoded", false),
		requireValidPeerCert:         boolParam(params, "requireValidPeerCert", true),
	}

	if cfg.transportCertAsHeaderEnabled && strings.TrimSpace(cfg.transportCertHeaderName) == "" {
		return cfg, fmt.Errorf("mtls-enforcement: transportCertHeaderName is required " +
			"when transportCertAsHeaderEnabled is true")
	}
	return cfg, nil
}

// Mode asks for the request header phase only -- no body is read, so this
// policy never forces the chain to buffer.
func (p *MTLSEnforcementPolicy) Mode() policy.ProcessingMode {
	return policy.ProcessingMode{
		RequestHeaderMode:  policy.HeaderModeProcess,
		RequestBodyMode:    policy.BodyModeSkip,
		ResponseHeaderMode: policy.HeaderModeSkip,
		ResponseBodyMode:   policy.BodyModeSkip,
	}
}

// OnRequestHeaders enforces the client certificate, by whichever route the
// configuration selects.
func (p *MTLSEnforcementPolicy) OnRequestHeaders(
	_ context.Context,
	reqCtx *policy.RequestHeaderContext,
	params map[string]interface{},
) policy.RequestHeaderAction {
	slog.Info("[mtls-enforcement]: policy executed", "phase", "requestHeaders",
		"method", reqCtx.Method, "path", reqCtx.Path)

	cfg, err := parseConfig(params)
	if err != nil {
		// Unreachable: GetPolicy rejected the deployment on the same input. A
		// configuration error must never be read as "certificate present".
		slog.Error("[mtls-enforcement]: configuration unusable at request time", "error", err)
		return reject(failMisconfigured)
	}

	if cfg.transportCertAsHeaderEnabled {
		return p.enforceHeader(reqCtx, cfg)
	}
	return p.enforceConnection(reqCtx, cfg)
}

// enforceHeader takes the certificate from a header and rejects the request if
// it is missing or will not parse.
func (p *MTLSEnforcementPolicy) enforceHeader(
	reqCtx *policy.RequestHeaderContext, cfg config,
) policy.RequestHeaderAction {

	values := reqCtx.Headers.Get(cfg.transportCertHeaderName)
	raw := ""
	if len(values) > 0 {
		raw = values[0]
	}
	if strings.TrimSpace(raw) == "" {
		slog.Info("[mtls-enforcement]: rejecting request, certificate header absent",
			"header", cfg.transportCertHeaderName, "path", reqCtx.Path)
		return reject(failHeaderCertMissing)
	}

	if _, err := parseCertificate(raw, cfg.isClientCertificateEncoded); err != nil {
		slog.Info("[mtls-enforcement]: rejecting request, certificate header unparseable",
			"header", cfg.transportCertHeaderName, "path", reqCtx.Path, "error", err)
		return reject(failHeaderCertUnparseable)
	}

	slog.Debug("[mtls-enforcement]: certificate accepted from header",
		"header", cfg.transportCertHeaderName, "path", reqCtx.Path)
	return nil
}

// enforceConnection reads the certificate off the TLS connection.
//
// PRESENCE IS NOT ENOUGH, and this is the subtle part. The SDK is explicit that
// the gateway's TLS listener does NOT close a connection whose client
// certificate failed verification -- it reports the verdict and lets the policy
// decide. So a certificate can be present and invalid. requireValidPeerCert
// (default true) demands a positive verdict and treats a missing one as a
// failure; set it false to accept mere presence.
func (p *MTLSEnforcementPolicy) enforceConnection(
	reqCtx *policy.RequestHeaderContext, cfg config,
) policy.RequestHeaderAction {

	// PeerCertificate() is the SDK's nil-safe accessor. It deliberately never
	// falls back to request headers, which a caller could forge.
	tls := reqCtx.PeerCertificate()

	if tls == nil || !tls.MTLS {
		slog.Info("[mtls-enforcement]: rejecting request, no client certificate on the connection",
			"path", reqCtx.Path, "method", reqCtx.Method)
		return reject(failConnectionCertMissing)
	}

	if cfg.requireValidPeerCert {
		// Nil means no verdict was reported, which the SDK says must be treated
		// as a deny -- never as "not checked, therefore fine".
		if tls.PeerCertValid == nil || !*tls.PeerCertValid {
			slog.Info("[mtls-enforcement]: rejecting request, client certificate did not verify",
				"path", reqCtx.Path, "subjectDN", tls.SubjectDN,
				"verdictReported", tls.PeerCertValid != nil)
			return reject(failConnectionCertUnverified)
		}
	}

	slog.Debug("[mtls-enforcement]: client certificate accepted from the connection",
		"path", reqCtx.Path, "subjectDN", tls.SubjectDN, "thumbprint", tls.SHA256Thumbprint)
	return nil
}

// reject renders the common error shape: the errorCode that identifies the
// exact check that failed, then the Open Banking code, title and description.
//
// code and title keep the values the Open Banking error shape expects, so a
// client that already parses them is unaffected; errorCode is additional.
//
// The fault declaration beside it is what the gateway reports: without it the
// analytics event carries a bare status code and the API's fault policies
// never run for the rejection. Its Code is an SDK constant, so the rejection
// lands in the authentication category; Message is the same client-safe
// sentence as the body's description, and the MTE code goes to Description,
// which reaches fault policies and analytics but never the client. Policy is
// left unset: the gateway fills it in.
func reject(f failure, args ...interface{}) policy.ImmediateResponse {
	description := f.fill(args...)

	body, err := json.Marshal(map[string]string{
		"errorCode":   f.errorCode,
		"code":        f.code,
		"title":       errTitle,
		"description": description,
	})
	if err != nil {
		body = []byte(`{"errorCode":"` + f.errorCode + `","code":"Unauthorized","title":"MTLS Enforcement Error"}`)
	}

	return policy.ImmediateResponse{
		StatusCode: statusCode,
		Headers:    map[string]string{"content-type": "application/json"},
		Body:       body,
		IsFault:    true,
		Fault: &policy.FaultDetails{
			Code:        f.faultCode,
			Type:        f.faultType,
			Direction:   policy.DirectionRequest,
			Message:     description,
			Description: f.errorCode,
		},
	}
}

// parseCertificate ports MTLSEnforcementUtils.parseCertificate.
//
// Two input shapes, selected by isClientCertificateEncoded:
//
//	false  a PEM body whose line breaks were flattened to SPACES in transit.
//	       Strip the markers, turn spaces back into newlines, re-wrap, decode.
//	true   a URL-encoded, base64 (possibly PEM-wrapped) certificate. URL-decode,
//	       strip markers, base64-decode to DER.
func parseCertificate(certificate string, encoded bool) (*x509.Certificate, error) {
	if encoded {
		// Decode ONLY when the value actually carries a percent-escape.
		//
		// Decoding unconditionally corrupts certificates: URL decoding turns
		// "+" into a space, and base64 uses "+" as a digit, so a value that
		// was NOT url-encoded but happens to contain "+" loses a byte wherever
		// one appeared and is then rejected as unparseable though it was fine.
		//
		// This costs nothing for genuinely encoded input: a correctly
		// url-encoded base64 string spells "+" as "%2B", so it still contains
		// "%" and is still decoded.
		decoded := certificate
		if strings.Contains(certificate, "%") {
			var err error
			decoded, err = url.QueryUnescape(certificate)
			if err != nil {
				return nil, fmt.Errorf("url decode: %w", err)
			}
		}
		content := stripMarkers(decoded)
		// Whitespace is not valid inside base64 and survives some proxies.
		content = strings.NewReplacer(" ", "", "\n", "", "\r", "", "\t", "").Replace(content)
		der, err := base64.StdEncoding.DecodeString(content)
		if err != nil {
			return nil, fmt.Errorf("base64 decode: %w", err)
		}
		return x509.ParseCertificate(der)
	}

	// Not encoded: the line breaks were flattened to spaces in transit, so
	// rebuild the PEM by turning them back into newlines.
	body := stripMarkers(certificate)
	body = strings.TrimSpace(body)
	body = strings.ReplaceAll(body, " ", "\n")
	body = strings.TrimSpace(body)

	rebuilt := beginCertificate + "\n" + body + "\n" + endCertificate + "\n"
	block, _ := pem.Decode([]byte(rebuilt))
	if block == nil {
		return nil, fmt.Errorf("value is not a PEM certificate")
	}
	if block.Type != "CERTIFICATE" {
		return nil, fmt.Errorf("PEM block is %q, not CERTIFICATE", block.Type)
	}
	return x509.ParseCertificate(block.Bytes)
}

// stripMarkers removes the BEGIN/END lines wherever they appear, with or
// without their line endings.
func stripMarkers(s string) string {
	for _, sep := range []string{"\r\n", "\n"} {
		s = strings.ReplaceAll(s, beginCertificate+sep, "")
		s = strings.ReplaceAll(s, sep+endCertificate, "")
	}
	s = strings.ReplaceAll(s, beginCertificate, "")
	s = strings.ReplaceAll(s, endCertificate, "")
	return s
}
