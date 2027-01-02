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

// Package consentenforcement validates each request against an Open Banking
// consent service, for the WSO2 API Platform Gateway.
//
// What it does, per request:
//
//  1. Pull the consent id out of the bearer token's claims.
//  2. Build a validation request describing the whole call -- headers, body,
//     consent id, elected resource, user and client.
//  3. Sign that as a JWT and POST it to the consent validation service.
//  4. Act on the verdict: allow (optionally swapping in a modified body and
//     attaching consent information), or reject with the service's own error.
//
// This policy makes a BLOCKING outbound call on the request path. Every request
// to a route carrying it waits for the consent service.
package consentenforcement

import (
	"encoding/json"
	"fmt"
	"strings"
)

// Field names of the validation request the consent service expects.
const (
	tagHeaders         = "headers"
	tagBody            = "body"
	tagConsentID       = "consentId"
	tagElectedResource = "electedResource"
	tagResourceParams  = "resourceParams"
	tagUserID          = "userId"
	tagClientID        = "clientId"

	tagResource   = "resource"
	tagHTTPMethod = "httpMethod"
	tagContext    = "context"
)

// Field names of the validation response.
const (
	respIsValid         = "isValid"
	respModifiedPayload = "modifiedPayload"
	respConsentInfo     = "consentInformation"
	respErrorCode       = "errorCode"
	respErrorMessage    = "errorMessage"
	respHTTPCode        = "httpCode"
)

const (
	defaultValidateEndpoint = "/api/fs/consent/validate/validate"
	defaultInfoHeader       = "Account-Request-Information"
	errTitle                = "Consent Enforcement Error"
)

// The Open Banking codes this policy answers with.
const (
	codeBadRequest   = "Bad Request"
	codeUnauthorized = "Unauthorized"
	codeServerError  = "Internal Server Error"
)

// consentError is a failure that maps onto the Open Banking error response.
// Every one is built from the catalogue in errors.go.
//
// faultCode and faultType are what the GATEWAY records, and are SDK constants
// rather than numbers this policy made up: the code's range decides the
// analytics category. They are carried here, not derived from the status,
// because two failures answering with the same status can belong to different
// categories -- a denied consent and an unreachable service are both answered
// from this type, and only the first is a verdict on the caller.
type consentError struct {
	errorCode   string
	status      int
	code        string
	description string
	faultCode   string
	faultType   string
}

func (e *consentError) Error() string { return fmt.Sprintf("%s: %s", e.errorCode, e.description) }

// sprintf is fmt.Sprintf, named so errors.go need not import fmt.
func sprintf(format string, args ...interface{}) string {
	return fmt.Sprintf(format, args...)
}

// errorBody renders the common error shape: the errorCode that identifies the
// exact failure, then the Open Banking code, title and description.
//
// code and title keep the values the Open Banking error shape expects, so a
// client that already parses them is unaffected; errorCode is additional.
func (e *consentError) errorBody() []byte {
	b, err := json.Marshal(map[string]string{
		"errorCode":   e.errorCode,
		"code":        e.code,
		"title":       errTitle,
		"description": e.description,
	})
	if err != nil {
		return []byte(`{"errorCode":"` + e.errorCode +
			`","code":"Internal Server Error","title":"Consent Enforcement Error"}`)
	}
	return b
}

// config is the validated parameter set for one attachment.
type config struct {
	consentIdClaimName string

	consentServiceBaseUrl              string
	consentValidateEndpoint            string
	consentServiceBasicAuthCredentials string
	consentServiceCACertPath           string
	// consentServiceVerifyHostName controls ONLY whether the consent
	// service's certificate must also match the host in
	// consentServiceBaseUrl. The chain is verified either way. Mirrors the
	// gateway's own upstream `tls.verifyHostName`.
	consentServiceVerifyHostName bool
	timeoutMS                    int

	signingKeyPath   string
	signingAlgorithm string

	apiContext string
	// tokenHeaders names the headers to look for the bearer token in, read
	// from the DOWNSTREAM SNAPSHOT -- the client request as it arrived,
	// before any policy touched it.
	tokenHeaders   []string
	userIdClaim    string
	clientIdClaims []string
	clientIdHeader string

	infoHeaderName string
}

// validationRequest builds the JWT claim set the consent service expects.
type validationRequest struct {
	headers         map[string]string
	body            map[string]any
	consentID       string
	electedResource string
	resource        string
	httpMethod      string
	context         string
	userID          string
	clientID        string
}

func (v validationRequest) toClaims() map[string]any {
	return map[string]any{
		tagHeaders:         v.headers,
		tagBody:            v.body,
		tagConsentID:       v.consentID,
		tagElectedResource: v.electedResource,
		tagUserID:          v.userID,
		tagClientID:        v.clientID,
		tagResourceParams: map[string]string{
			tagResource:   v.resource,
			tagHTTPMethod: v.httpMethod,
			tagContext:    v.context,
		},
	}
}

// electedResource is the request path with the API context stripped.
//
// IMPORTANT: this is the CONCRETE path (/accounts/abc-123), not the matched
// route template (/accounts/{AccountId}), because the gateway does not expose
// the matched template to a policy. A consent service that pattern-matches on
// templates needs apiContext set correctly, and may need to tolerate concrete
// ids. This is the likeliest thing to need attention in a real deployment.
func electedResource(path, apiContext string) string {
	p := path
	if i := strings.IndexAny(p, "?#"); i >= 0 {
		p = p[:i]
	}
	if apiContext != "" && strings.HasPrefix(p, apiContext) {
		trimmed := strings.TrimPrefix(p, apiContext)
		if trimmed == "" {
			return "/"
		}
		if !strings.HasPrefix(trimmed, "/") {
			trimmed = "/" + trimmed
		}
		return trimmed
	}
	return p
}
