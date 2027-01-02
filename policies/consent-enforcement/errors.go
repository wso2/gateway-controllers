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

import policy "github.com/wso2/api-platform/sdk/core/policy/v1alpha2"

// Every rejection this policy can produce, declared in one place.
//
// Each carries a stable CSE-<n> error code, so a rejection reported by a
// caller can be traced to the exact check that produced it without reading
// the prose of the description.
//
//	CSE-1xx  the token and its consent id claim
//	CSE-2xx  the request payload
//	CSE-3xx  building the validation request
//	CSE-4xx  talking to the consent validation service
//	CSE-5xx  the service's verdict
//	CSE-9xx  configuration
//
// SEVERAL ENTRIES DELIBERATELY SHARE A DESCRIPTION. Every way of failing to
// find the consent id is reported to the caller as the claim being absent,
// which is the existing behaviour and is kept; the code is what tells an
// operator which of them actually happened.
//
// A SHIPPED CODE IS NEVER REUSED OR RENUMBERED. Operators put these in
// runbooks and support tickets; a code that changes meaning between releases
// is worse than no code at all. Retire one by leaving its number unused.
//
// The CSE code is this policy's own and appears in the response body. It is
// not the analytics fault code: that is faultCode below, an SDK constant, and
// what the gateway files the rejection under. Entries that share a CSE
// description still differ here, because "no credential was presented" and
// "the credential is unusable" are different categories.

// failure is one entry in the catalogue: a stable code, the HTTP status it
// answers with, the Open Banking code, the description, and the fault the
// gateway records.
type failure struct {
	errorCode   string
	status      int
	code        string
	description string
	faultCode   string
	faultType   string
}

const (
	claimNotFound = "%s claim is not found in the JWT token"
	serviceFault  = "Unexpected error occurred at the consent validation service"
	jwtGenFailed  = "Error while generating JWT payload for consent validation"
)

// The catalogue.
var (
	// CSE-1xx -- the token and its consent id claim. All six are reported to
	// the caller as the claim being absent. No token at all is a MISSING
	// credential; a token that is present but unusable is an INVALID one.
	failNoAuthHeader = failure{"CSE-101", 401, codeUnauthorized, claimNotFound,
		policy.FaultCodeAuthMissingCredentials, policy.FaultTypeAuthentication}
	failBasicCredential = failure{"CSE-102", 401, codeUnauthorized, claimNotFound,
		policy.FaultCodeAuthInvalidCredentials, policy.FaultTypeAuthentication}
	failNotAJWT = failure{"CSE-103", 401, codeUnauthorized, claimNotFound,
		policy.FaultCodeAuthInvalidCredentials, policy.FaultTypeAuthentication}
	failPayloadUndecodable = failure{"CSE-104", 400, codeBadRequest,
		"Failed to decode the JWT token payload. The token may be malformed or corrupted",
		policy.FaultCodeAuthInvalidCredentials, policy.FaultTypeAuthentication}
	failClaimAbsent = failure{"CSE-105", 401, codeUnauthorized, claimNotFound,
		policy.FaultCodeAuthInvalidCredentials, policy.FaultTypeAuthentication}
	failClaimNotString = failure{"CSE-106", 401, codeUnauthorized, claimNotFound,
		policy.FaultCodeAuthInvalidCredentials, policy.FaultTypeAuthentication}

	// CSE-2xx -- the request payload. The caller's body could not be used.
	failInvalidJSONPayload = failure{"CSE-201", 400, codeBadRequest, "Invalid JSON payload",
		policy.FaultCodeInvalidRequestBody, policy.FaultTypeValidation}

	// CSE-3xx -- building the validation request. Not the caller's fault, so
	// a mediation failure rather than an authentication one.
	failSigningKeyUnavailable = failure{"CSE-301", 500, codeServerError, jwtGenFailed,
		policy.FaultCodeMediationFailed, policy.FaultTypeMediation}
	failRequestUnsignable = failure{"CSE-302", 500, codeServerError, jwtGenFailed,
		policy.FaultCodeMediationFailed, policy.FaultTypeMediation}

	// CSE-4xx -- talking to the consent validation service. The policy could
	// not do its job; none of these is a verdict on the caller.
	failClientUnbuildable = failure{"CSE-401", 500, codeServerError, serviceFault,
		policy.FaultCodeMediationFailed, policy.FaultTypeMediation}
	failRequestUnbuildable = failure{"CSE-402", 500, codeServerError, serviceFault,
		policy.FaultCodeMediationFailed, policy.FaultTypeMediation}
	failServiceUnreachable = failure{"CSE-403", 500, codeServerError, serviceFault,
		policy.FaultCodeMediationFailed, policy.FaultTypeMediation}
	failResponseUnreadable = failure{"CSE-404", 500, codeServerError, serviceFault,
		policy.FaultCodeMediationFailed, policy.FaultTypeMediation}
	failResponseNotJSON = failure{"CSE-405", 500, codeServerError, serviceFault,
		policy.FaultCodeMediationFailed, policy.FaultTypeMediation}
	failVerdictMissing = failure{"CSE-406", 500, codeServerError, serviceFault,
		policy.FaultCodeMediationFailed, policy.FaultTypeMediation}
	failPayloadUnappendable = failure{"CSE-407", 500, codeServerError, serviceFault,
		policy.FaultCodeMediationFailed, policy.FaultTypeMediation}

	// CSE-5xx -- the service's verdict. The code and description are the
	// service's own, relayed as it sent them; only errorCode is this policy's.
	// This is the one entry that is a genuine denial of the caller, so it is
	// the one that files as authorization rather than mediation.
	failConsentDenied = failure{"CSE-501", 401, codeUnauthorized, "Consent validation failed",
		policy.FaultCodeAuthForbidden, policy.FaultTypeAuthorization}

	// CSE-9xx -- configuration. The attachment is unusable, which is this
	// gateway's problem however the caller is answered.
	failMisconfigured = failure{"CSE-901", 500, codeServerError, serviceFault,
		policy.FaultCodeMediationFailed, policy.FaultTypeMediation}
)

// catalogue lists every failure, so a test can assert the codes are unique and
// the documentation can be checked against the code.
var catalogue = []failure{
	failNoAuthHeader, failBasicCredential, failNotAJWT, failPayloadUndecodable,
	failClaimAbsent, failClaimNotString,
	failInvalidJSONPayload,
	failSigningKeyUnavailable, failRequestUnsignable,
	failClientUnbuildable, failRequestUnbuildable, failServiceUnreachable,
	failResponseUnreadable, failResponseNotJSON, failVerdictMissing,
	failPayloadUnappendable,
	failConsentDenied,
	failMisconfigured,
}

// raise builds the rejection, filling in the description template when the
// entry has one.
func (f failure) raise(args ...interface{}) *consentError {
	description := f.description
	if len(args) > 0 {
		description = sprintf(f.description, args...)
	}
	return &consentError{
		errorCode:   f.errorCode,
		status:      f.status,
		code:        f.code,
		description: description,
		faultCode:   f.faultCode,
		faultType:   f.faultType,
	}
}
