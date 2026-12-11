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
	"fmt"

	policy "github.com/wso2/api-platform/sdk/core/policy/v1alpha2"
)

// Every rejection this policy can produce, declared in one place.
//
// Each carries a stable MTE-<n> error code, so a rejection reported by a
// caller can be traced to the exact check that produced it without reading
// the prose of the description. Two failures that share a fault code still
// have different MTE codes, because they are different problems with
// different fixes.
//
//	MTE-1xx  the certificate in a header
//	MTE-2xx  the certificate on the connection
//	MTE-9xx  configuration
//
// A SHIPPED CODE IS NEVER REUSED OR RENUMBERED. Operators put these in
// runbooks and support tickets; a code that changes meaning between releases
// is worse than no code at all. Retire one by leaving its number unused.
//
// The MTE code is this policy's own and appears in the response body. It is
// not the analytics fault code: that is faultCode below, an SDK constant, and
// what the gateway files the rejection under. "No certificate presented" is
// a missing credential and "a certificate that did not verify" is an invalid
// one, which is why the two MTE codes of each mode map to different SDK
// constants.
type failure struct {
	errorCode   string
	code        string
	description string
	faultCode   string
	faultType   string
}

// The catalogue.
var (
	// Header mode.
	failHeaderCertMissing = failure{
		errorCode:   "MTE-101",
		code:        errCode,
		description: "Certificate not found in the header",
		faultCode:   policy.FaultCodeAuthMissingCredentials,
		faultType:   policy.FaultTypeAuthentication,
	}
	failHeaderCertUnparseable = failure{
		errorCode:   "MTE-102",
		code:        errCode,
		description: "Error parsing the certificate from the header",
		faultCode:   policy.FaultCodeAuthInvalidCredentials,
		faultType:   policy.FaultTypeAuthentication,
	}
	// Connection mode.
	failConnectionCertMissing = failure{
		errorCode:   "MTE-201",
		code:        errCode,
		description: "Certificate not found in the request",
		faultCode:   policy.FaultCodeAuthMissingCredentials,
		faultType:   policy.FaultTypeAuthentication,
	}
	failConnectionCertUnverified = failure{
		errorCode:   "MTE-202",
		code:        errCode,
		description: "Certificate in the request did not pass verification",
		faultCode:   policy.FaultCodeAuthInvalidCredentials,
		faultType:   policy.FaultTypeAuthentication,
	}
	// Configuration. Not the caller's fault, so it is a mediation failure
	// rather than an authentication one, however the caller is answered.
	failMisconfigured = failure{
		errorCode:   "MTE-901",
		code:        errCode,
		description: "Policy configuration is unusable",
		faultCode:   policy.FaultCodeMediationFailed,
		faultType:   policy.FaultTypeMediation,
	}
)

// catalogue lists every failure, so a test can assert the codes are unique and
// the documentation can be checked against the code.
var catalogue = []failure{
	failHeaderCertMissing,
	failHeaderCertUnparseable,
	failConnectionCertMissing,
	failConnectionCertUnverified,
	failMisconfigured,
}

// fill returns the description with any format arguments applied.
func (f failure) fill(args ...interface{}) string {
	if len(args) == 0 {
		return f.description
	}
	return fmt.Sprintf(f.description, args...)
}
