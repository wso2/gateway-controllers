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
	"encoding/json"
	"os"
	"regexp"
	"strings"
	"testing"

	policy "github.com/wso2/api-platform/sdk/core/policy/v1alpha2"
)

// docPath is the published documentation for this policy's current version.
// The error table there is the contract a caller reads, so it is checked
// against the catalogue rather than trusted to stay in step by hand.
const docPath = "../../docs/consent-enforcement/v1.0/docs/consent-enforcement.md"

// The error catalogue is a contract: operators and callers put these codes in
// runbooks and support tickets, so it is checked rather than trusted.

func TestErrorCatalogueIsWellFormed(t *testing.T) {
	seen := map[string]bool{}

	for _, f := range catalogue {
		if !strings.HasPrefix(f.errorCode, "CSE-") {
			t.Errorf("%q is not a CSE code", f.errorCode)
		}
		if seen[f.errorCode] {
			t.Errorf("%s is used by more than one failure", f.errorCode)
		}
		seen[f.errorCode] = true

		if strings.TrimSpace(f.description) == "" {
			t.Errorf("%s has no description", f.errorCode)
		}
		if f.status < 400 || f.status > 599 {
			t.Errorf("%s answers with status %d", f.errorCode, f.status)
		}
	}

	if len(catalogue) != 18 {
		t.Errorf("the catalogue holds %d failures; update the documentation's "+
			"error table and this count together", len(catalogue))
	}
}

// Every rejection must declare a fault, with a code from the SDK rather than a
// number this policy made up: the number decides the analytics category, and
// without the declaration the gateway records a bare status code and the API's
// fault policies never run.
func TestEveryFailureDeclaresItsFault(t *testing.T) {
	// The SDK constants this policy is allowed to raise, and the type each one
	// must carry. A code outside this set is either invented or from the wrong
	// range, and both are bugs.
	allowed := map[string]string{
		policy.FaultCodeAuthMissingCredentials: policy.FaultTypeAuthentication,
		policy.FaultCodeAuthInvalidCredentials: policy.FaultTypeAuthentication,
		policy.FaultCodeInvalidRequestBody:     policy.FaultTypeValidation,
		policy.FaultCodeMediationFailed:        policy.FaultTypeMediation,
		policy.FaultCodeAuthForbidden:          policy.FaultTypeAuthorization,
	}

	for _, f := range catalogue {
		t.Run(f.errorCode, func(t *testing.T) {
			// Only the templated descriptions take an argument; passing one to
			// an entry without a verb would corrupt the sentence.
			var cerr *consentError
			if strings.Contains(f.description, "%s") {
				cerr = f.raise("consent_id")
			} else {
				cerr = f.raise()
			}
			resp := respond(cerr)

			if !resp.IsFault {
				t.Error("IsFault is false; the gateway would record this rejection as a success")
			}
			if resp.Fault == nil {
				t.Fatal("no Fault details")
			}
			wantType, ok := allowed[resp.Fault.Code]
			if !ok {
				t.Fatalf("Code = %q, which is not one of this policy's SDK constants", resp.Fault.Code)
			}
			if resp.Fault.Type != wantType {
				t.Errorf("Type = %q, want %q for code %s", resp.Fault.Type, wantType, resp.Fault.Code)
			}
			if resp.Fault.Direction != policy.DirectionRequest {
				t.Errorf("Direction = %q, want %q", resp.Fault.Direction, policy.DirectionRequest)
			}
			// Message reaches the client, so it must be the same client-safe
			// sentence the body already carried.
			if resp.Fault.Message != cerr.description {
				t.Errorf("Message = %q, want the client-safe description %q",
					resp.Fault.Message, cerr.description)
			}
			// The CSE code is internal detail: useful to a fault policy and to
			// analytics, not part of what the client is told.
			if resp.Fault.Description != f.errorCode {
				t.Errorf("Description = %q, want the CSE code %q", resp.Fault.Description, f.errorCode)
			}
			// Policy is the gateway's to fill; anything set here is overwritten.
			if resp.Fault.Policy != "" {
				t.Errorf("Policy = %q, want it left for the gateway", resp.Fault.Policy)
			}

			// The declaration is additive: the status and the bytes a client
			// parses are unchanged by it.
			if resp.StatusCode != f.status {
				t.Errorf("StatusCode = %d, want %d", resp.StatusCode, f.status)
			}
			var body map[string]string
			if err := json.Unmarshal(resp.Body, &body); err != nil {
				t.Fatalf("body is not JSON: %v", err)
			}
			if body["errorCode"] != f.errorCode || body["code"] != f.code ||
				body["title"] != errTitle || body["description"] != cerr.description {
				t.Errorf("body = %#v, want the unchanged error shape", body)
			}
			if resp.Headers["content-type"] != "application/json" {
				t.Errorf("content-type = %q", resp.Headers["content-type"])
			}
		})
	}
}

// A denied consent is the one rejection that is a verdict on the caller, so it
// must not file as a mediation failure alongside "the service was unreachable".
func TestDenialFilesAsAuthorization(t *testing.T) {
	resp := respond(denial(&validationVerdict{
		isValidPresent: true,
		errorCode:      "Consent Error",
		errorMessage:   "Consent is not in a valid state",
		httpCode:       403,
	}))

	if resp.StatusCode != 403 {
		t.Errorf("StatusCode = %d, want the service's own 403", resp.StatusCode)
	}
	if resp.Fault == nil {
		t.Fatal("no Fault details")
	}
	if resp.Fault.Code != policy.FaultCodeAuthForbidden {
		t.Errorf("Code = %q, want %q", resp.Fault.Code, policy.FaultCodeAuthForbidden)
	}
	if resp.Fault.Type != policy.FaultTypeAuthorization {
		t.Errorf("Type = %q, want %q", resp.Fault.Type, policy.FaultTypeAuthorization)
	}
	if resp.Fault.Description != failConsentDenied.errorCode {
		t.Errorf("Description = %q, want %q", resp.Fault.Description, failConsentDenied.errorCode)
	}
}

// Every code must appear in the documentation, and the documentation must not
// list codes that no failure raises. The table is the contract a caller reads.
func TestEveryErrorCodeIsDocumented(t *testing.T) {
	doc, err := os.ReadFile(docPath)
	if err != nil {
		t.Fatalf("%s is not readable: %v", docPath, err)
	}
	text := string(doc)

	for _, f := range catalogue {
		if !strings.Contains(text, f.errorCode) {
			t.Errorf("%s is not documented in %s", f.errorCode, docPath)
		}
	}

	// Only CSE- followed by three digits counts, so a prose placeholder
	// such as "CSE-<n>" is not mistaken for a code.
	for _, code := range regexp.MustCompile(`CSE-\d{3}`).FindAllString(text, -1) {
		found := false
		for _, f := range catalogue {
			if f.errorCode == code {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("%s documents %s, which no failure raises", docPath, code)
		}
	}
}
