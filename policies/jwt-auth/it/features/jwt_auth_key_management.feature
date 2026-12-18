# --------------------------------------------------------------------
# Copyright (c) 2026, Choreo Labs LLC. (https://choreolabs.com).
#
# Choreo Labs licenses this file to you under the Apache License,
# Version 2.0 (the "License"); you may not use this file except
# in compliance with the License.
# You may obtain a copy of the License at
#
# http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing,
# software distributed under the License is distributed on an
# "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
# KIND, either express or implied.  See the License for the
# specific language governing permissions and limitations
# under the License.
# --------------------------------------------------------------------

# The block's gateway (overlays/key-management.toml) answers a failed authentication with the
# message "Access token rejected" and keeps JWKS for 2 seconds and verdicts for 10.
# Its key managers:
#   - mock-jwks: the testbench JWKS mock;
#   - oidc: the testbench OIDC provider, which mints a token with any claims and lifetime;
#   - oidc-org-keys: an OIDC organization's issuer, checked against the provider's own JWKS, which
#     does not publish the organization's key;
#   - scenario-keys: the JWKS a scenario publishes at the capture path /jwks. The scenarios
#     publish the public halves of throwaway ES256 keys, and present tokens those keys signed for
#     the issuer http://jwt-auth-it/scenario-keys, expiring in 2100; the private keys were
#     discarded once the tokens were signed;
#   - outage-a and outage-b: the JWKS mock behind the fault-injection proxy, script ids outage-a
#     and outage-b, which a scenario makes fail;
#   - any-issuer: no issuer, the JWKS mock's keys.
@jwt-auth-key-management
Feature: JWT authentication verifies signatures, lifetimes and keys
  As an API developer
  I want only tokens signed by a current key of a trusted key manager, within their lifetime
  So that forged, expired, not-yet-valid and retired-key tokens cannot reach my backend
  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"

  # JA12: Only the key manager's asymmetric algorithms are accepted. The two tokens below carry
  # the JWKS mock's issuer, subject and key id and expire in 2100: the first is unsigned
  # (alg "none"), the second is HS256-signed.
  Scenario: Unsigned and HMAC-signed tokens are rejected
    Given I generate a unique value from "jwt-auth-alg" and store it as "apiName"
    And I generate a unique API version from "jwt-auth-alg" and store it as "apiVersion"
    And I generate a unique API context from "/jwt-auth-alg" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3002       |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"GET","path":"/protected","policies":[{"name":"jwt-auth","version":"v1","params":{"issuers":["mock-jwks"]}}]}] |
    Then the response should be successful

    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected" until status 401
    And I wait until the router can forward "${CTX:apiContext}/${CTX:apiVersion}/protected" to its upstream

    When I get a JWT token from the mock JWKS server with issuer "http://testbench:3001/token" and store it as "validToken"
    And I set header "Authorization" to "Bearer ${CTX:validToken}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected" until status 200

    When I store the value "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJpc3MiOiJodHRwOi8vdGVzdGJlbmNoOjMwMDEvdG9rZW4iLCJzdWIiOiJ0ZXN0LXVzZXIiLCJhdWQiOlsidGVzdC1hdWRpZW5jZSJdLCJzY29wZSI6ImRlZmF1bHQiLCJuYmYiOjE3NjcyMjU2MDAsImV4cCI6NDEwMjQ0NDgwMH0." as "unsignedToken"
    And I set header "Authorization" to "Bearer ${CTX:unsignedToken}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected"
    Then the response status code should be 401
    And the response body should contain "Access token rejected"

    When I store the value "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCIsImtpZCI6InRlc3Qta2V5LWlkIn0.eyJpc3MiOiJodHRwOi8vdGVzdGJlbmNoOjMwMDEvdG9rZW4iLCJzdWIiOiJ0ZXN0LXVzZXIiLCJhdWQiOlsidGVzdC1hdWRpZW5jZSJdLCJzY29wZSI6ImRlZmF1bHQiLCJuYmYiOjE3NjcyMjU2MDAsImV4cCI6NDEwMjQ0NDgwMH0.RKeQaeEKGT0yIB_xYBkcUoV3TTpLPMYaptQfGanXAZw" as "hmacToken"
    And I set header "Authorization" to "Bearer ${CTX:hmacToken}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected"
    Then the response status code should be 401
    And the response body should contain "Access token rejected"

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  # JA13: exp is checked with a 30 second leeway: a token expired well before that is rejected,
  # one that expired a few seconds ago is accepted.
  Scenario: An expired token is rejected unless it expired within the leeway
    Given I generate a unique value from "jwt-auth-expiry" and store it as "apiName"
    And I generate a unique API version from "jwt-auth-expiry" and store it as "apiVersion"
    And I generate a unique API context from "/jwt-auth-expiry" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3002       |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"GET","path":"/protected","policies":[{"name":"jwt-auth","version":"v1","params":{"issuers":["oidc"]}}]}] |
    Then the response should be successful

    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected" until status 401
    And I wait until the router can forward "${CTX:apiContext}/${CTX:apiVersion}/protected" to its upstream

    When I mint a JWT token from the testbench OIDC provider expiring in 300 seconds and store it as "validToken" with claims:
      """
      {"sub":"test-user"}
      """
    And I set header "Authorization" to "Bearer ${CTX:validToken}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected" until status 200

    When I mint a JWT token from the testbench OIDC provider expiring in -300 seconds and store it as "expiredToken" with claims:
      """
      {"sub":"test-user"}
      """
    And I set header "Authorization" to "Bearer ${CTX:expiredToken}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected"
    Then the response status code should be 401
    And the response body should contain "Access token rejected"

    When I mint a JWT token from the testbench OIDC provider expiring in -5 seconds and store it as "justExpiredToken" with claims:
      """
      {"sub":"test-user"}
      """
    And I set header "Authorization" to "Bearer ${CTX:justExpiredToken}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected"
    Then the response status code should be 200

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  # JA14: nbf is checked with the same 30 second leeway. A token valid from 40 seconds on is
  # rejected now and accepted once less than the leeway remains.
  Scenario: A token is rejected until its not-before time comes within the leeway
    Given I generate a unique value from "jwt-auth-not-before" and store it as "apiName"
    And I generate a unique API version from "jwt-auth-not-before" and store it as "apiVersion"
    And I generate a unique API context from "/jwt-auth-not-before" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3002       |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"GET","path":"/protected","policies":[{"name":"jwt-auth","version":"v1","params":{"issuers":["oidc"]}}]}] |
    Then the response should be successful

    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected" until status 401
    And I wait until the router can forward "${CTX:apiContext}/${CTX:apiVersion}/protected" to its upstream

    When I mint a JWT token from the testbench OIDC provider expiring in 300 seconds and store it as "validToken" with claims:
      """
      {"sub":"test-user"}
      """
    And I set header "Authorization" to "Bearer ${CTX:validToken}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected" until status 200

    When I store the Unix time 40 seconds from now as "notBefore"
    When I mint a JWT token from the testbench OIDC provider expiring in 300 seconds and store it as "futureToken" with claims:
      """
      {"sub":"test-user","nbf":${CTX:notBefore}}
      """
    And I set header "Authorization" to "Bearer ${CTX:futureToken}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected"
    Then the response status code should be 401
    And the response body should contain "Access token rejected"
    And I set header "Authorization" to "Bearer ${CTX:futureToken}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected" until status 200

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  # JA15: A token naming a key id the JWKS does not publish is rejected: an OIDC organization's
  # token is signed with the organization's own key, which the provider's JWKS does not hold. A
  # token naming no key id is tried against every published key, and accepted when one verifies it:
  # the JWKS publishes first-key and second-key, and the token was signed by second-key.
  Scenario: An unknown key id is rejected and a missing key id tries every published key
    Given I send a "PUT" request to the "capture" service at "/test/responses?path=/jwks" with body:
      """
      {"body":"{\"keys\":[{\"alg\":\"ES256\",\"crv\":\"P-256\",\"kid\":\"first-key\",\"kty\":\"EC\",\"use\":\"sig\",\"x\":\"9Nq2RivUmwpm9DqmeODH0zpqx3jFzT6rj2IYPUjP_Qs\",\"y\":\"f0z1oC5dSYT2VyEyWtA6eR7S6f163AOto5GjcTJHnTM\"},{\"alg\":\"ES256\",\"crv\":\"P-256\",\"kid\":\"second-key\",\"kty\":\"EC\",\"use\":\"sig\",\"x\":\"SrGuvHwcHzdBJDv0VcDU-3H0vSZz1Mrwk4Kr0wPxZW8\",\"y\":\"MzcmpFQRThbmNfMT3Yv-1SjcyfRsZU8RONaMC60Igno\"}]}","contentType":"application/json","status":200}
      """
    Then the response should be successful
    Given I generate a unique value from "jwt-auth-key-id" and store it as "apiName"
    And I generate a unique API version from "jwt-auth-key-id" and store it as "apiVersion"
    And I generate a unique API context from "/jwt-auth-key-id" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3002       |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"GET","path":"/protected","policies":[{"name":"jwt-auth","version":"v1","params":{"issuers":["oidc","oidc-org-keys","scenario-keys"]}}]}] |
    Then the response should be successful

    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected" until status 401
    And I wait until the router can forward "${CTX:apiContext}/${CTX:apiVersion}/protected" to its upstream

    When I mint a JWT token from the testbench OIDC provider expiring in 300 seconds and store it as "validToken" with claims:
      """
      {"sub":"test-user"}
      """
    And I set header "Authorization" to "Bearer ${CTX:validToken}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected" until status 200

    When I mint a JWT token from the testbench OIDC provider expiring in 300 seconds and store it as "unknownKidToken" with claims:
      """
      {"iss":"https://testbench:3015/o/jwt-auth-it/oauth2/token","sub":"test-user"}
      """
    And I set header "Authorization" to "Bearer ${CTX:unknownKidToken}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected"
    Then the response status code should be 401
    And the response body should contain "Access token rejected"

    When I store the value "eyJhbGciOiJFUzI1NiIsInR5cCI6IkpXVCJ9.eyJhdWQiOlsidGVzdC1hdWRpZW5jZSJdLCJleHAiOjQxMDI0NDQ4MDAsImlhdCI6MTc2NzIyNTYwMCwiaXNzIjoiaHR0cDovL2p3dC1hdXRoLWl0L3NjZW5hcmlvLWtleXMiLCJuYmYiOjE3NjcyMjU2MDAsInN1YiI6InRlc3QtdXNlciJ9.ZvOtyq8HW7pLYPr5m1E0YX3L0ZamjplIjyTwH7K2Jn0YN4P1gSjoWqfJsdWeK12qf0n_x8XVz0f_zuplbmH8NA" as "noKidToken"
    And I set header "Authorization" to "Bearer ${CTX:noKidToken}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected" until status 200

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  # JA20: The key manager "any-issuer" has no issuer, so with issuer validation on it verifies a
  # token whose issuer no other key manager names.
  Scenario: A key manager without an issuer accepts a token from any issuer
    Given I generate a unique value from "jwt-auth-wildcard-issuer" and store it as "apiName"
    And I generate a unique API version from "jwt-auth-wildcard-issuer" and store it as "apiVersion"
    And I generate a unique API context from "/jwt-auth-wildcard-issuer" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3002       |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"GET","path":"/protected","policies":[{"name":"jwt-auth","version":"v1","params":{}}]}] |
    Then the response should be successful

    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected" until status 401
    And I wait until the router can forward "${CTX:apiContext}/${CTX:apiVersion}/protected" to its upstream

    When I get a JWT token from the mock JWKS server with issuer "http://unregistered-issuer.example/token" and store it as "token"
    And I set header "Authorization" to "Bearer ${CTX:token}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected"
    Then the response status code should be 200

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  # JA37: After the JWKS replaces the old key with a new one, a new-key token is accepted once the
  # JWKS cache (2s) refreshes, and an old-key token is rejected once its cached verdict (10s)
  # expires too.
  Scenario: A rotated signing key takes effect when the JWKS and verdict caches expire
    Given I send a "PUT" request to the "capture" service at "/test/responses?path=/jwks" with body:
      """
      {"body":"{\"keys\":[{\"alg\":\"ES256\",\"crv\":\"P-256\",\"kid\":\"old-key\",\"kty\":\"EC\",\"use\":\"sig\",\"x\":\"eQj5olAFosjHfx4mdlSmVyiG_PV-o0awo7mxV0bYSZg\",\"y\":\"3Z7ipWDHQHmamRPD_u45q1ZukhdPizP3zUHnxr7rFGQ\"}]}","contentType":"application/json","status":200}
      """
    Then the response should be successful
    Given I generate a unique value from "jwt-auth-key-rotation" and store it as "apiName"
    And I generate a unique API version from "jwt-auth-key-rotation" and store it as "apiVersion"
    And I generate a unique API context from "/jwt-auth-key-rotation" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3002       |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"GET","path":"/protected","policies":[{"name":"jwt-auth","version":"v1","params":{"issuers":["scenario-keys"]}}]}] |
    Then the response should be successful

    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected" until status 401
    And I wait until the router can forward "${CTX:apiContext}/${CTX:apiVersion}/protected" to its upstream

    When I store the value "eyJhbGciOiJFUzI1NiIsImtpZCI6Im9sZC1rZXkiLCJ0eXAiOiJKV1QifQ.eyJhdWQiOlsidGVzdC1hdWRpZW5jZSJdLCJleHAiOjQxMDI0NDQ4MDAsImlhdCI6MTc2NzIyNTYwMCwiaXNzIjoiaHR0cDovL2p3dC1hdXRoLWl0L3NjZW5hcmlvLWtleXMiLCJuYmYiOjE3NjcyMjU2MDAsInN1YiI6InRlc3QtdXNlciJ9.KjesYDAZOSVHEdfQ0sa_CPBcJaiOjw2s_9hFvhUMPr7MgEUzN6hqtlBx8FV7GKPcPz7eBfrqN8cGr1Vsyi2r7A" as "oldToken"
    And I set header "Authorization" to "Bearer ${CTX:oldToken}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected" until status 200

    When I store the value "eyJhbGciOiJFUzI1NiIsImtpZCI6Im5ldy1rZXkiLCJ0eXAiOiJKV1QifQ.eyJhdWQiOlsidGVzdC1hdWRpZW5jZSJdLCJleHAiOjQxMDI0NDQ4MDAsImlhdCI6MTc2NzIyNTYwMCwiaXNzIjoiaHR0cDovL2p3dC1hdXRoLWl0L3NjZW5hcmlvLWtleXMiLCJuYmYiOjE3NjcyMjU2MDAsInN1YiI6InRlc3QtdXNlciJ9.CvGPLtFXFLf7I3c0VlY_s__qJACeiIY8nvBsB4hHbni6OJDFyVinzzhs7eoVwueXUE0HQYQiegtjREZSX8awOQ" as "newToken"
    And I clear all headers
    And I send a "PUT" request to the "capture" service at "/test/responses?path=/jwks" with body:
      """
      {"body":"{\"keys\":[{\"alg\":\"ES256\",\"crv\":\"P-256\",\"kid\":\"new-key\",\"kty\":\"EC\",\"use\":\"sig\",\"x\":\"nJs3Z0RUILiZsI5Wygh0Lic318_Ejg85pwZHug3b44k\",\"y\":\"ZLbdL2Myp60IkQ08t72htidk4rCvYHONsK3-_YGIzIs\"}]}","contentType":"application/json","status":200}
      """
    Then the response should be successful
    And I set header "Authorization" to "Bearer ${CTX:newToken}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected" until status 200
    And I set header "Authorization" to "Bearer ${CTX:oldToken}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected" until status 401
    And the response body should contain "Access token rejected"

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  # JA38: Both JWKS endpoints answer 503. A token of outage-a validated before the outage is still
  # accepted from its cached verdict; a token of outage-b, whose JWKS was never fetched, is
  # rejected; and the outage-a token is rejected once its verdict expires.
  Scenario: An unreachable JWKS rejects new tokens but honours cached verdicts until they expire
    When I send a "PUT" request to the "fault-injection" service at "/test/scripts/outage-a" with body:
      """
      {"forwardPort":3001,"steps":[]}
      """
    Then the response status code should be 200
    Given I generate a unique value from "jwt-auth-jwks-outage" and store it as "apiName"
    And I generate a unique API version from "jwt-auth-jwks-outage" and store it as "apiVersion"
    And I generate a unique API context from "/jwt-auth-jwks-outage" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3002       |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"GET","path":"/protected","policies":[{"name":"jwt-auth","version":"v1","params":{"issuers":["outage-a","outage-b"]}}]}] |
    Then the response should be successful

    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected" until status 401
    And I wait until the router can forward "${CTX:apiContext}/${CTX:apiVersion}/protected" to its upstream

    When I get a JWT token from the mock JWKS server with issuer "http://jwt-auth-it/outage-a" and store it as "cachedToken"
    And I set header "Authorization" to "Bearer ${CTX:cachedToken}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected" until status 200

    When I clear all headers
    And I send a "PUT" request to the "fault-injection" service at "/test/scripts/outage-a" with body:
      """
      {"forwardPort":3001,"steps":[{"status":503},{"status":503},{"status":503},{"status":503},{"status":503},{"status":503}]}
      """
    Then the response status code should be 200
    When I send a "PUT" request to the "fault-injection" service at "/test/scripts/outage-b" with body:
      """
      {"forwardPort":3001,"steps":[{"status":503},{"status":503},{"status":503},{"status":503},{"status":503},{"status":503}]}
      """
    Then the response status code should be 200
    And I set header "Authorization" to "Bearer ${CTX:cachedToken}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected"
    Then the response status code should be 200

    When I get a JWT token from the mock JWKS server with issuer "http://jwt-auth-it/outage-b" and store it as "uncachedToken"
    And I set header "Authorization" to "Bearer ${CTX:uncachedToken}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected"
    Then the response status code should be 401
    And the response body should contain "Access token rejected"

    And I set header "Authorization" to "Bearer ${CTX:cachedToken}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected" until status 401
    And the response body should contain "Access token rejected"

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404
