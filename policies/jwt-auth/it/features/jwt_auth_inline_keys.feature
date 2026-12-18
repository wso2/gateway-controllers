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

# Runs on the jwt-auth-token-caching-off gateway: key managers with an inline key, duration
# settings that do not parse, minimal error messages and debug logging.
@jwt-auth-inline-keys
Feature: JWT authentication with inline keys
  As an API gateway operator
  I want a key manager to verify tokens with a key in the gateway configuration
  So that tokens are verified without fetching a JWKS, even when a duration setting is mistyped

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"

  # A key manager verifies signatures with a key configured inline instead of a remote JWKS: one
  # holds an ES256 public key, the other a self-signed certificate with an RSA key. A token each
  # key signed is accepted; a token for the public-key manager's issuer that the certificate's key
  # signed is rejected. The tokens expire in 2100. The gateway's duration settings do not parse,
  # so each falls back to its default, and the policy logs each fallback.
  Scenario: A key manager verifies tokens with an inline public key or certificate
    Given I generate a unique value from "jwt-auth-inline-keys" and store it as "apiName"
    And I generate a unique API version from "jwt-auth-inline-keys" and store it as "apiVersion"
    And I generate a unique API context from "/jwt-auth-inline-keys" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3002       |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"GET","path":"/protected","policies":[{"name":"jwt-auth","version":"v1","params":{"issuers":["local-public-key","local-certificate"]}}]}] |
    Then the response should be successful

    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected" until status 401
    And I wait until the router can forward "${CTX:apiContext}/${CTX:apiVersion}/protected" to its upstream

    When I store the value "eyJhbGciOiJFUzI1NiIsInR5cCI6IkpXVCJ9.eyJhdWQiOlsidGVzdC1hdWRpZW5jZSJdLCJleHAiOjQxMDI0NDQ4MDAsImlhdCI6MTc2NzIyNTYwMCwiaXNzIjoiaHR0cDovL2p3dC1hdXRoLWl0L2xvY2FsLXB1YmxpYy1rZXkiLCJuYmYiOjE3NjcyMjU2MDAsInN1YiI6InRlc3QtdXNlciJ9.l-SRXjlwXVzBWTHfvuvwvWVD4Szm56O2oHsVPJTKp4_QiGcdx0Yn5A7LZHePdkb2awUAuw7KomYRWLazjiX1KQ" as "publicKeyToken"
    And I set header "Authorization" to "Bearer ${CTX:publicKeyToken}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected" until status 200
    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected"
    Then the response status code should be 200
    And the "gateway-runtime" log since the latest request should contain "JWT Auth Policy: Failed to parse leeway duration, using default"
    And the "gateway-runtime" log since the latest request should contain "JWT Auth Policy: Failed to parse jwksCacheTtl duration, using default"
    And the "gateway-runtime" log since the latest request should contain "JWT Auth Policy: Failed to parse jwksFetchTimeout duration, using default"
    And the "gateway-runtime" log since the latest request should contain "JWT Auth Policy: Failed to parse jwksFetchRetryInterval duration, using default"
    And the "gateway-runtime" log since the latest request should contain "JWT Auth Policy: Failed to parse tokenCacheTtl duration, using default"
    And the "gateway-runtime" log since the latest request should contain "JWT Auth Policy: Failed to parse negativeCacheTtl duration, using default"

    When I store the value "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJhdWQiOlsidGVzdC1hdWRpZW5jZSJdLCJleHAiOjQxMDI0NDQ4MDAsImlhdCI6MTc2NzIyNTYwMCwiaXNzIjoiaHR0cDovL2p3dC1hdXRoLWl0L2xvY2FsLWNlcnRpZmljYXRlIiwibmJmIjoxNzY3MjI1NjAwLCJzdWIiOiJ0ZXN0LXVzZXIifQ.nWjP1ePlgyOS6hR8gzlfTmNmWyQ2Te7YoTTT5lqnjQOtBmvhZRIUgP8fhGmhFGCqwRuL65qAKvG6uOeDn16aWNgOpxS40Wt3nhWhIVQVW_5SzP4JnICJea51Tu5BNZv6CQ4gfWG6N_IjVjdiAxY4dyZaQ8ZP9I6bj5eCTewkqVWz4GyBvWzXwn43StBy98FOtoUn0RdrAPjBQ8Epri2JheH2mr6wzHxqgdNEiXS8Qe_v1jArBqVFI-lPI3_HsNjmrL_L4UToVyar7ncGdYWYV_aAPhhgVA_M7WX88PZsbaZgFbsedPT3zccacRRGVIMHq27fLq3hHVF4LfmSv9my2A" as "certificateToken"
    And I set header "Authorization" to "Bearer ${CTX:certificateToken}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected"
    Then the response status code should be 200

    When I store the value "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJhdWQiOlsidGVzdC1hdWRpZW5jZSJdLCJleHAiOjQxMDI0NDQ4MDAsImlhdCI6MTc2NzIyNTYwMCwiaXNzIjoiaHR0cDovL2p3dC1hdXRoLWl0L2xvY2FsLXB1YmxpYy1rZXkiLCJuYmYiOjE3NjcyMjU2MDAsInN1YiI6InRlc3QtdXNlciJ9.kD4-dAoK4dQYCpZEgxHuOwaRR0vHjSHoJJb44jpeyJ-O7XmjgQazZ13t7DCuPlhpqp6Q72wP2mnkFX99yQjcMCFT7hrwRNpqZqFnw1Y7JeHfRWaUsO2faPaC7-pSVjflE7NQEujwVxmVLFaGi9m809nT85za0anseLw8mCRvPTnbU5peq9B0mubGGolYsy3jE8EaVVz8nkpf5i5e5_HQIkJQfiln3KxOUdVnkjO5lQnDGTyFWhSUtm13hXRavjiElMTzLD8aQi9D6xOCZfrtBtofsGYciSwrmc_BDsek21fn-Ipjwbocu3pbSqJmEpY7j-3Zqu31lUcWmSuJ2X_Aeg" as "wrongKeyToken"
    And I set header "Authorization" to "Bearer ${CTX:wrongKeyToken}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected"
    Then the response status code should be 401
    And the response body should be:
      """
      Unauthorized
      """

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404
