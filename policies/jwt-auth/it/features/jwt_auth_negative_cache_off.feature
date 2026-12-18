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

# Runs on the jwt-auth-lenient-validation gateway: failed verdicts kept 0s, debug logging. An expired
# token is rejected before its signature is checked, so it is signed with a key no key manager
# publishes.
@jwt-auth-negative-cache-off
Feature: JWT authentication without caching failed verdicts
  As an API gateway operator
  I want a rejected token verified again when negativeCacheTtl is 0s
  So that no failed verdict is reused
  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"

  # JA34: With negativeCacheTtl 0s a failed verdict is never reused: every request verifies the
  # token again.
  Scenario: A rejected token is verified again on every request when negativeCacheTtl is 0s
    Given I generate a unique value from "jwt-auth-negative-cache-off" and store it as "apiName"
    And I generate a unique API version from "jwt-auth-negative-cache-off" and store it as "apiVersion"
    And I generate a unique API context from "/jwt-auth-negative-cache-off" and store it as "apiContext"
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

    When I mint a JWT token from the testbench OIDC provider expiring in -300 seconds and store it as "expiredToken" with claims:
      """
      {"sub":"test-user"}
      """
    And I set header "Authorization" to "Bearer ${CTX:expiredToken}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected"
    Then the response status code should be 401
    And the "gateway-runtime" log since the latest request should contain "JWT Auth Policy: Token has expired"
    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected"
    Then the response status code should be 401
    And the "gateway-runtime" log since the latest request should contain "JWT Auth Policy: Token verdict cache miss, proceeding to full verification"
    And the "gateway-runtime" log since the latest request should contain "JWT Auth Policy: Token has expired"

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404
