# --------------------------------------------------------------------
# Copyright (c) 2026, WSO2 LLC. (https://www.wso2.com).
#
# WSO2 LLC. licenses this file to you under the Apache License,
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

# backend-jwt sends unsigned JWTs (algorithm NONE), and the gateway has no signing key
# (overlays/unsigned.toml). The testbench echo service reflects the JWT the backend receives.

@backend-jwt
Feature: Backend jwt v2 policy with unsigned tokens
  As a gateway operator without a signing key
  I want backend-jwt to send an unsigned JWT when I choose the NONE algorithm
  So that a backend on a trusted network still receives the caller identity

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"

  # The pattern matches the echoed X-Jwt-Assertion value: a header segment, a payload segment and an
  # empty signature, which the closing quote of the JSON string follows.
  Scenario: With no gateway keys, set algorithm to NONE and invoke the API
    Given I generate a unique value from "bjwt-v2-unsigned" and store it as "apiName"
    And I generate a unique API version from "bjwt-v2-unsigned" and store it as "apiVersion"
    And I generate a unique API context from "/bjwt-v2-unsigned" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3002 |
      | spec.operations        | [{"method":"GET","path":"/get"},{"method":"GET","path":"/anything","policies":[{"name":"jwt-auth","version":"v1","params":{"issuers":["mock-jwks"]}},{"name":"backend-jwt","version":"v2","params":{}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get" until status 200

    When I get a JWT token from the mock JWKS server with issuer "http://testbench:3001/token" and store it as "callerToken"
    And I set header "Authorization" to "Bearer ${CTX:callerToken}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/anything"
    Then the response status code should be 200

    When I store the JSON response field "headers.X-Jwt-Assertion" as "backendJwt"
    Then the response body should match pattern "X-Jwt-Assertion.:.eyJ[A-Za-z0-9_-]*\.eyJ[A-Za-z0-9_-]*\.[^A-Za-z0-9_-]"
    And the JWT "backendJwt" header "alg" should be "none"
    And the JWT "backendJwt" claim "sub" should be "test-user"
    And the JWT "backendJwt" claim "iss" should be "https://it-gateway.wso2.test"

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get" until status 404
