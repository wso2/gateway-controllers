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

# The gateway has no gateway signing key, and backend-jwt signs with a policy-level ES256 key
# (overlays/ec-policy-key.toml), whose public half is in resources/keys/signing-keys.jwks.json. An
# ES256 signature differs every time a token is signed, so an identical JWT shows the second came
# from the token cache. The cache holds one token, and the scenarios run one at a time.

@backend-jwt
Feature: Backend jwt v2 policy token cache size
  As a gateway operator
  I want the backend-jwt token cache to hold no more tokens than I configure
  So that the gateway's memory stays bounded however many callers it serves

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"

  # Caller A sends a request, then a second one, before caller B's request; A's third request
  # follows B's.
  Scenario: On a gateway with cacheMaxSize set to 1, invoke as caller A, then caller B, then caller A again
    Given I generate a unique value from "bjwt-v2-cache-size" and store it as "apiName"
    And I generate a unique API version from "bjwt-v2-cache-size" and store it as "apiVersion"
    And I generate a unique API context from "/bjwt-v2-cache-size" and store it as "apiContext"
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

    When I get a JWT token from the mock JWKS server with issuer "http://testbench:3001/token" and claims "department=team-a" and store it as "callerToken"
    And I set header "Authorization" to "Bearer ${CTX:callerToken}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/anything"
    Then the response status code should be 200

    When I store the JSON response field "headers.X-Jwt-Assertion" as "firstJwt"
    And I load the JWK Set from "resources/keys/signing-keys.jwks.json" and store it as "signingKeys"
    Then the JWT "firstJwt" should verify against a key in the JWK Set "signingKeys"
    And the JWT "firstJwt" header "alg" should be "ES256"
    And the JWT "firstJwt" header "kid" should not exist

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/anything"
    Then the response status code should be 200

    When I store the JSON response field "headers.X-Jwt-Assertion" as "secondJwt"
    Then the JWT "secondJwt" should be the same as the JWT "firstJwt"

    When I get a JWT token from the mock JWKS server with issuer "http://testbench:3001/token" and claims "department=team-b" and store it as "otherCallerToken"
    And I set header "Authorization" to "Bearer ${CTX:otherCallerToken}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/anything"
    Then the response status code should be 200

    When I store the JSON response field "headers.X-Jwt-Assertion" as "otherJwt"
    Then the JWT "otherJwt" should differ from the JWT "firstJwt"
    And the JWT "otherJwt" claim "department" should be "team-b"

    When I set header "Authorization" to "Bearer ${CTX:callerToken}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/anything"
    Then the response status code should be 200

    When I store the JSON response field "headers.X-Jwt-Assertion" as "thirdJwt"
    Then the JWT "thirdJwt" should differ from the JWT "firstJwt"

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get" until status 404
