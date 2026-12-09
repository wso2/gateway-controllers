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

# Token caching is off, and backend-jwt signs with a policy-level ES256 key
# (overlays/no-token-cache.toml), whose public half is in resources/keys/signing-keys.jwks.json. An
# ES256 signature differs every time a token is signed, so two identical JWTs would show that one
# came from a cache.

@backend-jwt
Feature: Backend jwt v2 policy without a token cache
  As a gateway operator
  I want to turn the backend-jwt token cache off
  So that every request to the backend carries a newly signed JWT

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"

  # The repeat step sends the request every 100 ms, as the same caller, until the echoed JWT was
  # issued in a later second than the first, and records every JWT it receives.
  Scenario: On a gateway with tokenCaching set to false, send two requests as the same caller about 1.5 s apart
    Given I generate a unique value from "bjwt-v2-no-cache" and store it as "apiName"
    And I generate a unique API version from "bjwt-v2-no-cache" and store it as "apiVersion"
    And I generate a unique API context from "/bjwt-v2-no-cache" and store it as "apiContext"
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

    When I store the JSON response field "headers.X-Jwt-Assertion" as "firstJwt"
    And I load the JWK Set from "resources/keys/signing-keys.jwks.json" and store it as "signingKeys"
    Then the JWT "firstJwt" should verify against a key in the JWK Set "signingKeys"
    And the JWT "firstJwt" header "alg" should be "ES256"

    When I repeat the "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/anything" until the echoed "X-Jwt-Assertion" header holds a JWT issued after the JWT "firstJwt", and store that JWT as "laterJwt"
    Then the JWTs echoed while waiting for the JWT "laterJwt" should all differ from the JWT "firstJwt" and from each other
    And the JWT "laterJwt" should have been issued after the JWT "firstJwt"
    And the JWT "laterJwt" should verify against a key in the JWK Set "signingKeys"

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get" until status 404
