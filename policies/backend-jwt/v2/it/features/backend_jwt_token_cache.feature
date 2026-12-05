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
Feature: Backend jwt v2 policy token cache
  As a gateway operator
  I want backend-jwt to reuse a signed JWT only while it is safely valid
  So that backends get fresh tokens without the gateway signing one for every request

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"

  # A token that expires 2 seconds after it is issued stays in the cache for about half that time.
  # The repeat step sends the request every 100 ms, as the same caller, until the echoed JWT was
  # issued in a later second than the first, and records every JWT it receives.
  Scenario: Set the per-API tokenExpiry to 2s and send two requests as the same caller about 1.5 s apart
    Given I generate a unique value from "bjwt-v2-short-expiry" and store it as "apiName"
    And I generate a unique API version from "bjwt-v2-short-expiry" and store it as "apiVersion"
    And I generate a unique API context from "/bjwt-v2-short-expiry" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3002 |
      | spec.operations        | [{"method":"GET","path":"/get"},{"method":"GET","path":"/anything","policies":[{"name":"jwt-auth","version":"v1","params":{"issuers":["mock-jwks"]}},{"name":"backend-jwt","version":"v2","params":{"tokenExpiry":"2s"}}]}] |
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
    And the JWT "firstJwt" header "kid" should not exist
    And the JWT "firstJwt" should expire 2 seconds after it was issued

    When I repeat the "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/anything" until the echoed "X-Jwt-Assertion" header holds a JWT issued after the JWT "firstJwt", and store that JWT as "secondJwt"
    Then the JWT "firstJwt" should have been echoed on every repeated request until the JWT "secondJwt" replaced it
    And the JWT "secondJwt" should have replaced the JWT "firstJwt" within 1500 ms of the first repeated request
    And the JWT "secondJwt" should have been issued after the JWT "firstJwt"
    And the JWT "secondJwt" should verify against a key in the JWK Set "signingKeys"
    And the JWT "secondJwt" should expire 2 seconds after it was issued

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get" until status 404

  # The cache keeps a token for half the time left until its whole-second exp: 4.5 to 5 seconds for
  # a token that expires 10 seconds after it is issued. A cache that kept it until its exp would keep
  # it 9 to 10 seconds. The repeat step sends the request every 100 ms, as the same caller, until the
  # echoed JWT was issued in a later second than the first, and records every JWT it receives.
  Scenario: Set the per-API tokenExpiry to 2s and send two requests as the same caller about 1.5 s apart (repeated with tokenExpiry 10s)
    Given I generate a unique value from "bjwt-v2-long-expiry" and store it as "apiName"
    And I generate a unique API version from "bjwt-v2-long-expiry" and store it as "apiVersion"
    And I generate a unique API context from "/bjwt-v2-long-expiry" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3002 |
      | spec.operations        | [{"method":"GET","path":"/get"},{"method":"GET","path":"/anything","policies":[{"name":"jwt-auth","version":"v1","params":{"issuers":["mock-jwks"]}},{"name":"backend-jwt","version":"v2","params":{"tokenExpiry":"10s"}}]}] |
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
    And the JWT "firstJwt" header "kid" should not exist
    And the JWT "firstJwt" should expire 10 seconds after it was issued

    When I repeat the "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/anything" until the echoed "X-Jwt-Assertion" header holds a JWT issued after the JWT "firstJwt", and store that JWT as "secondJwt"
    Then the JWT "firstJwt" should have been echoed on every repeated request until the JWT "secondJwt" replaced it
    And the JWT "secondJwt" should have replaced the JWT "firstJwt" within 7000 ms of the first repeated request
    And the JWT "secondJwt" should have been issued after the JWT "firstJwt"
    And the JWT "secondJwt" should verify against a key in the JWK Set "signingKeys"
    And the JWT "secondJwt" should expire 10 seconds after it was issued

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get" until status 404

  # This scenario skips Gateway 1.1.0, where $ctx:request.path reads the path as other policies
  # changed it. The echo service shows the path the backend received.
  Scenario: Put a request-rewrite policy that changes the path before backend-jwt, with customClaims path=$ctx:request.path, and invoke the API twice
    Given the gateway version satisfies ">=1.2.0"
    And I generate a unique value from "bjwt-v2-rewritten-path" and store it as "apiName"
    And I generate a unique API version from "bjwt-v2-rewritten-path" and store it as "apiVersion"
    And I generate a unique API context from "/bjwt-v2-rewritten-path" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3002 |
      | spec.operations        | [{"method":"GET","path":"/get"},{"method":"GET","path":"/anything","policies":[{"name":"jwt-auth","version":"v1","params":{"issuers":["mock-jwks"]}},{"name":"request-rewrite","version":"v1","params":{"pathRewrite":{"type":"ReplaceFullPath","replaceFullPath":"/rewritten-path"}}},{"name":"backend-jwt","version":"v2","params":{"customClaims":{"path":"$ctx:request.path"}}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get" until status 200

    When I get a JWT token from the mock JWKS server with issuer "http://testbench:3001/token" and store it as "callerToken"
    And I set header "Authorization" to "Bearer ${CTX:callerToken}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/anything"
    Then the response status code should be 200

    When I store the JSON response field "headers.X-Jwt-Assertion" as "firstJwt"
    Then the JSON response field "path" should be "/rewritten-path"

    When I load the JWK Set from "resources/keys/signing-keys.jwks.json" and store it as "signingKeys"
    Then the JWT "firstJwt" should verify against a key in the JWK Set "signingKeys"
    And the JWT "firstJwt" claim "path" should be "${CTX:apiContext}/${CTX:apiVersion}/anything"

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/anything"
    Then the response status code should be 200

    When I store the JSON response field "headers.X-Jwt-Assertion" as "secondJwt"
    Then the JWT "secondJwt" should be the same as the JWT "firstJwt"

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get" until status 404
