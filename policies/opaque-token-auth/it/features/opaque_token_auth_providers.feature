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

# The scenarios use the main block's ota-select-*, ota-pattern-* and ota-auth-* providers, which
# only this runner uses: each provider's fault-injection script and capture path carry its name.
@opaque-token-auth-providers
Feature: Opaque token auth chooses introspection providers and authenticates to them
  As an API developer
  I want each route to call only the authorization servers it names, the way each one expects
  So that tokens are checked by the right server with the right gateway credentials

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"

  # OTA11: issuers selects a provider by its issuer value; an issuers value that matches no
  # provider's name or issuer rejects the request without any introspection call.
  Scenario: issuers selects the providers a route calls
    Given I generate a unique value from "ota-issuers" and store it as "apiName"
    And I generate a unique API version from "ota-issuers" and store it as "apiVersion"
    And I generate a unique API context from "/ota-issuers" and store it as "apiContext"
    And I generate a unique value from "otatok" and store it as "token"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000 |
      | spec.operations        | [{"method":"GET","path":"/get"},{"method":"GET","path":"/by-issuer","policies":[{"name":"opaque-token-auth","version":"v1","params":{"issuers":["https://idp-b.example"]}}]},{"method":"GET","path":"/no-match","policies":[{"name":"opaque-token-auth","version":"v1","params":{"issuers":["https://idp-unknown.example"]}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get" until status 200

    When I send a "PUT" request to the "fault-injection" service at "/test/scripts/ota-select-a" with body:
      """
      {"forwardPort":3010,"steps":[]}
      """
    Then the response status code should be 200
    When I send a "PUT" request to the "capture" service at "/test/responses?path=/introspect/ota-select-a" with body:
      """
      {"status":200,"contentType":"application/json","body":"{\"active\":true,\"sub\":\"ota-user\"}"}
      """
    Then the response status code should be 200
    When I send a "PUT" request to the "fault-injection" service at "/test/scripts/ota-select-b" with body:
      """
      {"forwardPort":3010,"steps":[]}
      """
    Then the response status code should be 200
    When I send a "PUT" request to the "capture" service at "/test/responses?path=/introspect/ota-select-b" with body:
      """
      {"status":200,"contentType":"application/json","body":"{\"active\":true,\"sub\":\"ota-user\"}"}
      """
    Then the response status code should be 200

    When I clear all headers
    And I set header "Authorization" to "Bearer ${CTX:token}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/by-issuer"
    Then the response status code should be 200
    When I send a "GET" request to the "fault-injection" service at "/test/scripts/ota-select-a"
    Then the JSON response field "received" should be 0
    When I send a "GET" request to the "fault-injection" service at "/test/scripts/ota-select-b"
    Then the JSON response field "received" should be 1

    When I clear all headers
    And I set header "Authorization" to "Bearer ${CTX:token}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/no-match"
    Then the response status code should be 401
    When I send a "GET" request to the "fault-injection" service at "/test/scripts/ota-select-a"
    Then the JSON response field "received" should be 0
    When I send a "GET" request to the "fault-injection" service at "/test/scripts/ota-select-b"
    Then the JSON response field "received" should be 1

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful

  # OTA12: A token is sent only to the provider whose tokenPattern it matches; a token that matches
  # no pattern is rejected without any introspection call.
  Scenario: tokenPattern routes a token to the provider that issued it
    Given I generate a unique value from "ota-patterns" and store it as "apiName"
    And I generate a unique API version from "ota-patterns" and store it as "apiVersion"
    And I generate a unique API context from "/ota-patterns" and store it as "apiContext"
    And I generate a unique value from "otapatb" and store it as "secondToken"
    And I generate a unique value from "otapatx" and store it as "otherToken"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000 |
      | spec.operations        | [{"method":"GET","path":"/get"},{"method":"GET","path":"/protected","policies":[{"name":"opaque-token-auth","version":"v1","params":{"issuers":["ota-pattern-a","ota-pattern-b"]}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get" until status 200

    When I send a "PUT" request to the "fault-injection" service at "/test/scripts/ota-pattern-a" with body:
      """
      {"forwardPort":3010,"steps":[]}
      """
    Then the response status code should be 200
    When I send a "PUT" request to the "capture" service at "/test/responses?path=/introspect/ota-pattern-a" with body:
      """
      {"status":200,"contentType":"application/json","body":"{\"active\":true,\"sub\":\"ota-user\"}"}
      """
    Then the response status code should be 200
    When I send a "PUT" request to the "fault-injection" service at "/test/scripts/ota-pattern-b" with body:
      """
      {"forwardPort":3010,"steps":[]}
      """
    Then the response status code should be 200
    When I send a "PUT" request to the "capture" service at "/test/responses?path=/introspect/ota-pattern-b" with body:
      """
      {"status":200,"contentType":"application/json","body":"{\"active\":true,\"sub\":\"ota-user\"}"}
      """
    Then the response status code should be 200

    When I clear all headers
    And I set header "Authorization" to "Bearer ${CTX:secondToken}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected"
    Then the response status code should be 200
    When I send a "GET" request to the "fault-injection" service at "/test/scripts/ota-pattern-a"
    Then the JSON response field "received" should be 0
    When I send a "GET" request to the "fault-injection" service at "/test/scripts/ota-pattern-b"
    Then the JSON response field "received" should be 1

    When I clear all headers
    And I set header "Authorization" to "Bearer ${CTX:otherToken}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected"
    Then the response status code should be 401
    When I send a "GET" request to the "fault-injection" service at "/test/scripts/ota-pattern-a"
    Then the JSON response field "received" should be 0
    When I send a "GET" request to the "fault-injection" service at "/test/scripts/ota-pattern-b"
    Then the JSON response field "received" should be 1

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful

  # OTA14: authStyle basic (the default) sends the client credentials as HTTP Basic, post sends them
  # in the form, bearerToken sends a Bearer header, and every request carries the token and
  # token_type_hint (access_token unless configured).
  Scenario: The gateway authenticates to each introspection endpoint as configured
    Given I generate a unique value from "ota-client-auth" and store it as "apiName"
    And I generate a unique API version from "ota-client-auth" and store it as "apiVersion"
    And I generate a unique API context from "/ota-client-auth" and store it as "apiContext"
    And I generate a unique value from "otatok" and store it as "token"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000 |
      | spec.operations        | [{"method":"GET","path":"/get"},{"method":"GET","path":"/basic","policies":[{"name":"opaque-token-auth","version":"v1","params":{"issuers":["ota-auth-basic"]}}]},{"method":"GET","path":"/post","policies":[{"name":"opaque-token-auth","version":"v1","params":{"issuers":["ota-auth-post"]}}]},{"method":"GET","path":"/bearer","policies":[{"name":"opaque-token-auth","version":"v1","params":{"issuers":["ota-auth-bearer"]}}]},{"method":"GET","path":"/hint","policies":[{"name":"opaque-token-auth","version":"v1","params":{"issuers":["ota-auth-hint"]}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get" until status 200

    When I send a "PUT" request to the "fault-injection" service at "/test/scripts/ota-auth-basic" with body:
      """
      {"forwardPort":3010,"steps":[]}
      """
    Then the response status code should be 200
    When I send a "PUT" request to the "capture" service at "/test/responses?path=/introspect/ota-auth-basic" with body:
      """
      {"status":200,"contentType":"application/json","body":"{\"active\":true,\"sub\":\"ota-user\"}"}
      """
    Then the response status code should be 200
    When I send a "PUT" request to the "fault-injection" service at "/test/scripts/ota-auth-post" with body:
      """
      {"forwardPort":3010,"steps":[]}
      """
    Then the response status code should be 200
    When I send a "PUT" request to the "capture" service at "/test/responses?path=/introspect/ota-auth-post" with body:
      """
      {"status":200,"contentType":"application/json","body":"{\"active\":true,\"sub\":\"ota-user\"}"}
      """
    Then the response status code should be 200
    When I send a "PUT" request to the "fault-injection" service at "/test/scripts/ota-auth-bearer" with body:
      """
      {"forwardPort":3010,"steps":[]}
      """
    Then the response status code should be 200
    When I send a "PUT" request to the "capture" service at "/test/responses?path=/introspect/ota-auth-bearer" with body:
      """
      {"status":200,"contentType":"application/json","body":"{\"active\":true,\"sub\":\"ota-user\"}"}
      """
    Then the response status code should be 200
    When I send a "PUT" request to the "fault-injection" service at "/test/scripts/ota-auth-hint" with body:
      """
      {"forwardPort":3010,"steps":[]}
      """
    Then the response status code should be 200
    When I send a "PUT" request to the "capture" service at "/test/responses?path=/introspect/ota-auth-hint" with body:
      """
      {"status":200,"contentType":"application/json","body":"{\"active\":true,\"sub\":\"ota-user\"}"}
      """
    Then the response status code should be 200

    When I clear all headers
    And I set header "Authorization" to "Bearer ${CTX:token}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/basic"
    Then the response status code should be 200
    When I send a "GET" request to the "capture" service at "/test/captured?path=/introspect/ota-auth-basic"
    Then the response status code should be 200
    And the JSON response field "method" should be "POST"
    And the JSON response field "headers.Content-Type[0]" should be "application/x-www-form-urlencoded"
    And the JSON response field "headers.Authorization[0]" should be "Basic b3RhLWNsaWVudDpvdGEtc2VjcmV0"
    And the JSON response field "body" should be "token=${CTX:token}&token_type_hint=access_token"

    When I clear all headers
    And I set header "Authorization" to "Bearer ${CTX:token}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/post"
    Then the response status code should be 200
    When I send a "GET" request to the "capture" service at "/test/captured?path=/introspect/ota-auth-post"
    Then the response status code should be 200
    And the JSON response field "headers.Authorization" should not exist
    And the JSON response field "body" should be "client_id=ota-client&client_secret=ota-secret&token=${CTX:token}&token_type_hint=access_token"

    When I clear all headers
    And I set header "Authorization" to "Bearer ${CTX:token}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/bearer"
    Then the response status code should be 200
    When I send a "GET" request to the "capture" service at "/test/captured?path=/introspect/ota-auth-bearer"
    Then the response status code should be 200
    And the JSON response field "headers.Authorization[0]" should be "Bearer ota-static-bearer"
    And the JSON response field "body" should be "token=${CTX:token}&token_type_hint=access_token"

    When I clear all headers
    And I set header "Authorization" to "Bearer ${CTX:token}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/hint"
    Then the response status code should be 200
    When I send a "GET" request to the "capture" service at "/test/captured?path=/introspect/ota-auth-hint"
    Then the response status code should be 200
    And the JSON response field "headers.Authorization[0]" should be "Basic b3RhLWNsaWVudDpvdGEtc2VjcmV0"
    And the JSON response field "body" should be "token=${CTX:token}&token_type_hint=refresh_token"

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
