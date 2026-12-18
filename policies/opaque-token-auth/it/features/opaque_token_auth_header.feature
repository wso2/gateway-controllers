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

# Each scenario scripts the ota-header provider (fault-injection script ota-header, capture path
# /introspect/ota-header), which only this runner uses.
@opaque-token-auth-header
Feature: Opaque token auth reads the token from the request and forwards it to the backend
  As an API developer
  I want the opaque-token-auth policy to read the token where I tell it to and forward it as I configure
  So that the backend receives exactly the credentials I intend

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"

  # OTA1: With the default forwarding settings, the backend receives the original header value as
  # x-forwarded-authorization and no Authorization header.
  Scenario: The token is forwarded as x-forwarded-authorization by default
    Given I generate a unique value from "ota-fwd-default" and store it as "apiName"
    And I generate a unique API version from "ota-fwd-default" and store it as "apiVersion"
    And I generate a unique API context from "/ota-fwd-default" and store it as "apiContext"
    And I generate a unique value from "otatok" and store it as "token"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000 |
      | spec.operations        | [{"method":"GET","path":"/get"},{"method":"GET","path":"/default","policies":[{"name":"opaque-token-auth","version":"v1","params":{"issuers":["ota-header"]}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get" until status 200

    When I send a "PUT" request to the "fault-injection" service at "/test/scripts/ota-header" with body:
      """
      {"forwardPort":3010,"steps":[]}
      """
    Then the response status code should be 200
    When I send a "PUT" request to the "capture" service at "/test/responses?path=/introspect/ota-header" with body:
      """
      {"status":200,"contentType":"application/json","body":"{\"active\":true,\"sub\":\"ota-user\"}"}
      """
    Then the response status code should be 200

    When I clear all headers
    And I set header "Authorization" to "Bearer ${CTX:token}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/default"
    Then the response status code should be 200
    And the response should contain echoed header "x-forwarded-authorization" with value "Bearer ${CTX:token}"
    And the response should not contain echoed header "Authorization"

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful

  # OTA2: forwardToken false strips the token; a custom forwardedTokenHeader moves it; a
  # forwardedTokenHeader equal to the incoming header forwards it unchanged.
  Scenario: forwardToken and forwardedTokenHeader decide how the token reaches the backend
    Given I generate a unique value from "ota-fwd-options" and store it as "apiName"
    And I generate a unique API version from "ota-fwd-options" and store it as "apiVersion"
    And I generate a unique API context from "/ota-fwd-options" and store it as "apiContext"
    And I generate a unique value from "otatok" and store it as "token"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000 |
      | spec.operations        | [{"method":"GET","path":"/get"},{"method":"GET","path":"/no-forward","policies":[{"name":"opaque-token-auth","version":"v1","params":{"issuers":["ota-header"],"forwardToken":false}}]},{"method":"GET","path":"/custom-header","policies":[{"name":"opaque-token-auth","version":"v1","params":{"issuers":["ota-header"],"forwardedTokenHeader":"X-Upstream-Token"}}]},{"method":"GET","path":"/same-header","policies":[{"name":"opaque-token-auth","version":"v1","params":{"issuers":["ota-header"],"forwardedTokenHeader":"Authorization"}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get" until status 200

    When I send a "PUT" request to the "fault-injection" service at "/test/scripts/ota-header" with body:
      """
      {"forwardPort":3010,"steps":[]}
      """
    Then the response status code should be 200
    When I send a "PUT" request to the "capture" service at "/test/responses?path=/introspect/ota-header" with body:
      """
      {"status":200,"contentType":"application/json","body":"{\"active\":true,\"sub\":\"ota-user\"}"}
      """
    Then the response status code should be 200

    When I clear all headers
    And I set header "Authorization" to "Bearer ${CTX:token}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/no-forward"
    Then the response status code should be 200
    And the response should not contain echoed header "Authorization"
    And the response should not contain echoed header "x-forwarded-authorization"

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/custom-header"
    Then the response status code should be 200
    And the response should contain echoed header "X-Upstream-Token" with value "Bearer ${CTX:token}"
    And the response should not contain echoed header "Authorization"
    And the response should not contain echoed header "x-forwarded-authorization"

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/same-header"
    Then the response status code should be 200
    And the response should contain echoed header "Authorization" with value "Bearer ${CTX:token}"
    And the response should not contain echoed header "x-forwarded-authorization"

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful

  # OTA3: A route-level headerName and authHeaderPrefix override the gateway's header and scheme.
  Scenario: The token is read from a custom header with a custom scheme
    Given I generate a unique value from "ota-custom-header" and store it as "apiName"
    And I generate a unique API version from "ota-custom-header" and store it as "apiVersion"
    And I generate a unique API context from "/ota-custom-header" and store it as "apiContext"
    And I generate a unique value from "otatok" and store it as "token"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000 |
      | spec.operations        | [{"method":"GET","path":"/get"},{"method":"GET","path":"/custom","policies":[{"name":"opaque-token-auth","version":"v1","params":{"issuers":["ota-header"],"headerName":"X-Access-Token","authHeaderPrefix":"Token"}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get" until status 200

    When I send a "PUT" request to the "fault-injection" service at "/test/scripts/ota-header" with body:
      """
      {"forwardPort":3010,"steps":[]}
      """
    Then the response status code should be 200
    When I send a "PUT" request to the "capture" service at "/test/responses?path=/introspect/ota-header" with body:
      """
      {"status":200,"contentType":"application/json","body":"{\"active\":true,\"sub\":\"ota-user\"}"}
      """
    Then the response status code should be 200

    When I clear all headers
    And I set header "X-Access-Token" to "Token ${CTX:token}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/custom"
    Then the response status code should be 200
    And the response should contain echoed header "x-forwarded-authorization" with value "Token ${CTX:token}"

    When I clear all headers
    And I set header "X-Access-Token" to "Bearer ${CTX:token}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/custom"
    Then the response status code should be 401

    When I clear all headers
    And I set header "Authorization" to "Token ${CTX:token}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/custom"
    Then the response status code should be 401

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful

  # OTA5: Malformed Authorization headers are rejected without an introspection call; the scheme is
  # matched without regard to case and extra spaces between scheme and token are ignored.
  Scenario: Malformed authorization headers are rejected before introspection
    Given I generate a unique value from "ota-malformed" and store it as "apiName"
    And I generate a unique API version from "ota-malformed" and store it as "apiVersion"
    And I generate a unique API context from "/ota-malformed" and store it as "apiContext"
    And I generate a unique value from "otatok" and store it as "token"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000 |
      | spec.operations        | [{"method":"GET","path":"/get"},{"method":"GET","path":"/protected","policies":[{"name":"opaque-token-auth","version":"v1","params":{"issuers":["ota-header"]}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get" until status 200

    When I send a "PUT" request to the "fault-injection" service at "/test/scripts/ota-header" with body:
      """
      {"forwardPort":3010,"steps":[]}
      """
    Then the response status code should be 200
    When I send a "PUT" request to the "capture" service at "/test/responses?path=/introspect/ota-header" with body:
      """
      {"status":200,"contentType":"application/json","body":"{\"active\":true,\"sub\":\"ota-user\"}"}
      """
    Then the response status code should be 200

    When I clear all headers
    And I set header "Authorization" to ""
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected"
    Then the response status code should be 401
    And the response body should be:
      """
      {"error":"Unauthorized","message":"Authentication failed"}
      """

    When I clear all headers
    And I set header "Authorization" to "Basic abc"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected"
    Then the response status code should be 401
    And the response body should be:
      """
      {"error":"Unauthorized","message":"Authentication failed"}
      """

    When I clear all headers
    And I set header "Authorization" to "Bearer a b"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected"
    Then the response status code should be 401
    And the response body should be:
      """
      {"error":"Unauthorized","message":"Authentication failed"}
      """

    When I clear all headers
    And I set header "Authorization" to "Bearer"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected"
    Then the response status code should be 401
    And the response body should be:
      """
      {"error":"Unauthorized","message":"Authentication failed"}
      """

    When I send a "GET" request to the "fault-injection" service at "/test/scripts/ota-header"
    Then the response status code should be 200
    And the JSON response field "received" should be 0

    When I clear all headers
    And I set header "Authorization" to "bearer ${CTX:token}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected"
    Then the response status code should be 200

    When I clear all headers
    And I set header "Authorization" to "Bearer   ${CTX:token}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected"
    Then the response status code should be 200

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
