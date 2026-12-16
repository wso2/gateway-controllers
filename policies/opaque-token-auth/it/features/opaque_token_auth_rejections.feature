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

# Each scenario scripts the ota-reject provider (fault-injection script ota-reject, capture path
# /introspect/ota-reject), which only this runner uses. ota-unreachable has no state to script.
@opaque-token-auth-rejections
Feature: Opaque token auth rejects tokens the authorization server does not report active
  As an API developer
  I want every token that is not reported active to be refused the same way
  So that only active tokens reach my backend and a client cannot learn why it was refused

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"

  # OTA6: active:false, a token unknown to the authorization server (RFC 7662 answers it with
  # active:false), a response without an active member and active as the string "true" are all
  # rejected with the generic body, and none reaches the backend.
  Scenario Outline: A token reported as <case> is rejected
    Given I generate a unique value from "ota-inactive" and store it as "apiName"
    And I generate a unique API version from "ota-inactive" and store it as "apiVersion"
    And I generate a unique API context from "/ota-inactive" and store it as "apiContext"
    And I generate a unique value from "otatok" and store it as "token"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000 |
      | spec.operations        | [{"method":"GET","path":"/get"},{"method":"GET","path":"/protected","policies":[{"name":"opaque-token-auth","version":"v1","params":{"issuers":["ota-reject"]}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get" until status 200

    When I send a "PUT" request to the "fault-injection" service at "/test/scripts/ota-reject" with body:
      """
      {"forwardPort":3010,"steps":[]}
      """
    Then the response status code should be 200
    When I send a "PUT" request to the "capture" service at "/test/responses?path=/introspect/ota-reject" with body:
      """
      {"status":200,"contentType":"application/json","body":"<response>"}
      """
    Then the response status code should be 200

    When I clear all headers
    And I set header "Authorization" to "Bearer ${CTX:token}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected"
    Then the response status code should be 401
    And the response header "content-type" should be "application/json"
    And the response body should be:
      """
      {"error":"Unauthorized","message":"Authentication failed"}
      """

    When I send a "GET" request to the "fault-injection" service at "/test/scripts/ota-reject"
    Then the response status code should be 200
    And the JSON response field "received" should be 1

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful

    Examples:
      | case                   | response                                         |
      | inactive               | {\"active\":false}                               |
      | unknown to the server  | {\"active\":false}                               |
      | having no active field | {\"sub\":\"ota-user\",\"scope\":\"read\"}        |
      | active "true" string   | {\"active\":\"true\",\"sub\":\"ota-user\"}       |

  # OTA22: An inactive token, an active token missing a required scope and an unreachable
  # introspection endpoint all get the same status and body.
  Scenario: Every rejection reason gives the client the same response
    Given I generate a unique value from "ota-uniform" and store it as "apiName"
    And I generate a unique API version from "ota-uniform" and store it as "apiVersion"
    And I generate a unique API context from "/ota-uniform" and store it as "apiContext"
    And I generate a unique value from "otatok" and store it as "inactiveToken"
    And I generate a unique value from "otatok" and store it as "unscopedToken"
    And I generate a unique value from "otatok" and store it as "anyToken"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000 |
      | spec.operations        | [{"method":"GET","path":"/get"},{"method":"GET","path":"/inactive","policies":[{"name":"opaque-token-auth","version":"v1","params":{"issuers":["ota-reject"]}}]},{"method":"GET","path":"/scoped","policies":[{"name":"opaque-token-auth","version":"v1","params":{"issuers":["ota-reject"],"requiredScopes":["ota:admin"]}}]},{"method":"GET","path":"/unreachable","policies":[{"name":"opaque-token-auth","version":"v1","params":{"issuers":["ota-unreachable"]}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get" until status 200

    When I send a "PUT" request to the "fault-injection" service at "/test/scripts/ota-reject" with body:
      """
      {"forwardPort":3010,"steps":[]}
      """
    Then the response status code should be 200
    When I send a "PUT" request to the "capture" service at "/test/responses?path=/introspect/ota-reject" with body:
      """
      {"status":200,"contentType":"application/json","body":"{\"active\":false}"}
      """
    Then the response status code should be 200
    When I clear all headers
    And I set header "Authorization" to "Bearer ${CTX:inactiveToken}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/inactive"
    Then the response status code should be 401
    And the response header "content-type" should be "application/json"
    And the response body should be:
      """
      {"error":"Unauthorized","message":"Authentication failed"}
      """

    When I send a "PUT" request to the "capture" service at "/test/responses?path=/introspect/ota-reject" with body:
      """
      {"status":200,"contentType":"application/json","body":"{\"active\":true,\"scope\":\"ota:read\"}"}
      """
    Then the response status code should be 200
    When I clear all headers
    And I set header "Authorization" to "Bearer ${CTX:unscopedToken}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/scoped"
    Then the response status code should be 401
    And the response header "content-type" should be "application/json"
    And the response body should be:
      """
      {"error":"Unauthorized","message":"Authentication failed"}
      """

    When I clear all headers
    And I set header "Authorization" to "Bearer ${CTX:anyToken}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/unreachable"
    Then the response status code should be 401
    And the response header "content-type" should be "application/json"
    And the response body should be:
      """
      {"error":"Unauthorized","message":"Authentication failed"}
      """

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
