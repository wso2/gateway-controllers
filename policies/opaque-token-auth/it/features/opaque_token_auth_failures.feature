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

# Each scenario scripts the ota-failure provider (fault-injection script ota-failure, capture path
# /introspect/ota-failure), which only this runner uses. ota-unreachable has no state to script.
# The main block's gateway times an introspection call out after 2s and retries it twice (the
# default), 100ms apart.
@opaque-token-auth-failures
Feature: Opaque token auth fails closed when introspection fails
  As an API developer
  I want a request to be refused whenever the authorization server cannot vouch for its token
  So that an introspection outage never lets an unchecked request through

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"

  # OTA8: An introspection endpoint that cannot be reached fails the request closed.
  Scenario: An unreachable introspection endpoint fails the request closed
    Given I generate a unique value from "ota-unreachable" and store it as "apiName"
    And I generate a unique API version from "ota-unreachable" and store it as "apiVersion"
    And I generate a unique API context from "/ota-unreachable" and store it as "apiContext"
    And I generate a unique value from "otatok" and store it as "token"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000 |
      | spec.operations        | [{"method":"GET","path":"/get"},{"method":"GET","path":"/protected","policies":[{"name":"opaque-token-auth","version":"v1","params":{"issuers":["ota-unreachable"]}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get" until status 200

    When I clear all headers
    And I set header "Authorization" to "Bearer ${CTX:token}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected"
    Then the response status code should be 401
    And the response body should be:
      """
      {"error":"Unauthorized","message":"Authentication failed"}
      """
    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected"
    Then the response status code should be 401
    And the response body should be:
      """
      {"error":"Unauthorized","message":"Authentication failed"}
      """

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful

  # OTA8: An introspection endpoint that answers 404, 401 (as it does for a wrong clientSecret), 200
  # with a body that is not JSON, or 204 fails the request closed. The failure is not cached, so the
  # next request calls the endpoint again: each request makes 1 + 2 retried calls.
  Scenario Outline: An introspection endpoint that answers <case> fails the request closed
    Given I generate a unique value from "ota-failure" and store it as "apiName"
    And I generate a unique API version from "ota-failure" and store it as "apiVersion"
    And I generate a unique API context from "/ota-failure" and store it as "apiContext"
    And I generate a unique value from "otatok" and store it as "token"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000 |
      | spec.operations        | [{"method":"GET","path":"/get"},{"method":"GET","path":"/protected","policies":[{"name":"opaque-token-auth","version":"v1","params":{"issuers":["ota-failure"]}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get" until status 200

    When I send a "PUT" request to the "fault-injection" service at "/test/scripts/ota-failure" with body:
      """
      {"forwardPort":3010,"steps":[]}
      """
    Then the response status code should be 200
    When I send a "PUT" request to the "capture" service at "/test/responses?path=/introspect/ota-failure" with body:
      """
      <script>
      """
    Then the response status code should be 200

    When I clear all headers
    And I set header "Authorization" to "Bearer ${CTX:token}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected"
    Then the response status code should be 401
    And the response body should be:
      """
      {"error":"Unauthorized","message":"Authentication failed"}
      """
    When I send a "GET" request to the "fault-injection" service at "/test/scripts/ota-failure"
    Then the JSON response field "received" should be 3

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected"
    Then the response status code should be 401
    When I send a "GET" request to the "fault-injection" service at "/test/scripts/ota-failure"
    Then the JSON response field "received" should be 6

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful

    Examples:
      | case                      | script                                                                                   |
      | 404                       | {"status":404,"contentType":"application/json","body":"{\"error\":\"not_found\"}"}        |
      | 401 for a wrong secret    | {"status":401,"contentType":"application/json","body":"{\"error\":\"invalid_client\"}"}   |
      | 200 with a non-JSON body  | {"status":200,"contentType":"text/plain","body":"not json"}                              |
      | 204                       | {"status":204}                                                                           |

  # OTA9: An introspection endpoint slower than introspectionTimeout fails the request closed after
  # 1 + 2 timed-out attempts; the request never reaches the backend.
  Scenario: An introspection endpoint slower than the timeout fails the request closed
    Given I generate a unique value from "ota-timeout" and store it as "apiName"
    And I generate a unique API version from "ota-timeout" and store it as "apiVersion"
    And I generate a unique API context from "/ota-timeout" and store it as "apiContext"
    And I generate a unique value from "otatok" and store it as "token"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000 |
      | spec.operations        | [{"method":"GET","path":"/get"},{"method":"GET","path":"/protected","policies":[{"name":"opaque-token-auth","version":"v1","params":{"issuers":["ota-failure"]}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get" until status 200

    # Every attempt is held for 3s, longer than the 2s timeout, before an active answer.
    When I send a "PUT" request to the "fault-injection" service at "/test/scripts/ota-failure" with body:
      """
      {"forwardPort":3010,"steps":[{"delayMs":3000},{"delayMs":3000},{"delayMs":3000}]}
      """
    Then the response status code should be 200
    When I send a "PUT" request to the "capture" service at "/test/responses?path=/introspect/ota-failure" with body:
      """
      {"status":200,"contentType":"application/json","body":"{\"active\":true,\"sub\":\"ota-user\"}"}
      """
    Then the response status code should be 200

    When I clear all headers
    And I set header "Authorization" to "Bearer ${CTX:token}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected"
    Then the response status code should be 401
    And the response body should be:
      """
      {"error":"Unauthorized","message":"Authentication failed"}
      """
    When I send a "GET" request to the "fault-injection" service at "/test/scripts/ota-failure"
    Then the JSON response field "received" should be 3

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful

  # OTA10: With every call answering 500 the endpoint is called 1 + 2 times and the request is
  # rejected; with one 500 the retry succeeds, after two calls.
  Scenario: Introspection is retried after a server error
    Given I generate a unique value from "ota-retry" and store it as "apiName"
    And I generate a unique API version from "ota-retry" and store it as "apiVersion"
    And I generate a unique API context from "/ota-retry" and store it as "apiContext"
    And I generate a unique value from "otatok" and store it as "failingToken"
    And I generate a unique value from "otatok" and store it as "recoveringToken"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000 |
      | spec.operations        | [{"method":"GET","path":"/get"},{"method":"GET","path":"/protected","policies":[{"name":"opaque-token-auth","version":"v1","params":{"issuers":["ota-failure"]}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get" until status 200

    When I send a "PUT" request to the "fault-injection" service at "/test/scripts/ota-failure" with body:
      """
      {"forwardPort":3010,"steps":[]}
      """
    Then the response status code should be 200
    When I send a "PUT" request to the "capture" service at "/test/responses?path=/introspect/ota-failure" with body:
      """
      {"status":500,"contentType":"application/json","body":"{\"error\":\"server_error\"}"}
      """
    Then the response status code should be 200
    When I clear all headers
    And I set header "Authorization" to "Bearer ${CTX:failingToken}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected"
    Then the response status code should be 401
    When I send a "GET" request to the "fault-injection" service at "/test/scripts/ota-failure"
    Then the JSON response field "received" should be 3

    When I send a "PUT" request to the "fault-injection" service at "/test/scripts/ota-failure" with body:
      """
      {"forwardPort":3010,"steps":[{"status":500}]}
      """
    Then the response status code should be 200
    When I send a "PUT" request to the "capture" service at "/test/responses?path=/introspect/ota-failure" with body:
      """
      {"status":200,"contentType":"application/json","body":"{\"active\":true,\"sub\":\"ota-user\"}"}
      """
    Then the response status code should be 200
    When I clear all headers
    And I set header "Authorization" to "Bearer ${CTX:recoveringToken}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected"
    Then the response status code should be 200
    When I send a "GET" request to the "fault-injection" service at "/test/scripts/ota-failure"
    Then the JSON response field "received" should be 2

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
