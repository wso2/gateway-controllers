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

# Runs on a gateway whose token header is X-Gateway-Token with the scheme Gw, and whose two providers
# are ota-failover-down, which cannot be reached, and ota-failover-up (overlays/gateway-header.toml).
@opaque-token-auth-gateway-header
Feature: Opaque token auth uses the gateway's header settings and fails over to the next provider
  As an API developer
  I want routes to read the token as the gateway is configured unless a route says otherwise
  So that I configure the token header once, and an unreachable authorization server does not block the others

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"

  # OTA23: A route without headerName and authHeaderPrefix reads the token from the gateway's
  # headerName with its authHeaderScheme; a route that sets them uses its own.
  Scenario: The gateway's headerName and authHeaderScheme apply unless the route overrides them
    Given I generate a unique value from "ota-gateway-header" and store it as "apiName"
    And I generate a unique API version from "ota-gateway-header" and store it as "apiVersion"
    And I generate a unique API context from "/ota-gateway-header" and store it as "apiContext"
    And I generate a unique value from "otatok" and store it as "token"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000 |
      | spec.operations        | [{"method":"GET","path":"/get"},{"method":"GET","path":"/gateway-default","policies":[{"name":"opaque-token-auth","version":"v1","params":{"issuers":["ota-failover-up"]}}]},{"method":"GET","path":"/route-override","policies":[{"name":"opaque-token-auth","version":"v1","params":{"issuers":["ota-failover-up"],"headerName":"Authorization","authHeaderPrefix":"Bearer"}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get" until status 200

    When I send a "PUT" request to the "fault-injection" service at "/test/scripts/ota-failover-up" with body:
      """
      {"forwardPort":3010,"steps":[]}
      """
    Then the response status code should be 200
    When I send a "PUT" request to the "capture" service at "/test/responses?path=/introspect/ota-failover-up" with body:
      """
      {"status":200,"contentType":"application/json","body":"{\"active\":true,\"sub\":\"ota-user\"}"}
      """
    Then the response status code should be 200

    When I clear all headers
    And I set header "X-Gateway-Token" to "Gw ${CTX:token}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/gateway-default"
    Then the response status code should be 200
    When I clear all headers
    And I set header "Authorization" to "Bearer ${CTX:token}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/gateway-default"
    Then the response status code should be 401

    When I clear all headers
    And I set header "Authorization" to "Bearer ${CTX:token}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/route-override"
    Then the response status code should be 200
    When I clear all headers
    And I set header "X-Gateway-Token" to "Gw ${CTX:token}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/route-override"
    Then the response status code should be 401

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful

  # OTA13: With no issuers, a first provider that cannot be reached is skipped and the second
  # provider's active answer admits the request.
  Scenario: A route without issuers asks the next provider when the first cannot be reached
    Given I generate a unique value from "ota-failover" and store it as "apiName"
    And I generate a unique API version from "ota-failover" and store it as "apiVersion"
    And I generate a unique API context from "/ota-failover" and store it as "apiContext"
    And I generate a unique value from "otatok" and store it as "token"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000 |
      | spec.operations        | [{"method":"GET","path":"/get"},{"method":"GET","path":"/protected","policies":[{"name":"opaque-token-auth","version":"v1","params":{}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get" until status 200

    When I send a "PUT" request to the "fault-injection" service at "/test/scripts/ota-failover-up" with body:
      """
      {"forwardPort":3010,"steps":[]}
      """
    Then the response status code should be 200
    When I send a "PUT" request to the "capture" service at "/test/responses?path=/introspect/ota-failover-up" with body:
      """
      {"status":200,"contentType":"application/json","body":"{\"active\":true,\"sub\":\"ota-user\"}"}
      """
    Then the response status code should be 200

    When I clear all headers
    And I set header "X-Gateway-Token" to "Gw ${CTX:token}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected"
    Then the response status code should be 200
    When I send a "GET" request to the "fault-injection" service at "/test/scripts/ota-failover-up"
    Then the JSON response field "received" should be 1

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
