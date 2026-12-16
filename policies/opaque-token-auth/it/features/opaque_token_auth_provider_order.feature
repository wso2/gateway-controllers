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

# Runs on a gateway with exactly two providers, ota-order-first and ota-order-second, that does not
# cache inactive results (overlays/provider-order.toml).
@opaque-token-auth-provider-order
Feature: Opaque token auth tries providers in order and can skip caching inactive results
  As an API developer
  I want a route that names no issuers to try every provider in order, and inactive results not cached when I disable it
  So that a token from any of my authorization servers is accepted and a newly activated token works at once

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"

  # OTA13: With no issuers, the providers are tried in order: the first reports the token inactive,
  # so the second is asked, and its active answer admits the request.
  Scenario: A route without issuers asks the next provider when the first reports the token inactive
    Given I generate a unique value from "ota-order" and store it as "apiName"
    And I generate a unique API version from "ota-order" and store it as "apiVersion"
    And I generate a unique API context from "/ota-order" and store it as "apiContext"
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

    When I send a "PUT" request to the "fault-injection" service at "/test/scripts/ota-order-first" with body:
      """
      {"forwardPort":3010,"steps":[]}
      """
    Then the response status code should be 200
    When I send a "PUT" request to the "capture" service at "/test/responses?path=/introspect/ota-order-first" with body:
      """
      {"status":200,"contentType":"application/json","body":"{\"active\":false}"}
      """
    Then the response status code should be 200
    When I send a "PUT" request to the "fault-injection" service at "/test/scripts/ota-order-second" with body:
      """
      {"forwardPort":3010,"steps":[]}
      """
    Then the response status code should be 200
    When I send a "PUT" request to the "capture" service at "/test/responses?path=/introspect/ota-order-second" with body:
      """
      {"status":200,"contentType":"application/json","body":"{\"active\":true,\"sub\":\"ota-user\"}"}
      """
    Then the response status code should be 200

    When I clear all headers
    And I set header "Authorization" to "Bearer ${CTX:token}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected"
    Then the response status code should be 200
    When I send a "GET" request to the "fault-injection" service at "/test/scripts/ota-order-first"
    Then the JSON response field "received" should be 1
    When I send a "GET" request to the "fault-injection" service at "/test/scripts/ota-order-second"
    Then the JSON response field "received" should be 1

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful

  # OTA17: With introspectionNegativeCacheTtl 0s, every request with an inactive token calls the
  # introspection endpoint again.
  Scenario: An inactive result is not cached when introspectionNegativeCacheTtl is 0s
    Given I generate a unique value from "ota-no-negative-cache" and store it as "apiName"
    And I generate a unique API version from "ota-no-negative-cache" and store it as "apiVersion"
    And I generate a unique API context from "/ota-no-negative-cache" and store it as "apiContext"
    And I generate a unique value from "otatok" and store it as "token"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000 |
      | spec.operations        | [{"method":"GET","path":"/get"},{"method":"GET","path":"/protected","policies":[{"name":"opaque-token-auth","version":"v1","params":{"issuers":["ota-order-first"]}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get" until status 200

    When I send a "PUT" request to the "fault-injection" service at "/test/scripts/ota-order-first" with body:
      """
      {"forwardPort":3010,"steps":[]}
      """
    Then the response status code should be 200
    When I send a "PUT" request to the "capture" service at "/test/responses?path=/introspect/ota-order-first" with body:
      """
      {"status":200,"contentType":"application/json","body":"{\"active\":false}"}
      """
    Then the response status code should be 200

    When I clear all headers
    And I set header "Authorization" to "Bearer ${CTX:token}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected"
    Then the response status code should be 401
    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected"
    Then the response status code should be 401
    When I send a "GET" request to the "fault-injection" service at "/test/scripts/ota-order-first"
    Then the JSON response field "received" should be 2

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
