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

# Runs on a gateway whose provider list fails to parse because a provider sets both bearerToken and clientId
# (overlays/invalid-bearer-and-client-id.toml). The list starts with a valid provider, ota-invalid-valid.
@opaque-token-auth-invalid-bearer-and-client-id
Feature: Opaque token auth refuses every request when its provider list is invalid
  As an API developer
  I want an invalid introspection provider list to fail closed
  So that a configuration mistake never lets an unchecked request through

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"

  # OTA16: A provider list with bearerToken and clientId together rejects every request with 401, with or without
  # issuers, and no introspection endpoint is called.
  Scenario: Every request is rejected without introspection when the provider list has bearerToken and clientId together
    Given I generate a unique value from "ota-invalid-bearer-and-client-id" and store it as "apiName"
    And I generate a unique API version from "ota-invalid-bearer-and-client-id" and store it as "apiVersion"
    And I generate a unique API context from "/ota-invalid-bearer-and-client-id" and store it as "apiContext"
    And I generate a unique value from "otatok" and store it as "token"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000 |
      | spec.operations        | [{"method":"GET","path":"/get"},{"method":"GET","path":"/named","policies":[{"name":"opaque-token-auth","version":"v1","params":{"issuers":["ota-invalid-valid"]}}]},{"method":"GET","path":"/any","policies":[{"name":"opaque-token-auth","version":"v1","params":{}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get" until status 200

    When I send a "PUT" request to the "fault-injection" service at "/test/scripts/ota-invalid-valid" with body:
      """
      {"forwardPort":3010,"steps":[]}
      """
    Then the response status code should be 200
    When I send a "PUT" request to the "capture" service at "/test/responses?path=/introspect/ota-invalid-valid" with body:
      """
      {"status":200,"contentType":"application/json","body":"{\"active\":true,\"sub\":\"ota-user\"}"}
      """
    Then the response status code should be 200

    When I clear all headers
    And I set header "Authorization" to "Bearer ${CTX:token}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/named"
    Then the response status code should be 401
    And the response body should be:
      """
      {"error":"Unauthorized","message":"Authentication failed"}
      """
    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/any"
    Then the response status code should be 401
    When I send a "GET" request to the "fault-injection" service at "/test/scripts/ota-invalid-valid"
    Then the JSON response field "received" should be 0

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
