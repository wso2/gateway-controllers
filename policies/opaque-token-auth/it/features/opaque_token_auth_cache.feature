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

# Each scenario scripts the ota-cache provider (fault-injection script ota-cache, capture path
# /introspect/ota-cache), which only this runner uses. The main block's gateway caches active
# results for 4s (introspectionCacheTtl), inactive ones for the default 30s, and allows 5s of leeway
# on exp and nbf.
@opaque-token-auth-cache
Feature: Opaque token auth caches introspection results
  As an API developer
  I want introspection results cached for no longer than configured and never past the token's expiry
  So that the authorization server is not called for every request and an expired token is refused

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"

  # OTA7: An active result is reused within introspectionCacheTtl, so a revocation is seen only once
  # the cached result expires.
  Scenario: An active result is cached until introspectionCacheTtl expires
    Given I generate a unique value from "ota-cache-active" and store it as "apiName"
    And I generate a unique API version from "ota-cache-active" and store it as "apiVersion"
    And I generate a unique API context from "/ota-cache-active" and store it as "apiContext"
    And I generate a unique value from "otatok" and store it as "token"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000 |
      | spec.operations        | [{"method":"GET","path":"/get"},{"method":"GET","path":"/protected","policies":[{"name":"opaque-token-auth","version":"v1","params":{"issuers":["ota-cache"]}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get" until status 200

    When I send a "PUT" request to the "fault-injection" service at "/test/scripts/ota-cache" with body:
      """
      {"forwardPort":3010,"steps":[]}
      """
    Then the response status code should be 200
    When I send a "PUT" request to the "capture" service at "/test/responses?path=/introspect/ota-cache" with body:
      """
      {"status":200,"contentType":"application/json","body":"{\"active\":true,\"sub\":\"ota-user\"}"}
      """
    Then the response status code should be 200

    When I clear all headers
    And I set header "Authorization" to "Bearer ${CTX:token}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected"
    Then the response status code should be 200
    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected"
    Then the response status code should be 200
    When I send a "GET" request to the "fault-injection" service at "/test/scripts/ota-cache"
    Then the JSON response field "received" should be 1

    # The authorization server now reports the token revoked.
    When I send a "PUT" request to the "capture" service at "/test/responses?path=/introspect/ota-cache" with body:
      """
      {"status":200,"contentType":"application/json","body":"{\"active\":false}"}
      """
    Then the response status code should be 200
    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected"
    Then the response status code should be 200
    When I send a "GET" request to the "fault-injection" service at "/test/scripts/ota-cache"
    Then the JSON response field "received" should be 1

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected" until status 401
    And I send a "GET" request to the "fault-injection" service at "/test/scripts/ota-cache"
    Then the JSON response field "received" should be 2

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful

  # OTA17: An inactive result is cached for introspectionNegativeCacheTtl (30s by default), so a
  # repeated inactive token is introspected once.
  Scenario: An inactive result is cached for introspectionNegativeCacheTtl
    Given I generate a unique value from "ota-cache-inactive" and store it as "apiName"
    And I generate a unique API version from "ota-cache-inactive" and store it as "apiVersion"
    And I generate a unique API context from "/ota-cache-inactive" and store it as "apiContext"
    And I generate a unique value from "otatok" and store it as "token"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000 |
      | spec.operations        | [{"method":"GET","path":"/get"},{"method":"GET","path":"/protected","policies":[{"name":"opaque-token-auth","version":"v1","params":{"issuers":["ota-cache"]}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get" until status 200

    When I send a "PUT" request to the "fault-injection" service at "/test/scripts/ota-cache" with body:
      """
      {"forwardPort":3010,"steps":[]}
      """
    Then the response status code should be 200
    When I send a "PUT" request to the "capture" service at "/test/responses?path=/introspect/ota-cache" with body:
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
    When I send a "GET" request to the "fault-injection" service at "/test/scripts/ota-cache"
    Then the JSON response field "received" should be 1

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful

  # OTA18: A cached result is never used past the token's exp. Before exp the result is cached; once
  # exp has passed every request is introspected again, and the token is accepted until exp plus
  # the 5s leeway and rejected after it.
  Scenario: A cached result is not used past the token's exp
    Given I generate a unique value from "ota-cache-exp" and store it as "apiName"
    And I generate a unique API version from "ota-cache-exp" and store it as "apiVersion"
    And I generate a unique API context from "/ota-cache-exp" and store it as "apiContext"
    And I generate a unique value from "otatok" and store it as "validToken"
    And I generate a unique value from "otatok" and store it as "expiredToken"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000 |
      | spec.operations        | [{"method":"GET","path":"/get"},{"method":"GET","path":"/protected","policies":[{"name":"opaque-token-auth","version":"v1","params":{"issuers":["ota-cache"]}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get" until status 200

    When I send a "PUT" request to the "fault-injection" service at "/test/scripts/ota-cache" with body:
      """
      {"forwardPort":3010,"steps":[]}
      """
    Then the response status code should be 200

    # Before exp (2100-01-01): the result is cached, so two requests make one introspection call.
    When I send a "PUT" request to the "capture" service at "/test/responses?path=/introspect/ota-cache" with body:
      """
      {"status":200,"contentType":"application/json","body":"{\"active\":true,\"sub\":\"ota-user\",\"exp\":4102444800}"}
      """
    Then the response status code should be 200
    When I clear all headers
    And I set header "Authorization" to "Bearer ${CTX:validToken}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected"
    Then the response status code should be 200
    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected"
    Then the response status code should be 200
    When I send a "GET" request to the "fault-injection" service at "/test/scripts/ota-cache"
    Then the JSON response field "received" should be 1

    # Between exp (2s ago) and exp plus leeway: accepted, but not cached, so each request is
    # introspected again.
    When I store the Unix time -2 seconds from now as "exp"
    And I send a "PUT" request to the "capture" service at "/test/responses?path=/introspect/ota-cache" with body:
      """
      {"status":200,"contentType":"application/json","body":"{\"active\":true,\"sub\":\"ota-user\",\"exp\":${CTX:exp}}"}
      """
    Then the response status code should be 200
    When I clear all headers
    And I set header "Authorization" to "Bearer ${CTX:expiredToken}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected"
    Then the response status code should be 200
    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected"
    Then the response status code should be 200
    When I send a "GET" request to the "fault-injection" service at "/test/scripts/ota-cache"
    Then the JSON response field "received" should be 3

    # After exp plus leeway: rejected.
    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected" until status 401
    And I send a "GET" request to the "fault-injection" service at "/test/scripts/ota-cache"
    Then the JSON response field "received" should be greater than 3

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful

  # OTA18: A token whose nbf (2100-01-01) is further in the future than the leeway is rejected.
  Scenario: A token that is not yet valid is rejected
    Given I generate a unique value from "ota-cache-nbf" and store it as "apiName"
    And I generate a unique API version from "ota-cache-nbf" and store it as "apiVersion"
    And I generate a unique API context from "/ota-cache-nbf" and store it as "apiContext"
    And I generate a unique value from "otatok" and store it as "token"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000 |
      | spec.operations        | [{"method":"GET","path":"/get"},{"method":"GET","path":"/protected","policies":[{"name":"opaque-token-auth","version":"v1","params":{"issuers":["ota-cache"]}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get" until status 200

    When I send a "PUT" request to the "fault-injection" service at "/test/scripts/ota-cache" with body:
      """
      {"forwardPort":3010,"steps":[]}
      """
    Then the response status code should be 200
    When I send a "PUT" request to the "capture" service at "/test/responses?path=/introspect/ota-cache" with body:
      """
      {"status":200,"contentType":"application/json","body":"{\"active\":true,\"sub\":\"ota-user\",\"nbf\":4102444800}"}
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

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
