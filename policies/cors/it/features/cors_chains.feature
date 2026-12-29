# --------------------------------------------------------------------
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
# --------------------------------------------------------------------

@cors
Feature: CORS policy together with other policies
  As an API developer
  I want CORS to work on an API that also requires authentication
  So that browsers can complete their CORS checks while every real request still needs credentials

  # A browser never sends credentials such as an API key with a preflight. So on an API secured
  # with api-key-auth, the cors policy must run first and answer the preflight before the key is
  # checked. The policies run in the order they are listed in spec.policies. None of the answers
  # below comes from the backend (the testbench service at port 3000), which would reply 200.

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"

  # COR35 (preflight): The API lists cors, then api-key-auth, which expects the key in the API-Key
  # header. A preflight from the allowed http://example.com, sent without a key, must be answered by
  # cors with 204 and the CORS headers, so the browser goes on to send the real request.
  Scenario: Keep CORS working on an API that needs an API key (preflight)
    Given I generate a unique value from "cor-with-api-key-preflight" and store it as "apiName"
    And I generate a unique API version from "cor-with-api-key-preflight" and store it as "apiVersion"
    And I generate a unique API context from "/cor-with-api-key-preflight" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000      |
      | spec.policies          | [{"name":"cors","version":"v1","params":{"allowedOrigins":["http://example.com"],"allowedMethods":["GET","POST"],"allowedHeaders":["API-Key"]}},{"name":"api-key-auth","version":"v1","params":{"key":"API-Key","in":"header"}}] |
      | spec.operations        | [{"method":"GET","path":"/items"},{"method":"OPTIONS","path":"/items"}] |
    Then the resource creation response should indicate successful deployment
    # Until the API's policies are loaded the gateway answers 500. Only api-key-auth answers 401,
    # and a route's policies load together, so the first 401 shows cors is loaded too.
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/items" until status 401

    When I set header "Origin" to "http://example.com"
    And I set header "Access-Control-Request-Method" to "GET"
    And I set header "Access-Control-Request-Headers" to "API-Key"
    And I send a "OPTIONS" request to "${CTX:apiContext}/${CTX:apiVersion}/items"
    Then the response status code should be 204
    And the response body should be empty
    And the response header "Access-Control-Allow-Origin" should be "http://example.com"
    And the response header "Access-Control-Allow-Methods" should be "GET,POST"
    And the response header "Access-Control-Allow-Headers" should be "API-Key"

    When I reset the request
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/items" until status 404

  # COR35 (request without a key): The API lists cors, then api-key-auth, which expects the key in
  # the API-Key header. A GET from the allowed http://example.com without a key must be refused by
  # api-key-auth with 401 and its error body, so the CORS policy does not open the API to
  # unauthenticated requests. The 401 must still carry Access-Control-Allow-Origin for the allowed
  # origin and Vary: Origin, as every other response to this origin does; without them a browser
  # hides the 401 from the page and reports a CORS error instead.
  # Known issue https://github.com/wso2/api-platform/issues/4798: today the 401 carries no CORS
  # headers, because the response phase of cors never runs when api-key-auth rejects the request.
  @known-issue
  Scenario: Keep CORS working on an API that needs an API key (request without a key)
    Given I generate a unique value from "cor-with-api-key-request" and store it as "apiName"
    And I generate a unique API version from "cor-with-api-key-request" and store it as "apiVersion"
    And I generate a unique API context from "/cor-with-api-key-request" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000      |
      | spec.policies          | [{"name":"cors","version":"v1","params":{"allowedOrigins":["http://example.com"],"allowedMethods":["GET","POST"],"allowedHeaders":["API-Key"]}},{"name":"api-key-auth","version":"v1","params":{"key":"API-Key","in":"header"}}] |
      | spec.operations        | [{"method":"GET","path":"/items"},{"method":"OPTIONS","path":"/items"}] |
    Then the resource creation response should indicate successful deployment
    # Until the API's policies are loaded the gateway answers 500. Only api-key-auth answers 401,
    # and a route's policies load together, so the first 401 shows cors is loaded too.
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/items" until status 401

    When I set header "Origin" to "http://example.com"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/items"
    Then the response status code should be 401
    And the JSON response field "error" should be "Unauthorized"
    And the JSON response field "message" should be "Valid API key required"
    And the response header "Access-Control-Allow-Origin" should be "http://example.com"
    And the response header "Vary" should be "Origin"

    When I reset the request
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/items" until status 404
