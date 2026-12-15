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

@oauth2-auth
Feature: OAuth2 upstream authentication
  As an API developer
  I want the gateway to fetch, cache, and inject OAuth2 credentials on my behalf
  So that my backend can require OAuth2 without the client handling that credential

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"
    And I resolve the "oauth2" service URL at "/oauth2/token" and store it as "oauthTokenEndpoint"
    And I send a "POST" request to the "oauth2" service at "/debug/reset" with body:
      """
      {}
      """

  Scenario: A token is cached across repeated requests
    Given I generate a unique resource name from "oauth2-cache" and store it as "apiName"
    And I generate a unique API version from "oauth2-cache" and store it as "apiVersion"
    And I generate a unique API context from "/oauth2-cache" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName}                    |
      | spec.displayName       | ${CTX:apiName}                    |
      | spec.version           | ${CTX:apiVersion}                 |
      | spec.context           | ${CTX:apiContext}/$version        |
      | spec.upstream.main.url | http://testbench:3000             |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"GET","path":"/data","policies":[{"name":"oauth2-generator","version":"v0","params":{"tokenEndpoint":"${CTX:oauthTokenEndpoint}?ttl=3600","clientId":"test-client","clientSecret":"test-secret"}}]}] |
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200
    When I send 5 "GET" requests to "${CTX:apiContext}/${CTX:apiVersion}/data"
    Then the response status code should be 200
    When I send a "GET" request to the "oauth2" service at "/debug/stats"
    Then the JSON response field "tokenRequestCount" should be 1
    When I delete the API "${CTX:apiName}"
    Then the response should be successful

  Scenario: Invalid client credentials return Bad Gateway
    Given I generate a unique resource name from "oauth2-invalid-client" and store it as "apiName"
    And I generate a unique API version from "oauth2-invalid-client" and store it as "apiVersion"
    And I generate a unique API context from "/oauth2-invalid-client" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName}                    |
      | spec.displayName       | ${CTX:apiName}                    |
      | spec.version           | ${CTX:apiVersion}                 |
      | spec.context           | ${CTX:apiContext}/$version        |
      | spec.upstream.main.url | http://testbench:3000             |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"GET","path":"/data","policies":[{"name":"oauth2-generator","version":"v0","params":{"tokenEndpoint":"${CTX:oauthTokenEndpoint}","clientId":"test-client","clientSecret":"definitely-the-wrong-secret"}}]}] |
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200
    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/data"
    Then the response status code should be 502
    When I delete the API "${CTX:apiName}"
    Then the response should be successful

  Scenario: An unreachable token endpoint returns Bad Gateway
    Given I generate a unique resource name from "oauth2-unreachable" and store it as "apiName"
    And I generate a unique API version from "oauth2-unreachable" and store it as "apiVersion"
    And I generate a unique API context from "/oauth2-unreachable" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName}                    |
      | spec.displayName       | ${CTX:apiName}                    |
      | spec.version           | ${CTX:apiVersion}                 |
      | spec.context           | ${CTX:apiContext}/$version        |
      | spec.upstream.main.url | http://testbench:3000             |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"GET","path":"/data","policies":[{"name":"oauth2-generator","version":"v0","params":{"tokenEndpoint":"http://mock-oauth2-idp-does-not-exist:9601/oauth2/token","clientId":"test-client","clientSecret":"test-secret","tokenRequestTimeout":"3s","tokenRequestMaxRetries":0}}]}] |
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200
    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/data"
    Then the response status code should be 502
    When I delete the API "${CTX:apiName}"
    Then the response should be successful

  Scenario: A malformed token response returns Bad Gateway
    Given I generate a unique resource name from "oauth2-malformed" and store it as "apiName"
    And I generate a unique API version from "oauth2-malformed" and store it as "apiVersion"
    And I generate a unique API context from "/oauth2-malformed" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName}                    |
      | spec.displayName       | ${CTX:apiName}                    |
      | spec.version           | ${CTX:apiVersion}                 |
      | spec.context           | ${CTX:apiContext}/$version        |
      | spec.upstream.main.url | http://testbench:3000             |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"GET","path":"/data","policies":[{"name":"oauth2-generator","version":"v0","params":{"tokenEndpoint":"${CTX:oauthTokenEndpoint}","clientId":"malformed-client","clientSecret":"any-secret"}}]}] |
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200
    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/data"
    Then the response status code should be 502
    When I delete the API "${CTX:apiName}"
    Then the response should be successful
