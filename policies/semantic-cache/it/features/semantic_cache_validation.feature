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

@semantic-cache-validation
Feature: Semantic cache parameter validation
  As an API developer
  I want an invalid cache configuration rejected when I deploy it
  So that I find the mistake before callers do

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"

  # SC22: The controller checks the API's parameters before deploying it, so a rejected API has no
  # route.
  Scenario Outline: The controller rejects an API with <case>
    Given I generate a unique value from "sc-invalid" and store it as "apiName"
    And I generate a unique API version from "sc-invalid" and store it as "apiVersion"
    And I generate a unique API context from "/sc-invalid" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3002      |
      | spec.operations        | [{"method":"POST","path":"/chat","policies":[{"name":"semantic-cache","version":"v1","params":{<params>}}]}] |
    Then the response status code should be 400
    And the JSON response field "status" should be "error"
    And the response body should contain "Configuration validation failed"
    And the response body should contain "<field>"

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" until status 404
    Then the response status code should be 404

    Examples:
      | case                                      | params                       | field               |
      | a similarityThreshold above 1             | "similarityThreshold":1.5    | similarityThreshold |
      | a similarityThreshold below 0             | "similarityThreshold":-0.1   | similarityThreshold |
      | a similarityThreshold that isn't a number | "similarityThreshold":"high" | similarityThreshold |
      | no similarityThreshold                    | "jsonPath":"$.prompt"        | similarityThreshold |

  # SC22: On gateway 1.1.0 the shared steps leave cacheUnauthenticated out of the request.
  Scenario: The controller rejects a cacheUnauthenticated that isn't a boolean
    Given the gateway version satisfies ">=1.2.0"
    And I generate a unique value from "sc-invalid-anon" and store it as "apiName"
    And I generate a unique API version from "sc-invalid-anon" and store it as "apiVersion"
    And I generate a unique API context from "/sc-invalid-anon" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3002      |
      | spec.operations        | [{"method":"POST","path":"/chat","policies":[{"name":"semantic-cache","version":"v1","params":{"similarityThreshold":0.9,"cacheUnauthenticated":"sometimes"}}]}] |
    Then the response status code should be 400
    And the JSON response field "status" should be "error"
    And the response body should contain "Configuration validation failed"
    And the response body should contain "cacheUnauthenticated"

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" until status 404
    Then the response status code should be 404

  # SC33: The settings the policy definition itself describes.
  Scenario Outline: The controller rejects a jevCacheCheck with <case>
    Given I generate a unique value from "sc-invalid-jev" and store it as "apiName"
    And I generate a unique API version from "sc-invalid-jev" and store it as "apiVersion"
    And I generate a unique API context from "/sc-invalid-jev" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3002      |
      | spec.operations        | [{"method":"POST","path":"/chat","policies":[{"name":"semantic-cache","version":"v1","params":{"similarityThreshold":0.9,"jevCacheCheck":{<check>}}}]}] |
    Then the response status code should be 400
    And the JSON response field "status" should be "error"
    And the response body should contain "Configuration validation failed"
    And the response body should contain "<field>"

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" until status 404
    Then the response status code should be 404

    Examples:
      | case                            | check                                                                                             | field        |
      | a timeout that isn't a duration | "enabled":true,"timeout":"soon"                                                                   | timeout      |
      | an unknown question type        | "enabled":true,"questions":[{"key":"k","type":"choice","instructions":"Is it?","threshold":0.5}]  | type         |
      | empty instructions              | "enabled":true,"questions":[{"key":"k","type":"noul","instructions":"","threshold":0.5}]          | instructions |
      | an empty key                    | "enabled":true,"questions":[{"key":"","type":"noul","instructions":"Is it?","threshold":0.5}]     | key          |
      | a threshold that isn't a number | "enabled":true,"questions":[{"key":"k","type":"noul","instructions":"Is it?","threshold":"high"}] | threshold    |
      | no enabled                      | "timeout":"5s"                                                                                    | enabled      |
      | an unknown field                | "enabled":true,"retries":3                                                                        | retries      |
