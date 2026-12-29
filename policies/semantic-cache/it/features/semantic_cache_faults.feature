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

@semantic-cache-faults
Feature: Semantic cache fault reporting
  As an API operator
  I want an unreadable request reported with its fault code and type
  So that I can tell it apart from an upstream error

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"

  # SC14: Gateways newer than 1.2.0 hand a fault to the API's fault policies and record it in
  # analytics, under the API's context. The formatter's canonical preset puts the fault's code and
  # type in the body.
  Scenario: An unreadable request text is reported as a validation fault
    Given the gateway version satisfies ">1.2.0"
    And I generate a unique value from "sc-fault" and store it as "apiName"
    And I generate a unique API version from "sc-fault" and store it as "apiVersion"
    And I generate a unique API context from "/sc-fault" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3002      |
      | spec.operations        | [{"method":"POST","path":"/chat","policies":[{"name":"semantic-cache","version":"v1","params":{"similarityThreshold":0.9,"cacheUnauthenticated":true,"jsonPath":"$.messages[-1].content"}}]},{"method":"GET","path":"/health"}] |
      | spec.faultPolicies     | [{"name":"error-response-formatter","version":"v1","params":{"preset":"canonical"}}] |
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I wait for the analytics collector to settle
    And I reset the analytics collector
    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"model":"m"}
      """
    Then the response status code should be 400
    And the JSON response field "code" should be "960001"
    And the JSON response field "type" should be "validation"
    And the latest analytics event for path "${CTX:apiContext}/${CTX:apiVersion}" should have metadata field "error.wso2ErrorCode" with value "960001"
    And the latest analytics event for path "${CTX:apiContext}/${CTX:apiVersion}" should have metadata field "error.type" with value "validation"
    And the latest analytics event for path "${CTX:apiContext}/${CTX:apiVersion}" should have metadata field "error.policy" with value "semantic-cache"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404
