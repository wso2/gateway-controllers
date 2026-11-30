# --------------------------------------------------------------------
# Copyright (c) 2026, WSO2 LLC. (https://www.wso2.com).
#
# WSO2 LLC. licenses this file to you under the Apache License,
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

@mistral-moderation
Feature: Mistral moderation policy configuration validation
  As an API developer
  I want invalid Mistral moderation configurations to be rejected
  So that a misconfigured guardrail is never deployed

  # Configurations the policy schema rejects when the API is created (400).

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"

  Scenario: Configure neither request nor response
    Given I generate a unique value from "mm-no-side" and store it as "apiName"
    And I generate a unique API version from "mm-no-side" and store it as "apiVersion"
    And I generate a unique API context from "/mm-no-side" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3002      |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"POST","path":"/chat","policies":[{"name":"mistral-moderation","version":"v0","params":{}}]}] |
    Then the response status code should be 400
    And the response should be valid JSON
    And the JSON response field "status" should be "error"
    And the response body should contain "Configuration validation failed"
    And the response body should contain "Must validate at least one schema (anyOf)"

  Scenario Outline: Configure an invalid moderation setting (<case>)
    Given I generate a unique value from "mm-invalid-setting" and store it as "apiName"
    And I generate a unique API version from "mm-invalid-setting" and store it as "apiVersion"
    And I generate a unique API context from "/mm-invalid-setting" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3002      |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"POST","path":"/chat","policies":[{"name":"mistral-moderation","version":"v0","params":<params>}]}] |
    Then the response status code should be 400
    And the response should be valid JSON
    And the JSON response field "status" should be "error"
    And the response body should contain "Configuration validation failed"
    And the response body should contain "<message>"

    Examples:
      | case                              | params                                                                     | message                                                           |
      | threshold above 1                 | {"request":{"categoryThresholds":{"sexual":1.5}}}                          | Must be less than or equal to 1                                   |
      | threshold below -1                | {"response":{"categoryThresholds":{"pii":-2}}}                             | Must be greater than or equal to -1                               |
      | threshold as a word               | {"request":{"categoryThresholds":{"selfharm":"high"}}}                     | Invalid type. Expected: number, given: string                     |
      | unknown category                  | {"request":{"categoryThresholds":{"hate":0.5}}}                            | Additional property hate is not allowed                           |
      | mistral-moderation-2411 category  | {"response":{"categoryThresholds":{"dangerous_and_criminal_content":0.5}}} | Additional property dangerous_and_criminal_content is not allowed |
      | misspelt phase setting            | {"request":{"jsonpath":"$.message"}}                                       | Additional property jsonpath is not allowed                       |
      | request as a string               | {"request":"enabled"}                                                      | Invalid type. Expected: object, given: string                     |
      | timeout as a number               | {"request":{"timeout":5}}                                                  | Invalid type. Expected: string, given: integer                    |
      | passthroughOnError as a string    | {"request":{"passthroughOnError":"yes"}}                                   | Invalid type. Expected: boolean, given: string                    |
      | unknown moderation mode           | {"request":{"moderationMode":"chat"}}                                      | must be one of the following                                      |
      | empty messagesPath                | {"response":{"moderationMode":"conversation","messagesPath":""}}           | String length must be greater than or equal to 1                  |
      | timeout without a unit            | {"request":{"timeout":"5"}}                                                | Does not match pattern                                            |
      | timeout over 30 seconds           | {"request":{"timeout":"60s"}}                                              | Does not match pattern                                            |
      | blank messagesPath                | {"response":{"moderationMode":"conversation","messagesPath":" "}}          | Does not match pattern                                            |
      | blank streamingJsonPath           | {"response":{"streamingJsonPath":" "}}                                     | Does not match pattern                                            |
      | maxMessages zero                  | {"request":{"moderationMode":"conversation","maxMessages":0}}              | Must be greater than or equal to 1                                |
