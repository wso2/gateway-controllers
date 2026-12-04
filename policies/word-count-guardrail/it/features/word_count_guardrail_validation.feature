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

@word-count-guardrail
Feature: Word count guardrail configuration
  As an API developer
  I want an unusable word count configuration rejected or failed safely
  So that clients only exchange content of the word count the API allows

  # The upstream is the testbench capture service (${CTX:captureUpstream}/<API name>). It answers
  # 200 with a reflection of the request, and its /test/captured query answers 204 for a path that
  # never received a request. Each API also has GET /ready without the policy, polled until the API
  # is deployed.

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"
    And I resolve the "capture" service URL at "" and store it as "captureUpstream"

  # WCG02, WCG03, WCG04, WCG05: The gateway checks the parameters against the policy schema when the
  # API is created. A configuration with neither request nor response, an enabled flow without both
  # min and max, a negative min, a max below 1, or a value of the wrong type fails with 400 and no
  # API is created.
  Scenario Outline: Reject an invalid word count configuration (<case>)
    Given I generate a unique value from "wcg-invalid-<key>" and store it as "apiName"
    And I generate a unique API version from "wcg-invalid-<key>" and store it as "apiVersion"
    And I generate a unique API context from "/wcg-invalid-<key>" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}             |
      | name                   | ${CTX:apiName}                        |
      | spec.displayName       | ${CTX:apiName}                        |
      | spec.version           | ${CTX:apiVersion}                     |
      | spec.context           | ${CTX:apiContext}/$version            |
      | spec.upstream.main.url | ${CTX:captureUpstream}/${CTX:apiName} |
      | spec.operations        | [{"method":"GET","path":"/ready"},{"method":"POST","path":"/chat","policies":[{"name":"word-count-guardrail","version":"v1","params":<params>}]}] |
    Then the response status code should be 400
    And the response body should contain "<detail>"

    When I get the API "${CTX:apiName}"
    Then the response status should be 404

    Examples:
      | case                          | key               | params                                                                    | detail                                          |
      | no flow configured            | no-flow           | {}                                                                        | request is required                             |
      | request without a range       | req-no-range      | {"request":{"enabled":true}}                                              | Must validate at least one schema (anyOf)       |
      | request with only min         | req-only-min      | {"request":{"min":1}}                                                     | Must validate at least one schema (anyOf)       |
      | response enabled without max  | resp-no-max       | {"response":{"enabled":true,"min":1}}                                     | Must validate at least one schema (anyOf)       |
      | negative min                  | neg-min           | {"request":{"min":-1,"max":5}}                                            | Must be greater than or equal to 0              |
      | zero max                      | zero-max          | {"request":{"min":0,"max":0}}                                             | Must be greater than or equal to 1              |
      | negative response max         | neg-max           | {"response":{"enabled":true,"min":0,"max":-3}}                            | Must be greater than or equal to 1              |
      | min as a word                 | min-word          | {"request":{"min":"five","max":10}}                                       | Invalid type. Expected: integer, given: string  |
      | max with a fraction           | max-fraction      | {"request":{"min":1,"max":2.5}}                                           | Invalid type. Expected: integer, given: number  |
      | enabled as a word             | enabled-word      | {"request":{"enabled":"yes","min":1,"max":5}}                             | Invalid type. Expected: boolean, given: string  |
      | invert as a number            | invert-number     | {"request":{"min":1,"max":5,"invert":1}}                                  | Invalid type. Expected: boolean, given: integer |
      | showAssessment as a word      | assess-word       | {"request":{"min":1,"max":5,"showAssessment":"sometimes"}}                | Invalid type. Expected: boolean, given: string  |
      | jsonPath as an object         | jsonpath-object   | {"request":{"min":1,"max":5,"jsonPath":{"path":"$.a"}}}                   | Invalid type. Expected: string, given: object   |
      | streamingJsonPath as an array | stream-path-array | {"response":{"enabled":true,"min":1,"max":5,"streamingJsonPath":["$.a"]}} | Invalid type. Expected: string, given: array    |
      | request not an object         | req-string        | {"request":"max 5"}                                                       | Invalid type. Expected: object, given: string   |
      | unknown field                 | unknown           | {"request":{"min":1,"max":5,"limit":3}}                                   | Additional property limit is not allowed        |

  # WCG04: min greater than max must be rejected when the API is created, like every other invalid
  # range: 400 and no API. Known issue: the schema compares no two fields, so the gateway deploys
  # the API, and the policy refuses the configuration only when the runtime builds it; every request
  # to the operation then gets 500. The validation runner skips @known-issue.
  # Known issue: https://github.com/wso2/api-platform/issues/4496
  @known-issue
  Scenario Outline: Reject a min greater than max (<flow>)
    Given I generate a unique value from "wcg-min-gt-max-<flow>" and store it as "apiName"
    And I generate a unique API version from "wcg-min-gt-max-<flow>" and store it as "apiVersion"
    And I generate a unique API context from "/wcg-min-gt-max-<flow>" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}             |
      | name                   | ${CTX:apiName}                        |
      | spec.displayName       | ${CTX:apiName}                        |
      | spec.version           | ${CTX:apiVersion}                     |
      | spec.context           | ${CTX:apiContext}/$version            |
      | spec.upstream.main.url | ${CTX:captureUpstream}/${CTX:apiName} |
      | spec.operations        | [{"method":"GET","path":"/ready"},{"method":"POST","path":"/chat","policies":[{"name":"word-count-guardrail","version":"v1","params":<params>}]}] |
    Then the response status code should be 400
    And the response body should contain "<field>"

    When I get the API "${CTX:apiName}"
    Then the response status should be 404

    Examples:
      | flow     | params                                        | field           |
      | request  | {"request":{"min":5,"max":2,"jsonPath":""}}   | params.request  |
      | response | {"response":{"enabled":true,"min":5,"max":2}} | params.response |
