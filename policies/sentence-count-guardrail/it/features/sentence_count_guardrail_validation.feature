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

@sentence-count-guardrail
Feature: Sentence count guardrail configuration
  As an API developer
  I want an unusable sentence count configuration rejected when the API is created
  So that no API is deployed with a guardrail that cannot work

  # The gateway checks the policy's parameters against its schema when the API is created. A
  # rejected configuration gets 400 with a list of validation errors, each naming the parameter
  # path, and no API is created. The upstream is the testbench capture service
  # (${CTX:captureUpstream}/<API name>); it is never called here. A valid configuration with the
  # same template and upstream deploys in the errors file (SCG21), which shows that the 404 after a
  # rejection comes from the rejection and not from the template.

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"
    And I resolve the "capture" service URL at "" and store it as "captureUpstream"

  # SCG02, SCG03, SCG04, SCG05: A configuration with neither request nor response, an enabled flow
  # without both min and max, a negative min, a max below 1, a value of the wrong type, or an
  # unknown parameter is rejected with 400, an error for the parameter at fault, and no API.
  Scenario Outline: Reject an invalid sentence count configuration (<case>)
    Given I generate a unique value from "scg-invalid-<key>" and store it as "apiName"
    And I generate a unique API version from "scg-invalid-<key>" and store it as "apiVersion"
    And I generate a unique API context from "/scg-invalid-<key>" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}             |
      | name                   | ${CTX:apiName}                        |
      | spec.displayName       | ${CTX:apiName}                        |
      | spec.version           | ${CTX:apiVersion}                     |
      | spec.context           | ${CTX:apiContext}/$version            |
      | spec.upstream.main.url | ${CTX:captureUpstream}/${CTX:apiName} |
      | spec.operations        | [{"method":"GET","path":"/ready"},{"method":"POST","path":"/chat","policies":[{"name":"sentence-count-guardrail","version":"v1","params":<params>}]}] |
    Then the response status code should be 400
    And the response should list a validation error for field "spec.operations[1].policies[0].params<field>" with message "<message>"

    When I get the API "${CTX:apiName}"
    Then the response status code should be 404

    Examples:
      | case                          | key               | params                                                                    | field                       | message                                         |
      | no flow configured            | no-flow           | {}                                                                        |                             | request is required                             |
      | empty flow objects            | empty-flows       | {"request":{},"response":{}}                                              | .request                    | Must validate at least one schema (anyOf)       |
      | request with only min         | req-only-min      | {"request":{"min":1}}                                                     | .request                    | Must validate at least one schema (anyOf)       |
      | request with only max         | req-only-max      | {"request":{"max":3}}                                                     | .request                    | Must validate at least one schema (anyOf)       |
      | response enabled without max  | resp-no-max       | {"response":{"enabled":true,"min":1}}                                     | .response                   | Must validate at least one schema (anyOf)       |
      | negative min                  | neg-min           | {"request":{"min":-1,"max":5}}                                            | .request.min                | Must be greater than or equal to 0              |
      | zero max                      | zero-max          | {"request":{"min":0,"max":0}}                                             | .request.max                | Must be greater than or equal to 1              |
      | negative response max         | neg-max           | {"response":{"enabled":true,"min":0,"max":-3}}                            | .response.max               | Must be greater than or equal to 1              |
      | min as a word                 | min-word          | {"request":{"min":"five","max":10}}                                       | .request.min                | Invalid type. Expected: integer, given: string  |
      | max with a fraction           | max-fraction      | {"request":{"min":1,"max":2.5}}                                           | .request.max                | Invalid type. Expected: integer, given: number  |
      | enabled as a word             | enabled-word      | {"request":{"enabled":"yes","min":1,"max":5}}                             | .request.enabled            | Invalid type. Expected: boolean, given: string  |
      | invert as a number            | invert-number     | {"request":{"min":1,"max":5,"invert":1}}                                  | .request.invert             | Invalid type. Expected: boolean, given: integer |
      | showAssessment as a word      | assess-word       | {"request":{"min":1,"max":5,"showAssessment":"sometimes"}}                | .request.showAssessment     | Invalid type. Expected: boolean, given: string  |
      | jsonPath as an object         | jsonpath-object   | {"request":{"min":1,"max":5,"jsonPath":{"path":"$.a"}}}                   | .request.jsonPath           | Invalid type. Expected: string, given: object   |
      | streamingJsonPath as an array | stream-path-array | {"response":{"enabled":true,"min":1,"max":5,"streamingJsonPath":["$.a"]}} | .response.streamingJsonPath | Invalid type. Expected: string, given: array    |
      | request not an object         | req-string        | {"request":"max 5"}                                                       | .request                    | Invalid type. Expected: object, given: string   |
      | unknown field                 | unknown           | {"request":{"min":1,"max":5,"limit":3}}                                   | .request                    | Additional property limit is not allowed        |

  # SCG04: A min greater than max is an invalid range like the others, so it is rejected when the
  # API is created: 400, an error for the flow at fault, and no API. Known issue: the policy
  # definition checks min and max one at a time and never compares them, so the API is created
  # (201); only the policy's own code refuses the range, after the API is deployed. The validation
  # runner skips @known-issue.
  # Known issue: https://github.com/wso2/api-platform/issues/4624
  @known-issue
  Scenario Outline: Reject a min greater than max (<case>)
    Given I generate a unique value from "scg-min-gt-max-<key>" and store it as "apiName"
    And I generate a unique API version from "scg-min-gt-max-<key>" and store it as "apiVersion"
    And I generate a unique API context from "/scg-min-gt-max-<key>" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}             |
      | name                   | ${CTX:apiName}                        |
      | spec.displayName       | ${CTX:apiName}                        |
      | spec.version           | ${CTX:apiVersion}                     |
      | spec.context           | ${CTX:apiContext}/$version            |
      | spec.upstream.main.url | ${CTX:captureUpstream}/${CTX:apiName} |
      | spec.operations        | [{"method":"GET","path":"/ready"},{"method":"POST","path":"/chat","policies":[{"name":"sentence-count-guardrail","version":"v1","params":<params>}]}] |
    Then the response status code should be 400
    And the response should list a validation error for field "spec.operations[1].policies[0].params<field>"

    When I get the API "${CTX:apiName}"
    Then the response status code should be 404

    Examples:
      | case     | key  | params                                        | field     |
      | request  | req  | {"request":{"min":5,"max":2,"jsonPath":""}}   | .request  |
      | response | resp | {"response":{"enabled":true,"min":5,"max":2}} | .response |
