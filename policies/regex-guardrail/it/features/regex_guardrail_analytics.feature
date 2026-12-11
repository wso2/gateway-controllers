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

@regex-guardrail
Feature: Regex guardrail analytics
  As an API developer
  I want every guardrail refusal recorded in analytics
  So that I can see how often, and by which guardrail, calls are refused

  # For every call, the test gateway sends an analytics event to the testbench's analytics
  # collector. When the guardrail refuses a call it adds two metadata fields to that event:
  # isGuardrailHit "true" and guardrailName "regex-guardrail". The gateway records a request the
  # policy refuses under the API's context, without the operation path, and a refused response
  # under the full path.
  #
  # The upstream is the testbench LLM mock (http://testbench:3008). Under /scripted/ it replies
  # with whatever the request puts in its x_testbench_reply field. Each API also gets a GET /health
  # route without the policy, polled until the API is deployed.

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"

  # RG26: Each example triggers one kind of refusal: a prompt that breaks the request pattern, a
  # request with nothing at the configured jsonPath, or a reply that breaks the response pattern.
  # Each gets 422, and its analytics event records the guardrail hit and the guardrail's name.
  Scenario Outline: A refusal is recorded in analytics as a guardrail hit (<case>)
    Given I generate a unique value from "rg-analytics-<key>" and store it as "apiName"
    And I generate a unique API version from "rg-analytics-<key>" and store it as "apiVersion"
    And I generate a unique API context from "/rg-analytics-<key>" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}                                                                                                                              |
      | name                   | ${CTX:apiName}                                                                                                                                         |
      | spec.displayName       | ${CTX:apiName}                                                                                                                                         |
      | spec.version           | ${CTX:apiVersion}                                                                                                                                      |
      | spec.context           | ${CTX:apiContext}/$version                                                                                                                             |
      | spec.upstream.main.url | http://testbench:3008                                                                                                                                  |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"POST","path":"/scripted/chat","policies":[{"name":"regex-guardrail","version":"v1","params":<params>}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/scripted/chat" with body:
      """
      {"messages":[{"role":"user","content":"Hello"}],"x_testbench_reply":{"body":{"choices":[{"message":{"content":"Hi"}}]}}}
      """
    Then the response status code should be 422
    And the JSON response field "type" should be "REGEX_GUARDRAIL"
    And the JSON response field "message.direction" should be "<direction>"
    And the JSON response field "message.actionReason" should be "<reason>"
    And the latest analytics event for path "${CTX:apiContext}/${CTX:apiVersion}<eventPath>" should have metadata field "isGuardrailHit" with value "true"
    And the latest analytics event for path "${CTX:apiContext}/${CTX:apiVersion}<eventPath>" should have metadata field "guardrailName" with value "regex-guardrail"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

    Examples:
      | case                        | key      | params                                                 | direction | reason                                    | eventPath      |
      | request breaks the pattern  | req      | {"request":{"regex":"^ORDER-[0-9]+$"}}                 | REQUEST   | Violation of regular expression detected. |                |
      | request jsonPath unreadable | req-path | {"request":{"jsonPath":"$.missing","regex":".*"}}      | REQUEST   | Error extracting value from JSONPath      |                |
      | response breaks the pattern | resp     | {"response":{"enabled":true,"regex":"^ORDER-[0-9]+$"}} | RESPONSE  | Violation of regular expression detected. | /scripted/chat |
