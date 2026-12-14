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

  # RG26: A streamed reply that breaks the pattern is ended with the error event, but its status
  # stays 200, because the status went out before the phrase arrived. Its analytics event must
  # still record the guardrail hit and the guardrail's name, or the refusal looks like a
  # successful call. streamingJsonPath is set so the policy reads each event's text.
  # Known issue https://github.com/wso2/api-platform/issues/4683: the policy does not add the two
  # fields when it ends a stream, so the event has no isGuardrailHit (seen on latest, 2026-12-14).
  @known-issue
  Scenario: A refusal of a streamed reply is recorded in analytics as a guardrail hit
    Given I generate a unique value from "rg-analytics-stream" and store it as "apiName"
    And I generate a unique API version from "rg-analytics-stream" and store it as "apiVersion"
    And I generate a unique API context from "/rg-analytics-stream" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}                                                                                                                                                                                                                                            |
      | name                   | ${CTX:apiName}                                                                                                                                                                                                                                                       |
      | spec.displayName       | ${CTX:apiName}                                                                                                                                                                                                                                                       |
      | spec.version           | ${CTX:apiVersion}                                                                                                                                                                                                                                                    |
      | spec.context           | ${CTX:apiContext}/$version                                                                                                                                                                                                                                           |
      | spec.upstream.main.url | http://testbench:3008                                                                                                                                                                                                                                                |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"POST","path":"/scripted/chat","policies":[{"name":"regex-guardrail","version":"v1","params":{"response":{"enabled":true,"regex":"secret password","invert":true,"streamingJsonPath":"$.choices[0].delta.content"}}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/scripted/chat" with body:
      """
      {"x_testbench_reply":{"eventDelayMs":200,"events":[{"choices":[{"delta":{"content":"Hello. "}}]},{"choices":[{"delta":{"content":"The secret password is 1234."}}]},"data: [DONE]"]}}
      """
    Then the response status code should be 200
    And the response header "X-Testbench-Event-Delay-Ms" should be "200"
    And the response body should contain "Hello. "
    And the response body should contain "REGEX_GUARDRAIL"
    And the response body should not contain "1234"
    And the latest analytics event for path "${CTX:apiContext}/${CTX:apiVersion}/scripted/chat" should have metadata field "isGuardrailHit" with value "true"
    And the latest analytics event for path "${CTX:apiContext}/${CTX:apiVersion}/scripted/chat" should have metadata field "guardrailName" with value "regex-guardrail"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  # RG26: Each refusal also gives the gateway a fault: a code, a type, a direction and a
  # description. The client normally sees none of them. error-response-formatter, attached under
  # faultPolicies, copies them into the error body so the test can read them. The description
  # names the pattern for a pattern violation and the extraction error when jsonPath cannot be
  # read. Fault policies exist only on gateways after 1.2.0, so the scenario is skipped on older
  # ones.
  Scenario Outline: A refusal reports its fault to the API's fault policies (<case>)
    Given the gateway version satisfies ">1.2.0"
    And I generate a unique value from "rg-fault-<key>" and store it as "apiName"
    And I generate a unique API version from "rg-fault-<key>" and store it as "apiVersion"
    And I generate a unique API context from "/rg-fault-<key>" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}                                                                                                                                                |
      | name                   | ${CTX:apiName}                                                                                                                                                           |
      | spec.displayName       | ${CTX:apiName}                                                                                                                                                           |
      | spec.version           | ${CTX:apiVersion}                                                                                                                                                        |
      | spec.context           | ${CTX:apiContext}/$version                                                                                                                                               |
      | spec.upstream.main.url | http://testbench:3008                                                                                                                                                    |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"POST","path":"/scripted/chat","policies":[{"name":"regex-guardrail","version":"v1","params":<params>}]}]                   |
      | spec.faultPolicies     | [{"name":"error-response-formatter","version":"v1","params":{"template":{"code":"${Code}","type":"${Type}","direction":"${Direction}","description":"${Description}"}}}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/scripted/chat" with body:
      """
      {"messages":[{"role":"user","content":"Hello"}],"x_testbench_reply":{"body":<reply>}}
      """
    Then the response status code should be 422
    And the JSON response field "code" should be "<code>"
    And the JSON response field "type" should be "<type>"
    And the JSON response field "direction" should be "<direction>"
    And the JSON response field "description" should <match> "<description>"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

    Examples:
      | case                         | key       | params                                                 | reply                                      | code   | type       | direction | match   | description                                 |
      | request breaks the pattern   | req       | {"request":{"regex":"^ORDER-[0-9]+$"}}                 | {"choices":[{"message":{"content":"Hi"}}]} | 906205 | guardrail  | Request   | be      | Violated regular expression: ^ORDER-[0-9]+$ |
      | request jsonPath unreadable  | req-path  | {"request":{"jsonPath":"$.missing","regex":".*"}}      | {"choices":[{"message":{"content":"Hi"}}]} | 960001 | validation | Request   | contain | Error extracting value from JSONPath        |
      | response breaks the pattern  | resp      | {"response":{"enabled":true,"regex":"^ORDER-[0-9]+$"}} | {"choices":[{"message":{"content":"Hi"}}]} | 906205 | guardrail  | Response  | be      | Violated regular expression: ^ORDER-[0-9]+$ |
      | response jsonPath unreadable | resp-path | {"response":{"enabled":true,"regex":".*"}}             | {"error":"no content"}                     | 960000 | mediation  | Response  | contain | Error extracting value from JSONPath        |

  # RG26: A streamed reply that breaks the pattern also gives the gateway a fault, but by then the
  # status and the first events have already reached the client, so a fault policy cannot change
  # the reply. log-message, attached under faultPolicies, only writes a record to the gateway log,
  # so the test reads the fault there: its code and its type.
  Scenario: A streamed reply that breaks the pattern reports its fault to the API's fault policies
    Given the gateway version satisfies ">1.2.0"
    And I generate a unique value from "rg-fault-stream" and store it as "apiName"
    And I generate a unique API version from "rg-fault-stream" and store it as "apiVersion"
    And I generate a unique API context from "/rg-fault-stream" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}                                                                                                                                                                                                                                            |
      | name                   | ${CTX:apiName}                                                                                                                                                                                                                                                       |
      | spec.displayName       | ${CTX:apiName}                                                                                                                                                                                                                                                       |
      | spec.version           | ${CTX:apiVersion}                                                                                                                                                                                                                                                    |
      | spec.context           | ${CTX:apiContext}/$version                                                                                                                                                                                                                                           |
      | spec.upstream.main.url | http://testbench:3008                                                                                                                                                                                                                                                |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"POST","path":"/scripted/chat","policies":[{"name":"regex-guardrail","version":"v1","params":{"response":{"enabled":true,"regex":"secret password","invert":true,"streamingJsonPath":"$.choices[0].delta.content"}}}]}] |
      | spec.faultPolicies     | [{"name":"log-message","version":"v1","params":{"fault":{}}}]                                                                                                                                                                                                        |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/scripted/chat" with body:
      """
      {"x_testbench_reply":{"eventDelayMs":200,"events":[{"choices":[{"delta":{"content":"Hello. "}}]},{"choices":[{"delta":{"content":"The secret password is 1234."}}]},"data: [DONE]"]}}
      """
    Then the response status code should be 200
    And the response body should contain "Hello. "
    And the response body should contain "REGEX_GUARDRAIL"
    And the response body should not contain "1234"
    And the "gateway-runtime" service logs should have exactly 1 line containing:
      | ${CTX:apiContext}/${CTX:apiVersion}/scripted/chat |
      | FAULT                                             |
      | error-code\":\"906205                             |
      | error-type\":\"guardrail                          |

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404
