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
Feature: Regex guardrail errors
  As an API developer
  I want content the guardrail cannot read to be refused, with as much detail as I choose
  So that unreadable content never slips past the check

  # When the text at jsonPath cannot be read, the policy does not guess: it refuses the request or
  # replaces the response with 422, and message.actionReason is "Error extracting value from
  # JSONPath". With showAssessment: true the error body also has message.assessments, which
  # explains the refusal; without it there is no such field.
  #
  # Request-side scenarios use the testbench backend (http://testbench:3000), which replies with
  # the request it received, so a reply with a "method" field came from the backend. Response-side
  # scenarios use the testbench LLM mock (http://testbench:3008): under /scripted/ it answers with
  # exactly what the request scripts in its x_testbench_reply field, and under /openai-keyed/v1 it
  # answers 401 with an OpenAI error body when the API key is wrong. Each API also gets a GET
  # /health route without the policy, polled until the API is deployed.

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"

  # RG15: Each example points jsonPath at text the body cannot give: a missing field, an index
  # past the end, a value that is not a string or a number (a list of content parts, an object, a
  # boolean), a [*] wildcard (which the policy does not support), a body that is not JSON, or a
  # JSON array at the top. Every one is refused with 422 and the extraction error. The last two set
  # invert: true, under which a value read as empty text would pass, and they are refused too. The
  # reply has no "method" field, so the backend never received the request.
  Scenario Outline: A request whose jsonPath cannot be read is refused (<case>)
    Given I generate a unique value from "rg-extract-<key>" and store it as "apiName"
    And I generate a unique API version from "rg-extract-<key>" and store it as "apiVersion"
    And I generate a unique API context from "/rg-extract-<key>" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}                                                                                                                                                                                  |
      | name                   | ${CTX:apiName}                                                                                                                                                                                             |
      | spec.displayName       | ${CTX:apiName}                                                                                                                                                                                             |
      | spec.version           | ${CTX:apiVersion}                                                                                                                                                                                          |
      | spec.context           | ${CTX:apiContext}/$version                                                                                                                                                                                 |
      | spec.upstream.main.url | http://testbench:3000                                                                                                                                                                                      |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"POST","path":"/chat","policies":[{"name":"regex-guardrail","version":"v1","params":{"request":{"jsonPath":"<path>","regex":"<regex>","invert":<invert>}}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      <body>
      """
    Then the response status code should be 422
    And the response header "Content-Type" should be "application/json"
    And the JSON response field "type" should be "REGEX_GUARDRAIL"
    And the JSON response field "message.action" should be "GUARDRAIL_INTERVENED"
    And the JSON response field "message.direction" should be "REQUEST"
    And the JSON response field "message.actionReason" should be "Error extracting value from JSONPath"
    And the JSON response field "method" should not exist

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

    Examples:
      | case                       | key        | path                   | regex  | invert | body                                                                      |
      | missing field              | missing    | $.nonexistent.field    | .*     | false  | {"message":"This field exists but not the one we want"}                   |
      | index out of range         | index      | $.messages[5].content  | .*     | false  | {"messages":[{"role":"user","content":"Hello"}]}                          |
      | content is a list of parts | parts      | $.messages[-1].content | .*     | false  | {"messages":[{"role":"user","content":[{"type":"text","text":"Hello"}]}]} |
      | value is an object         | object     | $.data                 | .*     | false  | {"data":{"text":"Hello"}}                                                 |
      | value is a boolean         | boolean    | $.flag                 | .*     | false  | {"flag":true}                                                             |
      | wildcard path              | wildcard   | $.messages[*].content  | .*     | false  | {"messages":[{"role":"user","content":"Hello"}]}                          |
      | body is not JSON           | not-json   | $.messages[-1].content | .*     | false  | Hello there                                                               |
      | body is a JSON array       | array      | $.messages[-1].content | .*     | false  | [{"role":"user","content":"Hello"}]                                       |
      | missing field, inverted    | missing-in | $.nonexistent.field    | banned | true   | {"message":"Hello"}                                                       |
      | not JSON, inverted         | text-in    | $.messages[-1].content | banned | true   | Hello there                                                               |

  # RG17: The response check is enabled with the default jsonPath, $.choices[0].message.content,
  # and the pattern "Hello". On each operation a reply whose content matches is passed through,
  # which shows the route and the upstream replies work: the keyed mock answers a valid key with
  # "Hello! How can I assist you today?", and the scripted mock sends the reply the request asks
  # for. A reply without the field (the keyed mock's 401 error body for a wrong key, or an error
  # object sent with 200) and a reply that is not JSON are each replaced with 422 and the
  # extraction error, with message.direction RESPONSE: the upstream was called, but its reply never
  # reaches the client. The X-Testbench-Scripted header shows the scripted reply was the one
  # replaced, and not a 400 the mock sends for a malformed script.
  Scenario: A response whose jsonPath cannot be read is replaced with an error
    Given I generate a unique value from "rg-extract-resp" and store it as "apiName"
    And I generate a unique API version from "rg-extract-resp" and store it as "apiVersion"
    And I generate a unique API context from "/rg-extract-resp" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}                                                                                                                                                                                                                                                                                                                                              |
      | name                   | ${CTX:apiName}                                                                                                                                                                                                                                                                                                                                                         |
      | spec.displayName       | ${CTX:apiName}                                                                                                                                                                                                                                                                                                                                                         |
      | spec.version           | ${CTX:apiVersion}                                                                                                                                                                                                                                                                                                                                                      |
      | spec.context           | ${CTX:apiContext}/$version                                                                                                                                                                                                                                                                                                                                             |
      | spec.upstream.main.url | http://testbench:3008                                                                                                                                                                                                                                                                                                                                                  |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"POST","path":"/scripted/chat","policies":[{"name":"regex-guardrail","version":"v1","params":{"response":{"enabled":true,"regex":"Hello"}}}]},{"method":"POST","path":"/openai-keyed/v1/chat/completions","policies":[{"name":"regex-guardrail","version":"v1","params":{"response":{"enabled":true,"regex":"Hello"}}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/scripted/chat" with body:
      """
      {"x_testbench_reply":{"body":{"choices":[{"message":{"content":"Hello there"}}]}}}
      """
    Then the response status code should be 200
    And the JSON response field "choices[0].message.content" should be "Hello there"

    When I set header "Authorization" to "Bearer sk-testbench-valid-key"
    And I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/openai-keyed/v1/chat/completions" with body:
      """
      {"model":"gpt-4o","messages":[{"role":"user","content":"Hello"}]}
      """
    Then the response status code should be 200
    And the JSON response field "choices[0].message.content" should be "Hello! How can I assist you today?"

    When I set header "Authorization" to "Bearer sk-wrong-key"
    And I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/openai-keyed/v1/chat/completions" with body:
      """
      {"model":"gpt-4o","messages":[{"role":"user","content":"Hello"}]}
      """
    Then the response status code should be 422
    And the response header "Content-Type" should be "application/json"
    And the JSON response field "type" should be "REGEX_GUARDRAIL"
    And the JSON response field "message.direction" should be "RESPONSE"
    And the JSON response field "message.actionReason" should be "Error extracting value from JSONPath"
    And the JSON response field "error" should not exist
    And the response should match the expected error response "regex-guardrail-response-unreadable"

    When I clear all headers
    And I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/scripted/chat" with body:
      """
      {"x_testbench_reply":{"body":{"error":{"message":"The model is overloaded."}}}}
      """
    Then the response status code should be 422
    And the response header "Content-Type" should be "application/json"
    And the response header "X-Testbench-Scripted" should be "true"
    And the JSON response field "message.direction" should be "RESPONSE"
    And the JSON response field "message.actionReason" should be "Error extracting value from JSONPath"
    And the JSON response field "error" should not exist

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/scripted/chat" with body:
      """
      {"x_testbench_reply":{"raw":"Hello, this reply is plain text.","contentType":"text/plain"}}
      """
    Then the response status code should be 422
    And the response header "Content-Type" should be "application/json"
    And the response header "X-Testbench-Scripted" should be "true"
    And the JSON response field "message.direction" should be "RESPONSE"
    And the JSON response field "message.actionReason" should be "Error extracting value from JSONPath"

    When I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  # RG18: showAssessment adds message.assessments to the error body. For a text that does not
  # match it reads "Violation of regular expression detected. Violated regular expression:
  # <pattern>"; for a jsonPath that cannot be read it holds the extraction error ("key not found:
  # missing"). With showAssessment: false the field is left out, while the rest of the body is the
  # same.
  Scenario Outline: showAssessment decides whether the error body explains the refusal (<case>)
    Given I generate a unique value from "rg-assess-<key>" and store it as "apiName"
    And I generate a unique API version from "rg-assess-<key>" and store it as "apiVersion"
    And I generate a unique API context from "/rg-assess-<key>" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}                                                                                                                                                                                         |
      | name                   | ${CTX:apiName}                                                                                                                                                                                                    |
      | spec.displayName       | ${CTX:apiName}                                                                                                                                                                                                    |
      | spec.version           | ${CTX:apiVersion}                                                                                                                                                                                                 |
      | spec.context           | ${CTX:apiContext}/$version                                                                                                                                                                                        |
      | spec.upstream.main.url | http://testbench:3000                                                                                                                                                                                             |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"POST","path":"/chat","policies":[{"name":"regex-guardrail","version":"v1","params":{"request":{"jsonPath":"<path>","regex":"^[0-9]+$","showAssessment":<show>}}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"messages":[{"role":"user","content":"abc123"}]}
      """
    Then the response status code should be 422
    And the response header "Content-Type" should be "application/json"
    And the JSON response field "type" should be "REGEX_GUARDRAIL"
    And the JSON response field "message.action" should be "GUARDRAIL_INTERVENED"
    And the JSON response field "message.direction" should be "REQUEST"
    And the JSON response field "message.interveningGuardrail" should be "regex-guardrail"
    And the JSON response field "message.actionReason" should be "<reason>"
    And <assessment>

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

    Examples:
      | case                        | key            | path                   | show  | reason                                    | assessment                                                                                                                                |
      | no match, shown             | match-shown    | $.messages[-1].content | true  | Violation of regular expression detected. | the JSON response field "message.assessments" should be "Violation of regular expression detected. Violated regular expression: ^[0-9]+$" |
      | no match, hidden            | match-hidden   | $.messages[-1].content | false | Violation of regular expression detected. | the JSON response field "message.assessments" should not exist                                                                            |
      | unreadable jsonPath, shown  | extract-shown  | $.missing              | true  | Error extracting value from JSONPath      | the JSON response field "message.assessments" should be "key not found: missing"                                                          |
      | unreadable jsonPath, hidden | extract-hidden | $.missing              | false | Error extracting value from JSONPath      | the JSON response field "message.assessments" should not exist                                                                            |
