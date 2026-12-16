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
Feature: Word count guardrail on streamed replies
  As an API developer
  I want streamed replies counted as a whole and ended cleanly when they break the rule
  So that clients only exchange content of the word count the API allows

  # The upstream is the testbench LLM mock. Under /scripted/ it answers with exactly what the
  # request scripts in x_testbench_reply: a JSON body, or server-sent events flushed one by one.
  # Each API also has GET /__readiness without the policy, polled until the API is deployed.

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"

  # WCG29, WCG32, WCG33, WCG34, WCG35, WCG36, WCG37, WCG38, WCG39, WCG40: A stream whose words stay
  # in range is delivered whole. The policy joins the text of every event before counting, so a word
  # split across events counts once and two events without whitespace between them form one word. A
  # data line that is not JSON, or has no value at streamingJsonPath, is counted whole as raw text:
  # the missing-path row sends its JSON with spaces, so the whole line has 4 words where its content
  # alone has 1. Each row sends the same stream to an operation allowing exactly the counted number
  # of words, which delivers it, and to one allowing exactly one word fewer, which ends it with the
  # guardrail error: together they pin how the policy counted the stream.
  Scenario Outline: <id> Deliver <case>
    Given I generate a unique value from "wcg-stream-<key>" and store it as "apiName"
    And I generate a unique API version from "wcg-stream-<key>" and store it as "apiVersion"
    And I generate a unique API context from "/wcg-stream-<key>" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3008      |
      | spec.operations        | [{"method":"GET","path":"/__readiness"},{"method":"POST","path":"/scripted/exact","policies":[{"name":"word-count-guardrail","version":"v1","params":{"response":{"enabled":true,"min":<words>,"max":<words><extra>}}}]},{"method":"POST","path":"/scripted/fewer","policies":[{"name":"word-count-guardrail","version":"v1","params":{"response":{"enabled":true,"min":<fewer>,"max":<fewer><extra>}}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/__readiness" until status 200
    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/scripted/exact" with body:
      """
      <stream>
      """
    Then the response status code should be 200
    And the response body should contain "<last>"
    And the response body should not contain "WORD_COUNT_GUARDRAIL"

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/scripted/fewer" with body:
      """
      <stream>
      """
    Then the response status code should be 200
    And the response body should contain "WORD_COUNT_GUARDRAIL"
    And the response body should not contain "<last>"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/__readiness" until status 404

    Examples:
      | id    | case                                                           | key          | extra                                             | stream                                                                                                                                                                             | words | fewer | last                 |
      | WCG29 | a stream that reaches min and stays within max                 | within       |                                                   | {"x_testbench_reply":{"events":[{"choices":[{"delta":{"content":"one"}}]},{"choices":[{"delta":{"content":" two three"}}]},"data: [DONE]"]}}                                       | 3     | 2     | two three            |
      | WCG32 | a stream ending at the count with [DONE]                       | done         |                                                   | {"x_testbench_reply":{"events":[{"choices":[{"delta":{"content":"one two"}}]},"data: [DONE]"]}}                                                                                    | 2     | 1     | data: [DONE]         |
      | WCG33 | a finish_reason before the last words, without [DONE]          | finish       |                                                   | {"x_testbench_reply":{"events":[{"choices":[{"delta":{"content":"one two"}}]},{"choices":[{"delta":{},"finish_reason":"stop"}]},{"choices":[{"delta":{"content":" three"}}]}]}}    | 3     | 2     | three                |
      | WCG34 | a word split across three events                               | split-word   |                                                   | {"x_testbench_reply":{"events":[{"choices":[{"delta":{"content":"hel"}}]},{"choices":[{"delta":{"content":"lo wor"}}]},{"choices":[{"delta":{"content":"ld"}}]},"data: [DONE]"]}}  | 2     | 1     | ld                   |
      | WCG35 | whitespace in an event of its own                              | split-space  |                                                   | {"x_testbench_reply":{"events":[{"choices":[{"delta":{"content":"one"}}]},{"choices":[{"delta":{"content":" "}}]},{"choices":[{"delta":{"content":"two"}}]},"data: [DONE]"]}}      | 2     | 1     | two                  |
      | WCG35 | words in separate events with no whitespace between            | joined       |                                                   | {"x_testbench_reply":{"events":[{"choices":[{"delta":{"content":"one"}}]},{"choices":[{"delta":{"content":"two"}}]},{"choices":[{"delta":{"content":" three"}}]},"data: [DONE]"]}} | 2     | 1     | three                |
      | WCG36 | a custom streamingJsonPath                                     | custom-path  | ,"streamingJsonPath":"$.output.text"              | {"x_testbench_reply":{"events":[{"output":{"text":"one two"}},{"output":{"text":" three"}},"data: [DONE]"]}}                                                                       | 3     | 2     | three                |
      | WCG37 | an initial event with empty content                            | init         |                                                   | {"x_testbench_reply":{"events":[{"choices":[{"delta":{"role":"assistant","content":""}}]},{"choices":[{"delta":{"content":"one two"}}]},"data: [DONE]"]}}                          | 2     | 1     | one two              |
      | WCG38 | several values in one event                                    | multi        | ,"streamingJsonPath":"$.choices[*].delta.content" | {"x_testbench_reply":{"events":[{"choices":[{"delta":{"content":"one"}},{"delta":{"content":"two three"}}]},"data: [DONE]"]}}                                                      | 2     | 1     | two three            |
      | WCG39 | CRLF line endings                                              | crlf         |                                                   | {"x_testbench_reply":{"events":["data: {\\"choices\\":[{\\"delta\\":{\\"content\\":\\"one two\\"}}]}\\r","data: [DONE]\\r"]}}                                                      | 2     | 1     | one two              |
      | WCG40 | a data line that is not JSON, counted as raw text              | malformed    |                                                   | {"x_testbench_reply":{"events":["data: not json at all here","data: [DONE]"]}}                                                                                                     | 5     | 4     | not json at all here |
      | WCG40 | events without the streamingJsonPath, counting each whole line | missing-path | ,"streamingJsonPath":"$.missing"                  | {"x_testbench_reply":{"events":["data: {\\"choices\\": [{\\"delta\\": {\\"content\\": \\"hello\\"}}]}","data: [DONE]"]}}                                                           | 4     | 3     | hello                |

  # WCG41: A chunked JSON reply (not server-sent events) is collected and checked as a whole when it
  # ends. A reply of exactly the allowed 5 words, sent in two chunks, reaches the client unchanged.
  Scenario: WCG41 A chunked JSON reply within the range is delivered whole
    Given I generate a unique value from "wcg-chunked-within" and store it as "apiName"
    And I generate a unique API version from "wcg-chunked-within" and store it as "apiVersion"
    And I generate a unique API context from "/wcg-chunked-within" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3008      |
      | spec.operations        | [{"method":"GET","path":"/__readiness"},{"method":"POST","path":"/scripted/chat","policies":[{"name":"word-count-guardrail","version":"v1","params":{"response":{"enabled":true,"min":5,"max":5}}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/__readiness" until status 200
    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/scripted/chat" with body:
      """
      {"x_testbench_reply":{"contentType":"application/json","events":["{\"choices\":[{\"message\":","{\"content\":\"one two three four five\"}}]}"]}}
      """
    Then the response status code should be 200
    And the JSON response field "choices[0].message.content" should be "one two three four five"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/__readiness" until status 404

  # WCG41: The same reply sent to an operation allowing one word fewer must end with the guardrail
  # error instead of the reply. Known issue: the policy runs its end-of-stream checks (min, invert,
  # and every check on a chunked JSON reply) only on the delivery that carries the end of the
  # stream, and it skips that delivery when it is empty. When [DONE], or the last chunk of a JSON
  # reply, reaches the gateway before the end of the stream, the reply is handed on unchecked and
  # the empty last delivery is skipped. The streaming runner skips @known-issue.
  # Known issue: https://github.com/wso2/api-platform/issues/4497
  @known-issue
  Scenario: WCG41 A chunked JSON reply one word over the range ends with the guardrail error
    Given I generate a unique value from "wcg-chunked-fewer" and store it as "apiName"
    And I generate a unique API version from "wcg-chunked-fewer" and store it as "apiVersion"
    And I generate a unique API context from "/wcg-chunked-fewer" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3008      |
      | spec.operations        | [{"method":"GET","path":"/__readiness"},{"method":"POST","path":"/scripted/chat","policies":[{"name":"word-count-guardrail","version":"v1","params":{"response":{"enabled":true,"min":4,"max":4}}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/__readiness" until status 200
    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/scripted/chat" with body:
      """
      {"x_testbench_reply":{"contentType":"application/json","events":["{\"choices\":[{\"message\":","{\"content\":\"one two three four five\"}}]}"]}}
      """
    Then the response status code should be 200
    And the response body should contain "WORD_COUNT_GUARDRAIL"
    And the response body should not contain "one two three four five"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/__readiness" until status 404

  # WCG30, WCG31, WCG44: A stream that breaks the rule ends with one server-sent event carrying the
  # guardrail error, recorded in resources/expected-error-responses. The status (200) and the
  # event-stream type were sent before the first event. The policy holds a stream back until it
  # reaches min (with invert, until it passes max) and then sends what it has, so no row is released
  # before it breaks the rule and none of the upstream's text reaches the client. WCG30's first
  # event has 2 words, below its min of 3, and its second takes the count to 5, over its max of 4,
  # in the same batch. The event names neither limit (showAssessment is off), so the one recording
  # fits a stream over max, short of min, or inside an inverted range. Ending a stream does not
  # affect the API: the gateway keeps answering it afterwards.
  Scenario Outline: <id> End a stream with <case>
    Given I generate a unique value from "wcg-stream-end-<key>" and store it as "apiName"
    And I generate a unique API version from "wcg-stream-end-<key>" and store it as "apiVersion"
    And I generate a unique API context from "/wcg-stream-end-<key>" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3008      |
      | spec.operations        | [{"method":"GET","path":"/__readiness"},{"method":"POST","path":"/scripted/chat","policies":[{"name":"word-count-guardrail","version":"v1","params":{"response":{"enabled":true,<range>}}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/__readiness" until status 200
    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/scripted/chat" with body:
      """
      <stream>
      """
    Then the response status code should be 200
    And the response should match the expected error response "word-count-guardrail-stream-violation"
    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/__readiness"
    Then the response status code should be 200

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/__readiness" until status 404

    Examples:
      | id    | case                                          | key           | range                         | stream                                                                                                                                                                                            |
      | WCG30 | words beyond max                              | over          | "min":3,"max":4               | {"x_testbench_reply":{"events":[{"choices":[{"delta":{"content":"one two "}}]},{"choices":[{"delta":{"content":"three four five"}}]},{"choices":[{"delta":{"content":" six"}}]},"data: [DONE]"]}} |
      | WCG31 | the end of a stream without [DONE] before min | end-short     | "min":5,"max":100             | {"x_testbench_reply":{"events":[{"choices":[{"delta":{"content":"one two"}}]}]}}                                                                                                                  |
      | WCG44 | an inverted range the stream finishes inside  | invert-inside | "min":1,"max":3,"invert":true | {"x_testbench_reply":{"events":[{"choices":[{"delta":{"content":"one two"}}]}]}}                                                                                                                  |

    # WCG31 with [DONE]: a stream that sends [DONE] while still below min. Known issue: the policy
    # runs its end-of-stream checks (min, invert, and every check on a chunked JSON reply) only on
    # the delivery that carries the end of the stream, and it skips that delivery when it is empty.
    # When [DONE], or the last chunk of a JSON reply, reaches the gateway before the end of the
    # stream, the reply is handed on unchecked and the empty last delivery is skipped. The streaming
    # runner skips @known-issue.
    # Known issue: https://github.com/wso2/api-platform/issues/4497
    @known-issue
    Examples:
      | id    | case              | key        | range             | stream                                                                                          |
      | WCG31 | [DONE] before min | done-short | "min":5,"max":100 | {"x_testbench_reply":{"events":[{"choices":[{"delta":{"content":"one two"}}]},"data: [DONE]"]}} |

  # WCG42: A chunked JSON reply (not server-sent events) over the limit is checked when the body
  # ends. The status was already sent, so the client gets 200 with the guardrail's JSON error in
  # place of the reply. The reply is sent as one chunk: the policy passes the earlier chunks of a
  # JSON reply to the client as they arrive, so a reply split in two could reach the client with its
  # first part in front of the error. Known issue: the policy runs its end-of-stream checks (min,
  # invert, and every check on a chunked JSON reply) only on the delivery that carries the end of
  # the stream, and it skips that delivery when it is empty. When [DONE], or the last chunk of a
  # JSON reply, reaches the gateway before the end of the stream, the reply is handed on unchecked
  # and the empty last delivery is skipped. The streaming runner skips @known-issue.
  # Known issue: https://github.com/wso2/api-platform/issues/4497
  @known-issue
  Scenario: WCG42 A chunked JSON reply over the limit ends with the JSON guardrail error
    Given I generate a unique value from "wcg-chunked-over" and store it as "apiName"
    And I generate a unique API version from "wcg-chunked-over" and store it as "apiVersion"
    And I generate a unique API context from "/wcg-chunked-over" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3008      |
      | spec.operations        | [{"method":"GET","path":"/__readiness"},{"method":"POST","path":"/scripted/chat","policies":[{"name":"word-count-guardrail","version":"v1","params":{"response":{"enabled":true,"min":1,"max":3}}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/__readiness" until status 200
    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/scripted/chat" with body:
      """
      {"x_testbench_reply":{"contentType":"application/json","events":["{\"choices\":[{\"message\":{\"content\":\"one two three four five\"}}]}"]}}
      """
    Then the response status code should be 200
    And the JSON response field "type" should be "WORD_COUNT_GUARDRAIL"
    And the JSON response field "message.direction" should be "RESPONSE"
    And the JSON response field "message.actionReason" should be "Violation of applied word count constraints detected"
    And the response body should not contain "one two three"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/__readiness" until status 404

  # WCG43: With invert, the policy holds the stream back while its count is still inside or below
  # the excluded range and releases it once the count passes max, so a stream that ends above the
  # range is delivered whole.
  Scenario: WCG43 An inverted range delivers a stream that grows past max
    Given I generate a unique value from "wcg-invert-past" and store it as "apiName"
    And I generate a unique API version from "wcg-invert-past" and store it as "apiVersion"
    And I generate a unique API context from "/wcg-invert-past" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3008      |
      | spec.operations        | [{"method":"GET","path":"/__readiness"},{"method":"POST","path":"/scripted/chat","policies":[{"name":"word-count-guardrail","version":"v1","params":{"response":{"enabled":true,"min":1,"max":3,"invert":true}}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/__readiness" until status 200
    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/scripted/chat" with body:
      """
      {"x_testbench_reply":{"events":[{"choices":[{"delta":{"content":"one two "}}]},{"choices":[{"delta":{"content":"three four five"}}]},"data: [DONE]"]}}
      """
    Then the response status code should be 200
    And the response body should contain "three four five"
    And the response body should contain "data: [DONE]"
    And the response body should not contain "WORD_COUNT_GUARDRAIL"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/__readiness" until status 404

  # WCG30: The same rule through an LLM provider built on the openai template: the mock's default
  # stream for a stream:true request has 9 words, over the maximum of 3, and the reply must match
  # the recorded stream error.
  Scenario: WCG30 An LLM provider ends a streamed reply over the maximum
    Given I generate a unique resource name from "wcg-provider-stream" and store it as "providerName"
    And I generate a unique value from "wcg-provider-stream" and store it as "providerDisplayName"
    And I generate a unique API version from "wcg-provider-stream" and store it as "providerVersion"
    And I generate a unique API context from "/wcg-provider-stream" and store it as "providerContext"
    When I create LLM provider from "resources/templates/llm-provider.yaml" with values:
      | apiVersion         | ${CTX:gatewaySpecVersion}  |
      | name               | ${CTX:providerName}        |
      | displayName        | ${CTX:providerDisplayName} |
      | version            | ${CTX:providerVersion}     |
      | template           | openai                     |
      | spec.context       | ${CTX:providerContext}     |
      | spec.upstream.url  | http://testbench:3008      |
      | accessControl.mode | allow_all                  |
      | spec.policies      | [{"name":"word-count-guardrail","version":"v1","paths":[{"path":"/*","methods":["*"],"params":{"response":{"enabled":true,"min":1,"max":3}}}]}] |
    Then the response status code should be 201
    And I send a "POST" request to "${CTX:providerContext}/openai/v1/chat/completions" until status 200 with body:
      """
      {"model":"gpt-4.1-2025-04-14","stream":true,"messages":[{"role":"user","content":"Hello"}]}
      """
    And the response should match the expected error response "word-count-guardrail-stream-violation"

    When I delete the LLM provider "${CTX:providerName}"
    Then the response should be successful
    And I send a "POST" request to "${CTX:providerContext}/openai/v1/chat/completions" until status 404
