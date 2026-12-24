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
Feature: Regex guardrail on streamed replies
  As an API developer
  I want streamed replies checked as they arrive and ended when they break the pattern
  So that a model's streamed answer stops as soon as it breaks my rules

  # The upstream is the testbench LLM mock (http://testbench:3008). Under /scripted/ it answers
  # with exactly what the request scripts in its x_testbench_reply field: server-sent events, one
  # per element of "events" (a JSON object is sent as "data: <JSON>", a string as its raw lines),
  # or a JSON body sent in parts. eventDelayMs pauses between events, so they are likely to reach
  # the gateway one by one as a model's stream would, and the mock says so in
  # X-Testbench-Event-Delay-Ms. Each API also gets a GET /health route without the policy, polled
  # until the API is deployed.
  #
  # The response check reads each event's text at streamingJsonPath (by default
  # $.choices[0].delta.content) and joins the text of all events so far, so a phrase split across
  # events is still found. With invert: true the stream is ended as soon as the joined text
  # matches; without invert, the whole text must match by the end of the stream. The status, 200,
  # is sent before the first event, so the policy ends a stream by sending, in place of the event
  # that broke the rule, one server-sent event with the REGEX_GUARDRAIL error, and nothing after
  # it. Events sent before that point have already reached the client.

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"

  # RG19: invert: true refuses the phrase "secret password". The first stream splits it across
  # three events: the two events before the phrase is complete are delivered, the event that
  # completes it is replaced with the error event, and the two events after it (" Keep it safe."
  # and [DONE]) are not sent. The second stream never says the phrase and arrives whole, [DONE]
  # included.
  # Known issue https://github.com/wso2/api-platform/issues/4682: streamingJsonPath is left out, and
  # its default is never applied, so the split phrase is let through (seen on 1.1.0, 1.2.0 and
  # latest, 2026-12-13).
  @known-issue
  Scenario: A banned phrase split across events ends the stream at the event that completes it
    Given I generate a unique value from "rg-stream-ban" and store it as "apiName"
    And I generate a unique API version from "rg-stream-ban" and store it as "apiVersion"
    And I generate a unique API context from "/rg-stream-ban" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}                                                                                                                                                                                           |
      | name                   | ${CTX:apiName}                                                                                                                                                                                                      |
      | spec.displayName       | ${CTX:apiName}                                                                                                                                                                                                      |
      | spec.version           | ${CTX:apiVersion}                                                                                                                                                                                                   |
      | spec.context           | ${CTX:apiContext}/$version                                                                                                                                                                                          |
      | spec.upstream.main.url | http://testbench:3008                                                                                                                                                                                               |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"POST","path":"/scripted/chat","policies":[{"name":"regex-guardrail","version":"v1","params":{"response":{"enabled":true,"regex":"secret password","invert":true}}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/scripted/chat" with body:
      """
      {"x_testbench_reply":{"eventDelayMs":200,"events":[{"choices":[{"delta":{"content":"The secr"}}]},{"choices":[{"delta":{"content":"et pass"}}]},{"choices":[{"delta":{"content":"word is 1234."}}]},{"choices":[{"delta":{"content":" Keep it safe."}}]},"data: [DONE]"]}}
      """
    Then the response status code should be 200
    And the response header "X-Testbench-Event-Delay-Ms" should be "200"
    And the response header "Content-Type" should contain "text/event-stream"
    And the response body should contain "The secr"
    And the response body should contain "et pass"
    And the response body should contain "REGEX_GUARDRAIL"
    And the response body should contain "Violation of regular expression detected."
    And the response body should not contain "word is 1234."
    And the response body should not contain "Keep it safe."
    And the response body should not contain "[DONE]"

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/scripted/chat" with body:
      """
      {"x_testbench_reply":{"eventDelayMs":200,"events":[{"choices":[{"delta":{"content":"The weather "}}]},{"choices":[{"delta":{"content":"is sunny."}}]},"data: [DONE]"]}}
      """
    Then the response status code should be 200
    And the response header "X-Testbench-Event-Delay-Ms" should be "200"
    And the response body should contain "The weather "
    And the response body should contain "is sunny."
    And the response body should contain "data: [DONE]"
    And the response body should not contain "REGEX_GUARDRAIL"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  # RG19: The same streams with streamingJsonPath set to $.choices[0].delta.content, so the policy
  # reads each event's text and joins it: the split phrase is stopped at the event that completes
  # it, and the clean stream arrives whole. So joining text across events is checked even though
  # the default path is not applied (https://github.com/wso2/api-platform/issues/4682).
  Scenario: With streamingJsonPath set, a banned phrase split across events ends the stream
    Given I generate a unique value from "rg-stream-ban-path" and store it as "apiName"
    And I generate a unique API version from "rg-stream-ban-path" and store it as "apiVersion"
    And I generate a unique API context from "/rg-stream-ban-path" and store it as "apiContext"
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
      {"x_testbench_reply":{"eventDelayMs":200,"events":[{"choices":[{"delta":{"content":"The secr"}}]},{"choices":[{"delta":{"content":"et pass"}}]},{"choices":[{"delta":{"content":"word is 1234."}}]},{"choices":[{"delta":{"content":" Keep it safe."}}]},"data: [DONE]"]}}
      """
    Then the response status code should be 200
    And the response header "X-Testbench-Event-Delay-Ms" should be "200"
    And the response header "Content-Type" should contain "text/event-stream"
    And the response body should contain "The secr"
    And the response body should contain "et pass"
    And the response body should contain "REGEX_GUARDRAIL"
    And the response body should contain "Violation of regular expression detected."
    And the response body should not contain "word is 1234."
    And the response body should not contain "Keep it safe."
    And the response body should not contain "[DONE]"

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/scripted/chat" with body:
      """
      {"x_testbench_reply":{"eventDelayMs":200,"events":[{"choices":[{"delta":{"content":"The weather "}}]},{"choices":[{"delta":{"content":"is sunny."}}]},"data: [DONE]"]}}
      """
    Then the response status code should be 200
    And the response header "X-Testbench-Event-Delay-Ms" should be "200"
    And the response body should contain "The weather "
    And the response body should contain "is sunny."
    And the response body should contain "data: [DONE]"
    And the response body should not contain "REGEX_GUARDRAIL"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  # RG20: Without invert, the whole streamed text must contain "goodbye". It can only be judged
  # when the stream ends, so every content event is delivered as it arrives. A stream that says
  # "goodbye" in its last content event arrives whole, [DONE] included.
  Scenario: A stream that matches the pattern arrives whole
    Given I generate a unique value from "rg-stream-allow" and store it as "apiName"
    And I generate a unique API version from "rg-stream-allow" and store it as "apiVersion"
    And I generate a unique API context from "/rg-stream-allow" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}                                                                                                                                                                     |
      | name                   | ${CTX:apiName}                                                                                                                                                                                |
      | spec.displayName       | ${CTX:apiName}                                                                                                                                                                                |
      | spec.version           | ${CTX:apiVersion}                                                                                                                                                                             |
      | spec.context           | ${CTX:apiContext}/$version                                                                                                                                                                    |
      | spec.upstream.main.url | http://testbench:3008                                                                                                                                                                         |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"POST","path":"/scripted/chat","policies":[{"name":"regex-guardrail","version":"v1","params":{"response":{"enabled":true,"regex":"goodbye"}}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/scripted/chat" with body:
      """
      {"x_testbench_reply":{"eventDelayMs":200,"events":[{"choices":[{"delta":{"content":"Hello"}}]},{"choices":[{"delta":{"content":" and"}}]},{"choices":[{"delta":{"content":" goodbye."}}]},"data: [DONE]"]}}
      """
    Then the response status code should be 200
    And the response header "X-Testbench-Event-Delay-Ms" should be "200"
    And the response body should contain "Hello"
    And the response body should contain " goodbye."
    And the response body should contain "data: [DONE]"
    And the response body should not contain "REGEX_GUARDRAIL"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  # RG20: A stream that never says "goodbye" is delivered up to its last content event, and its
  # final event ([DONE]) is replaced with the error event; the text already sent cannot be taken
  # back.
  # Known issue https://github.com/wso2/api-platform/issues/4676: the end check is skipped when the
  # stream's last piece is empty, so the whole stream arrives with [DONE] and no error event (seen
  # in 10 of 10 runs on 1.2.0, 2026-12-13).
  @known-issue
  Scenario: A stream that never matches the pattern ends with the error event
    Given I generate a unique value from "rg-stream-deny" and store it as "apiName"
    And I generate a unique API version from "rg-stream-deny" and store it as "apiVersion"
    And I generate a unique API context from "/rg-stream-deny" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}                                                                                                                                                                     |
      | name                   | ${CTX:apiName}                                                                                                                                                                                |
      | spec.displayName       | ${CTX:apiName}                                                                                                                                                                                |
      | spec.version           | ${CTX:apiVersion}                                                                                                                                                                             |
      | spec.context           | ${CTX:apiContext}/$version                                                                                                                                                                    |
      | spec.upstream.main.url | http://testbench:3008                                                                                                                                                                         |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"POST","path":"/scripted/chat","policies":[{"name":"regex-guardrail","version":"v1","params":{"response":{"enabled":true,"regex":"goodbye"}}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/scripted/chat" with body:
      """
      {"x_testbench_reply":{"eventDelayMs":200,"events":[{"choices":[{"delta":{"content":"Hello"}}]},{"choices":[{"delta":{"content":" and"}}]},{"choices":[{"delta":{"content":" farewell."}}]},"data: [DONE]"]}}
      """
    Then the response status code should be 200
    And the response header "X-Testbench-Event-Delay-Ms" should be "200"
    And the response body should contain "Hello"
    And the response body should contain " farewell."
    And the response body should contain "REGEX_GUARDRAIL"
    And the response body should contain "Violation of regular expression detected."
    And the response body should not contain "[DONE]"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  # RG21: invert: true refuses the words "assistant" and "stop". The first stream starts with an
  # event that carries only delta.role ("assistant") and ends with one that carries only
  # finish_reason ("stop"). Those events have no delta.content, so they add no text, and the stream
  # arrives whole. The second stream says "stop" in its content and is ended, which shows the
  # pattern does refuse the word when it is part of the text.
  # Known issue https://github.com/wso2/api-platform/issues/4678: the policy checks the whole JSON
  # of an event that has no text, so the first stream is ended at its first event (seen on 1.2.0,
  # 2026-12-13).
  @known-issue
  Scenario: Events with no delta content add no text to the check
    Given I generate a unique value from "rg-stream-role" and store it as "apiName"
    And I generate a unique API version from "rg-stream-role" and store it as "apiVersion"
    And I generate a unique API context from "/rg-stream-role" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}                                                                                                                                                                                                                                            |
      | name                   | ${CTX:apiName}                                                                                                                                                                                                                                                       |
      | spec.displayName       | ${CTX:apiName}                                                                                                                                                                                                                                                       |
      | spec.version           | ${CTX:apiVersion}                                                                                                                                                                                                                                                    |
      | spec.context           | ${CTX:apiContext}/$version                                                                                                                                                                                                                                           |
      | spec.upstream.main.url | http://testbench:3008                                                                                                                                                                                                                                                |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"POST","path":"/scripted/chat","policies":[{"name":"regex-guardrail","version":"v1","params":{"response":{"enabled":true,"regex":"assistant\|stop","invert":true,"streamingJsonPath":"$.choices[0].delta.content"}}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/scripted/chat" with body:
      """
      {"x_testbench_reply":{"eventDelayMs":200,"events":[{"choices":[{"index":0,"delta":{"role":"assistant"}}]},{"choices":[{"index":0,"delta":{"content":"Hi there."}}]},{"choices":[{"index":0,"delta":{},"finish_reason":"stop"}]},"data: [DONE]"]}}
      """
    Then the response status code should be 200
    And the response header "X-Testbench-Event-Delay-Ms" should be "200"
    And the response body should contain "Hi there."
    And the response body should contain "assistant"
    And the response body should contain "finish_reason"
    And the response body should contain "data: [DONE]"
    And the response body should not contain "REGEX_GUARDRAIL"

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/scripted/chat" with body:
      """
      {"x_testbench_reply":{"eventDelayMs":200,"events":[{"choices":[{"index":0,"delta":{"content":"Hi there."}}]},{"choices":[{"index":0,"delta":{"content":" Please stop."}}]},"data: [DONE]"]}}
      """
    Then the response status code should be 200
    And the response header "X-Testbench-Event-Delay-Ms" should be "200"
    And the response body should contain "Hi there."
    And the response body should contain "REGEX_GUARDRAIL"
    And the response body should contain "Violation of regular expression detected."
    And the response body should not contain "Please stop."

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  # RG22: A stream in a non-OpenAI format: each event has an "event:" line naming its type and a
  # "data:" line whose text is at $.delta.text, set as streamingJsonPath. invert: true refuses
  # "forbidden" and anything starting with "message_". The first stream's event names
  # (message_start, content_block_delta) are not content, so it arrives whole. The second splits
  # "forbidden" across two events at $.delta.text and is ended at the second.
  # Known issue https://github.com/wso2/api-platform/issues/4680: the event names are checked as
  # text, so the first stream is ended at its first event and the second arrives whole (seen on
  # 1.2.0, 2026-12-13).
  @known-issue
  Scenario: A custom streamingJsonPath reads the text of a non-OpenAI stream
    Given I generate a unique value from "rg-stream-custom" and store it as "apiName"
    And I generate a unique API version from "rg-stream-custom" and store it as "apiVersion"
    And I generate a unique API context from "/rg-stream-custom" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}                                                                                                                                                                                                                                  |
      | name                   | ${CTX:apiName}                                                                                                                                                                                                                                             |
      | spec.displayName       | ${CTX:apiName}                                                                                                                                                                                                                                             |
      | spec.version           | ${CTX:apiVersion}                                                                                                                                                                                                                                          |
      | spec.context           | ${CTX:apiContext}/$version                                                                                                                                                                                                                                 |
      | spec.upstream.main.url | http://testbench:3008                                                                                                                                                                                                                                      |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"POST","path":"/scripted/chat","policies":[{"name":"regex-guardrail","version":"v1","params":{"response":{"enabled":true,"regex":"forbidden\|message_","invert":true,"streamingJsonPath":"$.delta.text"}}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/scripted/chat" with body:
      """
      {"x_testbench_reply":{"eventDelayMs":200,"events":["event: message_start\ndata: {\"delta\":{\"text\":\"Good \"}}","event: content_block_delta\ndata: {\"delta\":{\"text\":\"morning.\"}}"]}}
      """
    Then the response status code should be 200
    And the response header "X-Testbench-Event-Delay-Ms" should be "200"
    And the response body should contain "event: message_start"
    And the response body should contain "Good "
    And the response body should contain "event: content_block_delta"
    And the response body should contain "morning."
    And the response body should not contain "REGEX_GUARDRAIL"

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/scripted/chat" with body:
      """
      {"x_testbench_reply":{"eventDelayMs":200,"events":["event: content_block_delta\ndata: {\"delta\":{\"text\":\"That is forb\"}}","event: content_block_delta\ndata: {\"delta\":{\"text\":\"idden here.\"}}"]}}
      """
    Then the response status code should be 200
    And the response header "X-Testbench-Event-Delay-Ms" should be "200"
    And the response body should contain "That is forb"
    And the response body should contain "REGEX_GUARDRAIL"
    And the response body should contain "Violation of regular expression detected."
    And the response body should not contain "idden here."

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  # RG22: In the same format, a data line that is not JSON is checked as plain text, so a stream
  # whose second data line says "forbidden" is ended there.
  Scenario: A data line that is not JSON is checked as plain text
    Given I generate a unique value from "rg-stream-plain" and store it as "apiName"
    And I generate a unique API version from "rg-stream-plain" and store it as "apiVersion"
    And I generate a unique API context from "/rg-stream-plain" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}                                                                                                                                                                                                                        |
      | name                   | ${CTX:apiName}                                                                                                                                                                                                                                   |
      | spec.displayName       | ${CTX:apiName}                                                                                                                                                                                                                                   |
      | spec.version           | ${CTX:apiVersion}                                                                                                                                                                                                                                |
      | spec.context           | ${CTX:apiContext}/$version                                                                                                                                                                                                                       |
      | spec.upstream.main.url | http://testbench:3008                                                                                                                                                                                                                            |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"POST","path":"/scripted/chat","policies":[{"name":"regex-guardrail","version":"v1","params":{"response":{"enabled":true,"regex":"forbidden","invert":true,"streamingJsonPath":"$.delta.text"}}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/scripted/chat" with body:
      """
      {"x_testbench_reply":{"eventDelayMs":200,"events":["event: content_block_delta\ndata: {\"delta\":{\"text\":\"Plain \"}}","data: this line is forbidden text"]}}
      """
    Then the response status code should be 200
    And the response header "X-Testbench-Event-Delay-Ms" should be "200"
    And the response body should contain "Plain "
    And the response body should contain "REGEX_GUARDRAIL"
    And the response body should contain "Violation of regular expression detected."
    And the response body should not contain "this line is forbidden text"
    And the response body should not contain "Violated regular expression"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  # RG18: The error event that ends a stream is built by its own code, not the one that builds
  # the error body of a refused request or reply, so showAssessment is checked on it too. With
  # showAssessment: true the event's message.assessments names the broken pattern.
  Scenario: showAssessment explains the error event that ends a stream
    Given I generate a unique value from "rg-stream-assess" and store it as "apiName"
    And I generate a unique API version from "rg-stream-assess" and store it as "apiVersion"
    And I generate a unique API context from "/rg-stream-assess" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}                                                                                                                                                                                                                                                                  |
      | name                   | ${CTX:apiName}                                                                                                                                                                                                                                                                             |
      | spec.displayName       | ${CTX:apiName}                                                                                                                                                                                                                                                                             |
      | spec.version           | ${CTX:apiVersion}                                                                                                                                                                                                                                                                          |
      | spec.context           | ${CTX:apiContext}/$version                                                                                                                                                                                                                                                                 |
      | spec.upstream.main.url | http://testbench:3008                                                                                                                                                                                                                                                                      |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"POST","path":"/scripted/chat","policies":[{"name":"regex-guardrail","version":"v1","params":{"response":{"enabled":true,"regex":"secret password","invert":true,"showAssessment":true,"streamingJsonPath":"$.choices[0].delta.content"}}}]}] |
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
    And the response body should contain "Violation of regular expression detected. Violated regular expression: secret password"
    And the response body should not contain "1234"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  # RG24: A JSON reply (not server-sent events) that the mock writes in two parts. It cannot pause
  # between them outside an event stream, so they may reach the gateway together; the scenario
  # shows a reply written in parts is checked as one JSON body. The reply is split after
  # "message":, where JSON allows the blank line the testbench adds after each part. A reply that
  # contains "goodbye" is delivered whole. A reply that does not is replaced with only the
  # guardrail's JSON error, with no part of the reply in front of it. The status of the refused
  # reply is not checked: it goes out with the first part, before the reply can be checked.
  Scenario: A JSON reply sent in parts is checked as a whole when it ends
    Given I generate a unique value from "rg-chunked" and store it as "apiName"
    And I generate a unique API version from "rg-chunked" and store it as "apiVersion"
    And I generate a unique API context from "/rg-chunked" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}                                                                                                                                                                     |
      | name                   | ${CTX:apiName}                                                                                                                                                                                |
      | spec.displayName       | ${CTX:apiName}                                                                                                                                                                                |
      | spec.version           | ${CTX:apiVersion}                                                                                                                                                                             |
      | spec.context           | ${CTX:apiContext}/$version                                                                                                                                                                    |
      | spec.upstream.main.url | http://testbench:3008                                                                                                                                                                         |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"POST","path":"/scripted/chat","policies":[{"name":"regex-guardrail","version":"v1","params":{"response":{"enabled":true,"regex":"goodbye"}}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/scripted/chat" with body:
      """
      {"x_testbench_reply":{"contentType":"application/json","events":["{\"choices\":[{\"message\":","{\"content\":\"Hello and goodbye.\"}}]}"]}}
      """
    Then the response status code should be 200
    And the JSON response field "choices[0].message.content" should be "Hello and goodbye."

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/scripted/chat" with body:
      """
      {"x_testbench_reply":{"contentType":"application/json","events":["{\"choices\":[{\"message\":","{\"content\":\"Hello and farewell.\"}}]}"]}}
      """
    Then the response body should be:
      """
      {"message":{"action":"GUARDRAIL_INTERVENED","actionReason":"Violation of regular expression detected.","direction":"RESPONSE","interveningGuardrail":"regex-guardrail"},"type":"REGEX_GUARDRAIL"}
      """

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404
