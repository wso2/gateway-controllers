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

# The provider is the testbench mock model. Its scripted path streams the server-sent events a
# request names in "x_testbench_reply", the way a model streams a chat completion and reports the
# usage in its last event. The rate limit headers of a streamed response are sent before its
# tokens are known, so a zero-cost request that follows reads the counter.
@token-based-ratelimit-streaming
Feature: Token-based rate limiting of streamed LLM responses
  As an API developer
  I want the tokens of a streamed response to be counted once the stream ends
  So that streaming cannot be used to get around a token quota

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"
    And I generate a unique resource name from "tbrl-stream-template" and store it as "templateName"
    And I generate a unique value from "tbrl-stream-template" and store it as "templateDisplayName"
    And I generate a unique resource name from "tbrl-stream-provider" and store it as "providerName"
    And I generate a unique value from "tbrl-stream-provider" and store it as "providerDisplayName"
    And I generate a unique API version from "tbrl-stream" and store it as "providerVersion"
    And I generate a unique API context from "/tbrl-stream" and store it as "providerContext"
    When I create LLM provider template from "resources/templates/llm-provider-template.yaml" with values:
      | apiVersion            | ${CTX:gatewaySpecVersion}                                       |
      | name                  | ${CTX:templateName}                                             |
      | displayName           | ${CTX:templateDisplayName}                                      |
      | spec.promptTokens     | {"location":"payload","identifier":"$.usage.prompt_tokens"}     |
      | spec.completionTokens | {"location":"payload","identifier":"$.usage.completion_tokens"} |
      | spec.totalTokens      | {"location":"payload","identifier":"$.usage.total_tokens"}      |
    Then the response status code should be 201
    When I create LLM provider from "resources/templates/llm-provider.yaml" with values:
      | apiVersion         | ${CTX:gatewaySpecVersion}  |
      | name               | ${CTX:providerName}        |
      | displayName        | ${CTX:providerDisplayName} |
      | version            | ${CTX:providerVersion}     |
      | template           | ${CTX:templateName}        |
      | spec.context       | ${CTX:providerContext}     |
      | spec.upstream.url  | http://testbench:3008      |
      | accessControl.mode | allow_all                  |
      | spec.policies      | [{"name":"token-based-ratelimit","version":"v1","paths":[{"path":"/*","methods":["POST"],"params":{"totalTokenLimits":[{"count":50,"duration":"1h"}]}}]}] |
    Then the response status code should be 201
    # A request that reports no usage waits for the configured rate limit without spending quota.
    And I send a "POST" request to "${CTX:providerContext}/scripted/chat" until header "X-RateLimit-Limit" is "50" with body:
      """
      {"x_testbench_reply":{"body":{"usage":{"prompt_tokens":0,"completion_tokens":0,"total_tokens":0}}}}
      """
    Then the response header "X-RateLimit-Remaining" should be "50"

  # TBR13: The usage a stream reports in its last event is counted once the stream completes, and
  # later requests are throttled once the quota is spent.
  Scenario: The usage reported at the end of a stream is counted and later requests are throttled
    When I send a "POST" request to "${CTX:providerContext}/scripted/chat" with body:
      """
      {"stream":true,"x_testbench_reply":{"events":[
        {"id":"chatcmpl-tbrl","object":"chat.completion.chunk","choices":[{"index":0,"delta":{"role":"assistant","content":"Hello"}}]},
        {"id":"chatcmpl-tbrl","object":"chat.completion.chunk","choices":[{"index":0,"delta":{"content":" from the stream"},"finish_reason":"stop"}]},
        {"id":"chatcmpl-tbrl","object":"chat.completion.chunk","choices":[],"usage":{"prompt_tokens":12,"completion_tokens":18,"total_tokens":30}},
        "data: [DONE]"
      ]}}
      """
    Then the response status code should be 200
    And the response header "Content-Type" should contain "text/event-stream"
    And the response body should contain "from the stream"
    And the response body should contain "[DONE]"

    # The 30 tokens of the stream are counted when it ends; a later request reads them.
    When I send a "POST" request to "${CTX:providerContext}/scripted/chat" until header "X-RateLimit-Remaining" is "20" with body:
      """
      {"x_testbench_reply":{"body":{"usage":{"prompt_tokens":0,"completion_tokens":0,"total_tokens":0}}}}
      """
    Then the response status code should be 200

    # A second stream of 30 tokens against the 20 left still completes, and spends the quota.
    When I send a "POST" request to "${CTX:providerContext}/scripted/chat" with body:
      """
      {"stream":true,"x_testbench_reply":{"events":[
        {"id":"chatcmpl-tbrl-2","object":"chat.completion.chunk","choices":[{"index":0,"delta":{"role":"assistant","content":"Second stream"},"finish_reason":"stop"}]},
        {"id":"chatcmpl-tbrl-2","object":"chat.completion.chunk","choices":[],"usage":{"prompt_tokens":12,"completion_tokens":18,"total_tokens":30}},
        "data: [DONE]"
      ]}}
      """
    Then the response status code should be 200
    And the response body should contain "Second stream"

    When I send a "POST" request to "${CTX:providerContext}/scripted/chat" until status 429 with body:
      """
      {"x_testbench_reply":{"body":{"usage":{"prompt_tokens":0,"completion_tokens":0,"total_tokens":0}}}}
      """
    Then the response header "X-RateLimit-Quota" should be "total_tokens"
    And the response header "X-RateLimit-Remaining" should be "0"

    When I delete the LLM provider "${CTX:providerName}"
    Then the response should be successful

  # TBR14: A client that abandons a stream before it ends leaves the counter consistent: the usage
  # the model would have reported at the end never reached the gateway and is not counted (at most
  # the one-token charge for a response without usage), and the next stream is counted exactly,
  # with nothing of the abandoned one carried into it.
  Scenario: Abandoning a stream before it completes does not corrupt the counter or later requests
    # Events 1.5 s apart, the usage in the fourth: the client reads the first two and closes the
    # connection, about 4.5 s before the usage would arrive.
    When I read 2 events from an A2A stream opened with a "POST" request to "${CTX:providerContext}/scripted/chat" with body:
      """
      {"stream":true,"x_testbench_reply":{"eventDelayMs":1500,"events":[
        {"id":"chatcmpl-tbrl-abandoned","object":"chat.completion.chunk","choices":[{"index":0,"delta":{"role":"assistant","content":"Part one"}}]},
        {"id":"chatcmpl-tbrl-abandoned","object":"chat.completion.chunk","choices":[{"index":0,"delta":{"content":" part two"}}]},
        {"id":"chatcmpl-tbrl-abandoned","object":"chat.completion.chunk","choices":[{"index":0,"delta":{"content":" part three"},"finish_reason":"stop"}]},
        {"id":"chatcmpl-tbrl-abandoned","object":"chat.completion.chunk","choices":[],"usage":{"prompt_tokens":15,"completion_tokens":25,"total_tokens":40}},
        "data: [DONE]"
      ]}}
      """
    Then the A2A stream should have received at least 2 events

    When I send a "POST" request to "${CTX:providerContext}/scripted/chat" with body:
      """
      {"x_testbench_reply":{"body":{"usage":{"prompt_tokens":0,"completion_tokens":0,"total_tokens":0}}}}
      """
    Then the response status code should be 200
    And the response header "X-RateLimit-Remaining" should match pattern "^(50|49)$"
    And I store the response header "X-RateLimit-Remaining" as "remainingAfterAbandon"

    When I send a "POST" request to "${CTX:providerContext}/scripted/chat" with body:
      """
      {"stream":true,"x_testbench_reply":{"events":[
        {"id":"chatcmpl-tbrl-after","object":"chat.completion.chunk","choices":[{"index":0,"delta":{"role":"assistant","content":"After the abandoned stream"},"finish_reason":"stop"}]},
        {"id":"chatcmpl-tbrl-after","object":"chat.completion.chunk","choices":[],"usage":{"prompt_tokens":4,"completion_tokens":6,"total_tokens":10}},
        "data: [DONE]"
      ]}}
      """
    Then the response status code should be 200
    And the response body should contain "After the abandoned stream"

    # The counter moves by the 10 tokens of this stream alone: 40 or 39 remain, never 0 or less,
    # which the abandoned stream's 40 tokens added on top would leave.
    When I send a "POST" request to "${CTX:providerContext}/scripted/chat" until header "X-RateLimit-Remaining" is not "${CTX:remainingAfterAbandon}" with body:
      """
      {"x_testbench_reply":{"body":{"usage":{"prompt_tokens":0,"completion_tokens":0,"total_tokens":0}}}}
      """
    Then the response status code should be 200
    And the response header "X-RateLimit-Remaining" should match pattern "^(40|39)$"
    And I store the response header "X-RateLimit-Remaining" as "remainingAfterStream"
    # The deduction is exactly 10 from wherever the counter stood: 50 becomes 40 and 49 becomes 39.
    # The scripted reply carries both stored counters back, so the two mismatched pairs are refused.
    When I send a "POST" request to "${CTX:providerContext}/scripted/chat" with body:
      """
      {"x_testbench_reply":{"body":{"counterChange":"${CTX:remainingAfterAbandon} to ${CTX:remainingAfterStream}","usage":{"prompt_tokens":0,"completion_tokens":0,"total_tokens":0}}}}
      """
    Then the response status code should be 200
    And the JSON response field "counterChange" should not equal "50 to 39"
    And the JSON response field "counterChange" should not equal "49 to 40"

    When I delete the LLM provider "${CTX:providerName}"
    Then the response should be successful
