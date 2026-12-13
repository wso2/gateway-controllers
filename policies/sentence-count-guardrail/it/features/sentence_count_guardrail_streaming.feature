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
Feature: Sentence count guardrail on streamed replies
  As an API developer
  I want streamed replies counted as a whole and ended cleanly when they break the rule
  So that clients only receive replies of the length the API allows

  # The upstream is the testbench LLM mock (http://testbench:3008). Under /scripted/ it answers
  # with exactly what the request scripts in its x_testbench_reply field: server-sent events
  # ("data: <JSON>" lines, flushed one by one), or a JSON body sent in chunks. Each API also has
  # GET /__readiness without the policy, polled until the API is deployed.
  #
  # The response flow reads each event's text at streamingJsonPath (by default
  # $.choices[0].delta.content), joins the text of all events so far and counts its sentences. It
  # holds the stream back until the count reaches min (with invert, until it passes max). Without
  # invert, it ends the stream as soon as the count goes over max. With or without invert, it checks
  # min (or the inverted range) when the stream ends. The status, 200, is sent before the first
  # event, so a stream is ended with a server-sent event carrying the guardrail's error instead of a
  # 422.

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"

  # SCG24, SCG27, SCG28, SCG29, SCG30: A stream whose sentences stay in range is delivered whole.
  # The text of every event is joined before counting, so a sentence split across events counts
  # once. A finish_reason event does not end the check: a sentence after it still counts, and an
  # event where streamingJsonPath does not resolve adds nothing. A data line that is not JSON is
  # counted as plain text. Each example sends the same stream to an operation allowing exactly the
  # counted number of sentences, which delivers it, and to one allowing one sentence fewer, which
  # ends it with the guardrail error: together they pin how the policy counted the stream.
  Scenario Outline: Deliver a stream within the range (<case>)
    Given I generate a unique value from "scg-stream-<key>" and store it as "apiName"
    And I generate a unique API version from "scg-stream-<key>" and store it as "apiVersion"
    And I generate a unique API context from "/scg-stream-<key>" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}                                                                                                                                                                                                                                                                                                                                                                                          |
      | name                   | ${CTX:apiName}                                                                                                                                                                                                                                                                                                                                                                                                     |
      | spec.displayName       | ${CTX:apiName}                                                                                                                                                                                                                                                                                                                                                                                                     |
      | spec.version           | ${CTX:apiVersion}                                                                                                                                                                                                                                                                                                                                                                                                  |
      | spec.context           | ${CTX:apiContext}/$version                                                                                                                                                                                                                                                                                                                                                                                         |
      | spec.upstream.main.url | http://testbench:3008                                                                                                                                                                                                                                                                                                                                                                                              |
      | spec.operations        | [{"method":"GET","path":"/__readiness"},{"method":"POST","path":"/scripted/exact","policies":[{"name":"sentence-count-guardrail","version":"v1","params":{"response":{"enabled":true,"min":<count>,"max":<count><extra>}}}]},{"method":"POST","path":"/scripted/fewer","policies":[{"name":"sentence-count-guardrail","version":"v1","params":{"response":{"enabled":true,"min":<fewer>,"max":<fewer><extra>}}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/__readiness" until status 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/scripted/exact" with body:
      """
      <stream>
      """
    Then the response status code should be 200
    And the response body should contain "<last>"
    And the response body should not contain "SENTENCE_COUNT_GUARDRAIL"

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/scripted/fewer" with body:
      """
      <stream>
      """
    Then the response status code should be 200
    And the response body should contain "SENTENCE_COUNT_GUARDRAIL"
    And the response body should not contain "<last>"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/__readiness" until status 404

    # The finish example pauses 200 ms between its events, so the finish event reaches the policy
    # before the last sentence, as it would from a real model.
    Examples:
      | case                                                | key          | extra                                | stream                                                                                                                                                                                 | count | fewer | last         |
      | a stream that reaches min and stays within max      | within       |                                      | {"x_testbench_reply":{"events":[{"choices":[{"delta":{"content":"One. "}}]},{"choices":[{"delta":{"content":"Two. "}}]},{"choices":[{"delta":{"content":"Three."}}]},"data: [DONE]"]}} | 3     | 2     | Three.       |
      | a stream ending within the range with [DONE]        | done         |                                      | {"x_testbench_reply":{"events":[{"choices":[{"delta":{"content":"One. Two."}}]},"data: [DONE]"]}}                                                                                      | 2     | 1     | data: [DONE] |
      | a finish_reason before the last sentence, no [DONE] | finish       |                                      | {"x_testbench_reply":{"eventDelayMs":200,"events":[{"choices":[{"delta":{"content":"One."}}]},{"choices":[{"delta":{},"finish_reason":"stop"}]},{"choices":[{"delta":{"content":" Two. Three."}}]}]}}     | 3     | 2     | Three.       |
      | a sentence split across three events                | split        |                                      | {"x_testbench_reply":{"events":[{"choices":[{"delta":{"content":"Hel"}}]},{"choices":[{"delta":{"content":"lo. Wor"}}]},{"choices":[{"delta":{"content":"ld."}}]},"data: [DONE]"]}}    | 2     | 1     | ld.          |
      | a custom streamingJsonPath                          | custom-path  | ,"streamingJsonPath":"$.output.text" | {"x_testbench_reply":{"events":[{"output":{"text":"One. Two."}},{"output":{"text":" Three."}},"data: [DONE]"]}}                                                                        | 3     | 2     | Three.       |
      | a data line that is not JSON, counted as raw text   | malformed    |                                      | {"x_testbench_reply":{"events":["data: Not JSON. Still text.","data: [DONE]"]}}                                                                                                        | 2     | 1     | Still text.  |

    # SCG28, SCG30: OpenAI ends a stream with a finish_reason event that has no delta content, so
    # streamingJsonPath does not resolve on it. The stream has 3 sentences.
    # Known issue: the policy counts the whole event as text, JSON included, so the JSON after the
    # last sentence counts as one more sentence: 4. The "exactly 3" operation then ends the stream
    # with the guardrail error. The streaming runner skips @known-issue.
    # Known issue: https://github.com/wso2/api-platform/issues/4646
    @known-issue
    Examples: an event where streamingJsonPath does not resolve comes last
      | case                                                | key          | extra                                | stream                                                                                                                                                                                 | count | fewer | last         |
      | a finish_reason event after the last sentence       | finish-last  |                                      | {"x_testbench_reply":{"events":[{"choices":[{"delta":{"content":"One. "}}]},{"choices":[{"delta":{"content":"Two. "}}]},{"choices":[{"delta":{"content":"Three."}}]},{"choices":[{"delta":{},"finish_reason":"stop"}]},"data: [DONE]"]}} | 3     | 2     | Three.       |

  # SCG30: streamingJsonPath names a field the events don't have ($.missing), so no event has text
  # content to count and the stream counts as 0 sentences. A range of 0 to 1 delivers the stream,
  # and a range that needs at least 1 sentence ends it with the guardrail error, so together they
  # pin the count at 0. The stream ends without [DONE]; the check runs when the upstream closes it.
  # Known issue: the policy counts each whole event as text, JSON included, so this event counts as
  # 3 sentences, where its content has 2. The "0 to 1" operation then ends the stream with the
  # guardrail error. The streaming runner skips @known-issue.
  # Known issue: https://github.com/wso2/api-platform/issues/4646
  @known-issue
  Scenario: A stream where streamingJsonPath does not resolve counts as no sentences
    Given I generate a unique value from "scg-stream-missing-path" and store it as "apiName"
    And I generate a unique API version from "scg-stream-missing-path" and store it as "apiVersion"
    And I generate a unique API context from "/scg-stream-missing-path" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}                                                                                                                                                                                                                                                                                                                                                                                                                              |
      | name                   | ${CTX:apiName}                                                                                                                                                                                                                                                                                                                                                                                                                                         |
      | spec.displayName       | ${CTX:apiName}                                                                                                                                                                                                                                                                                                                                                                                                                                         |
      | spec.version           | ${CTX:apiVersion}                                                                                                                                                                                                                                                                                                                                                                                                                                      |
      | spec.context           | ${CTX:apiContext}/$version                                                                                                                                                                                                                                                                                                                                                                                                                             |
      | spec.upstream.main.url | http://testbench:3008                                                                                                                                                                                                                                                                                                                                                                                                                                  |
      | spec.operations        | [{"method":"GET","path":"/__readiness"},{"method":"POST","path":"/scripted/up-to-one","policies":[{"name":"sentence-count-guardrail","version":"v1","params":{"response":{"enabled":true,"min":0,"max":1,"streamingJsonPath":"$.missing"}}}]},{"method":"POST","path":"/scripted/needs-one","policies":[{"name":"sentence-count-guardrail","version":"v1","params":{"response":{"enabled":true,"min":1,"max":100,"streamingJsonPath":"$.missing"}}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/__readiness" until status 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/scripted/up-to-one" with body:
      """
      {"x_testbench_reply":{"events":[{"choices":[{"delta":{"content":"Hi. There."}}]}]}}
      """
    Then the response status code should be 200
    And the response body should contain "There."
    And the response body should not contain "SENTENCE_COUNT_GUARDRAIL"

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/scripted/needs-one" with body:
      """
      {"x_testbench_reply":{"events":[{"choices":[{"delta":{"content":"Hi. There."}}]}]}}
      """
    Then the response status code should be 200
    And the response body should contain "SENTENCE_COUNT_GUARDRAIL"
    And the response body should not contain "There."

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/__readiness" until status 404

  # SCG25, SCG26, SCG33: A stream whose sentence count is not allowed ends with one server-sent
  # event carrying the guardrail error (status 200, recorded in resources/expected-error-responses).
  # The policy holds the stream back until its count is allowed, so none of the upstream's text
  # reaches the client. The error event names neither limit (showAssessment is off), so one
  # recording fits every example. Ending a stream does not affect the API: the gateway keeps
  # answering it afterwards.
  Scenario Outline: End a stream that breaks the rule (<case>)
    Given I generate a unique value from "scg-stream-end-<key>" and store it as "apiName"
    And I generate a unique API version from "scg-stream-end-<key>" and store it as "apiVersion"
    And I generate a unique API context from "/scg-stream-end-<key>" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}                                                                                                                                                                         |
      | name                   | ${CTX:apiName}                                                                                                                                                                                    |
      | spec.displayName       | ${CTX:apiName}                                                                                                                                                                                    |
      | spec.version           | ${CTX:apiVersion}                                                                                                                                                                                 |
      | spec.context           | ${CTX:apiContext}/$version                                                                                                                                                                        |
      | spec.upstream.main.url | http://testbench:3008                                                                                                                                                                             |
      | spec.operations        | [{"method":"GET","path":"/__readiness"},{"method":"POST","path":"/scripted/chat","policies":[{"name":"sentence-count-guardrail","version":"v1","params":{"response":{"enabled":true,<range>}}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/__readiness" until status 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/scripted/chat" with body:
      """
      <stream>
      """
    Then the response status code should be 200
    And the response should match the expected error response "sentence-count-guardrail-stream-violation"
    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/__readiness"
    Then the response status code should be 200

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/__readiness" until status 404

    Examples: the stream closes without [DONE]
      | case                                     | key           | range                         | stream                                                                             |
      | the end of a stream before min           | end-short     | "min":3,"max":100             | {"x_testbench_reply":{"events":[{"choices":[{"delta":{"content":"One. Two."}}]}]}} |
      | an inverted range the stream ends inside, no [DONE] | invert-inside | "min":1,"max":3,"invert":true | {"x_testbench_reply":{"events":[{"choices":[{"delta":{"content":"One. Two."}}]}]}} |

    # The first event (1 sentence) is held back because it is below min 2; the second takes the
    # count to 4, over max 3, before anything is released.
    Examples: the stream ends with [DONE]
      | case                                     | key                | range                         | stream                                                                                                                                                                                             |
      | sentences beyond max                     | over               | "min":2,"max":3               | {"x_testbench_reply":{"events":[{"choices":[{"delta":{"content":"One. "}}]},{"choices":[{"delta":{"content":"Two. Three. Four."}}]},{"choices":[{"delta":{"content":" Five."}}]},"data: [DONE]"]}} |

    # SCG26, SCG33 when the stream ends with [DONE]. Known issue: the policy releases a stream held below
    # min (or inside an inverted range) as soon as it sees [DONE], but checks min and invert only on
    # the piece marked as the end of the stream. When [DONE] and the end of the stream arrive in
    # separate pieces, the check never runs and the client gets the upstream's text unchanged.
    # It depends on timing, so these examples pass in most runs. The streaming runner skips
    # @known-issue.
    # Known issue: https://github.com/wso2/api-platform/issues/4634
    @known-issue
    Examples: the stream breaks the rule only when it ends with [DONE]
      | case                                     | key                | range                         | stream                                                                                                                                                                                             |
      | [DONE] before min                        | done-short         | "min":3,"max":100             | {"x_testbench_reply":{"events":[{"choices":[{"delta":{"content":"One. Two."}}]},"data: [DONE]"]}}                                                                                                  |
      | an inverted range the stream ends inside, with [DONE] | done-invert-inside | "min":1,"max":3,"invert":true | {"x_testbench_reply":{"events":[{"choices":[{"delta":{"content":"One. Two."}}]},"data: [DONE]"]}}                                                                                                  |

  # SCG32: With invert, the policy holds the stream back while its count is still inside or below
  # the excluded range and releases it once the count passes max, so a stream that ends above the
  # range is delivered whole, including the first event that was held back. A second stream on the
  # same operation ends inside the range and gets the guardrail error, which shows the policy is
  # checking these streams.
  Scenario: An inverted range delivers a stream that grows past max
    Given I generate a unique value from "scg-invert-past" and store it as "apiName"
    And I generate a unique API version from "scg-invert-past" and store it as "apiVersion"
    And I generate a unique API context from "/scg-invert-past" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}                                                                                                                                                                                               |
      | name                   | ${CTX:apiName}                                                                                                                                                                                                          |
      | spec.displayName       | ${CTX:apiName}                                                                                                                                                                                                          |
      | spec.version           | ${CTX:apiVersion}                                                                                                                                                                                                       |
      | spec.context           | ${CTX:apiContext}/$version                                                                                                                                                                                              |
      | spec.upstream.main.url | http://testbench:3008                                                                                                                                                                                                   |
      | spec.operations        | [{"method":"GET","path":"/__readiness"},{"method":"POST","path":"/scripted/chat","policies":[{"name":"sentence-count-guardrail","version":"v1","params":{"response":{"enabled":true,"min":1,"max":3,"invert":true}}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/__readiness" until status 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/scripted/chat" with body:
      """
      {"x_testbench_reply":{"events":[{"choices":[{"delta":{"content":"One. Two. "}}]},{"choices":[{"delta":{"content":"Three. Four. Five."}}]},"data: [DONE]"]}}
      """
    Then the response status code should be 200
    And the response body should contain "One. Two."
    And the response body should contain "Three. Four. Five."
    And the response body should contain "data: [DONE]"
    And the response body should not contain "SENTENCE_COUNT_GUARDRAIL"

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/scripted/chat" with body:
      """
      {"x_testbench_reply":{"events":[{"choices":[{"delta":{"content":"One. Two."}}]}]}}
      """
    Then the response status code should be 200
    And the response body should contain "SENTENCE_COUNT_GUARDRAIL"
    And the response body should not contain "One. Two."

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/__readiness" until status 404

  # SCG31: A JSON reply (not server-sent events) sent in chunks is collected and checked as a whole
  # when it ends. Here the upstream sends the reply in two parts that split the JSON in the middle,
  # and its three sentences match a range of exactly three, so the client gets the whole reply. A
  # second reply on the same operation, sent in one part, has only two sentences and gets the
  # guardrail's JSON error, which shows the policy is checking these replies.
  # Known issue: the second reply sometimes reaches the client unchanged. The gateway can hand the
  # policy the reply in a piece not marked as the end of the stream, then an empty last piece that
  # is, and the policy skips the check on an empty piece. It depends on timing, so this scenario
  # passes in most runs. The streaming runner skips @known-issue.
  # Known issue: https://github.com/wso2/api-platform/issues/4645
  @known-issue
  Scenario: A chunked JSON reply within the range is delivered whole
    Given I generate a unique value from "scg-chunked-within" and store it as "apiName"
    And I generate a unique API version from "scg-chunked-within" and store it as "apiVersion"
    And I generate a unique API context from "/scg-chunked-within" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}                                                                                                                                                                                 |
      | name                   | ${CTX:apiName}                                                                                                                                                                                            |
      | spec.displayName       | ${CTX:apiName}                                                                                                                                                                                            |
      | spec.version           | ${CTX:apiVersion}                                                                                                                                                                                         |
      | spec.context           | ${CTX:apiContext}/$version                                                                                                                                                                                |
      | spec.upstream.main.url | http://testbench:3008                                                                                                                                                                                     |
      | spec.operations        | [{"method":"GET","path":"/__readiness"},{"method":"POST","path":"/scripted/chat","policies":[{"name":"sentence-count-guardrail","version":"v1","params":{"response":{"enabled":true,"min":3,"max":3}}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/__readiness" until status 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/scripted/chat" with body:
      """
      {"x_testbench_reply":{"contentType":"application/json","events":["{\"choices\":[{\"message\":","{\"content\":\"One. Two. Three.\"}}]}"]}}
      """
    Then the response status code should be 200
    And the JSON response field "choices[0].message.content" should be "One. Two. Three."

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/scripted/chat" with body:
      """
      {"x_testbench_reply":{"contentType":"application/json","events":["{\"choices\":[{\"message\":{\"content\":\"One. Two.\"}}]}"]}}
      """
    Then the response status code should be 200
    And the JSON response field "type" should be "SENTENCE_COUNT_GUARDRAIL"
    And the JSON response field "message.direction" should be "RESPONSE"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/__readiness" until status 404

  # SCG31: A JSON reply (not server-sent events) has three sentences, more than max (2). The upstream
  # sends it in two parts. The policy must wait for the whole reply, count its sentences, and send
  # the client only the guardrail's JSON error. The status stays 200, because it was sent before
  # the reply was checked. The body must be exactly the error, with no part of the reply in front.
  # The reply is split just before "content", not inside the text. The testbench adds a blank line
  # after each part, and JSON allows a blank line there but not inside the text. The testbench sends
  # the two parts with no pause between them, so they can reach the policy as one piece.
  # Known issue: the policy sends every piece but the last to the client before checking, and skips
  # the check when the last piece is empty. So the client can get part of the reply before the
  # error, or the whole reply unchanged. It depends on timing, so this scenario passes in most
  # runs. The streaming runner skips @known-issue.
  # Known issue: https://github.com/wso2/api-platform/issues/4645
  @known-issue
  Scenario: A chunked JSON reply over the limit ends with the JSON guardrail error
    Given I generate a unique value from "scg-chunked-over" and store it as "apiName"
    And I generate a unique API version from "scg-chunked-over" and store it as "apiVersion"
    And I generate a unique API context from "/scg-chunked-over" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}                                                                                                                                                                                 |
      | name                   | ${CTX:apiName}                                                                                                                                                                                            |
      | spec.displayName       | ${CTX:apiName}                                                                                                                                                                                            |
      | spec.version           | ${CTX:apiVersion}                                                                                                                                                                                         |
      | spec.context           | ${CTX:apiContext}/$version                                                                                                                                                                                |
      | spec.upstream.main.url | http://testbench:3008                                                                                                                                                                                     |
      | spec.operations        | [{"method":"GET","path":"/__readiness"},{"method":"POST","path":"/scripted/chat","policies":[{"name":"sentence-count-guardrail","version":"v1","params":{"response":{"enabled":true,"min":1,"max":2}}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/__readiness" until status 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/scripted/chat" with body:
      """
      {"x_testbench_reply":{"contentType":"application/json","events":["{\"choices\":[{\"message\":","{\"content\":\"One. Two. Three.\"}}]}"]}}
      """
    Then the response status code should be 200
    And the response body should be:
      """
      {"message":{"action":"GUARDRAIL_INTERVENED","actionReason":"Violation of applied sentence count constraints detected","direction":"RESPONSE","interveningGuardrail":"sentence-count-guardrail"},"type":"SENTENCE_COUNT_GUARDRAIL"}
      """

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/__readiness" until status 404
