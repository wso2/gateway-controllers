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
  # once. A finish_reason event does not end the check: a sentence after it still counts. A data
  # line that is not JSON, or has no value at streamingJsonPath, is counted whole as raw text: the
  # missing-path example's whole line splits into 3 pieces where its content alone has 2. Each
  # example sends the same stream to an operation allowing exactly the counted number of sentences,
  # which delivers it, and to one allowing one sentence fewer, which ends it with the guardrail
  # error: together they pin how the policy counted the stream.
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

    Examples:
      | case                                                | key          | extra                                | stream                                                                                                                                                                                 | count | fewer | last         |
      | a stream that reaches min and stays within max      | within       |                                      | {"x_testbench_reply":{"events":[{"choices":[{"delta":{"content":"One. "}}]},{"choices":[{"delta":{"content":"Two. "}}]},{"choices":[{"delta":{"content":"Three."}}]},"data: [DONE]"]}} | 3     | 2     | Three.       |
      | a stream ending within the range with [DONE]        | done         |                                      | {"x_testbench_reply":{"events":[{"choices":[{"delta":{"content":"One. Two."}}]},"data: [DONE]"]}}                                                                                      | 2     | 1     | data: [DONE] |
      | a finish_reason before the last sentence, no [DONE] | finish       |                                      | {"x_testbench_reply":{"events":[{"choices":[{"delta":{"content":"One. Two."}}]},{"choices":[{"delta":{},"finish_reason":"stop"}]},{"choices":[{"delta":{"content":" Three."}}]}]}}     | 3     | 2     | Three.       |
      | a sentence split across three events                | split        |                                      | {"x_testbench_reply":{"events":[{"choices":[{"delta":{"content":"Hel"}}]},{"choices":[{"delta":{"content":"lo. Wor"}}]},{"choices":[{"delta":{"content":"ld."}}]},"data: [DONE]"]}}    | 2     | 1     | ld.          |
      | a custom streamingJsonPath                          | custom-path  | ,"streamingJsonPath":"$.output.text" | {"x_testbench_reply":{"events":[{"output":{"text":"One. Two."}},{"output":{"text":" Three."}},"data: [DONE]"]}}                                                                        | 3     | 2     | Three.       |
      | a data line that is not JSON, counted as raw text   | malformed    |                                      | {"x_testbench_reply":{"events":["data: Not JSON. Still text.","data: [DONE]"]}}                                                                                                        | 2     | 1     | Still text.  |
      | events without the streamingJsonPath, counted whole | missing-path | ,"streamingJsonPath":"$.missing"     | {"x_testbench_reply":{"events":["data: {\\"choices\\":[{\\"delta\\":{\\"content\\":\\"Hi. There.\\"}}]}","data: [DONE]"]}}                                                             | 3     | 2     | There.       |

  # SCG25, SCG26, SCG33: A stream that breaks the rule ends with one server-sent event carrying the
  # guardrail error, recorded in resources/expected-error-responses. The status (200) and the
  # event-stream type were sent before the first event. The policy holds a stream back until it
  # reaches min (with invert, until it passes max), so none of these streams is released before it
  # breaks the rule and none of the upstream's text reaches the client. The "over" stream's first
  # event has 1 sentence, below its min of 2, and its second takes the count to 4, over its max of
  # 3, in the same batch. The event names neither limit (showAssessment is off), so one recording
  # fits a stream over max, short of min, or inside an inverted range. Ending a stream does not
  # affect the API: the gateway keeps answering it afterwards.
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
      | an inverted range the stream ends inside | invert-inside | "min":1,"max":3,"invert":true | {"x_testbench_reply":{"events":[{"choices":[{"delta":{"content":"One. Two."}}]}]}} |

    Examples: the stream ends with [DONE]
      | case                                     | key                | range                         | stream                                                                                                                                                                                             |
      | sentences beyond max                     | over               | "min":2,"max":3               | {"x_testbench_reply":{"events":[{"choices":[{"delta":{"content":"One. "}}]},{"choices":[{"delta":{"content":"Two. Three. Four."}}]},{"choices":[{"delta":{"content":" Five."}}]},"data: [DONE]"]}} |
      | [DONE] before min                        | done-short         | "min":3,"max":100             | {"x_testbench_reply":{"events":[{"choices":[{"delta":{"content":"One. Two."}}]},"data: [DONE]"]}}                                                                                                  |
      | an inverted range the stream ends inside | done-invert-inside | "min":1,"max":3,"invert":true | {"x_testbench_reply":{"events":[{"choices":[{"delta":{"content":"One. Two."}}]},"data: [DONE]"]}}                                                                                                  |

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

  # SCG31: A chunked JSON reply over the limit is checked when the body ends. The status was already
  # sent, so the client gets 200 with the guardrail's JSON error in place of the reply. The reply is
  # sent as one chunk: the policy passes the earlier chunks of a JSON reply to the client as they
  # arrive, so a reply split in two could reach the client with its first part in front of the
  # error.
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
      {"x_testbench_reply":{"contentType":"application/json","events":["{\"choices\":[{\"message\":{\"content\":\"One. Two. Three.\"}}]}"]}}
      """
    Then the response status code should be 200
    And the JSON response field "type" should be "SENTENCE_COUNT_GUARDRAIL"
    And the JSON response field "message.direction" should be "RESPONSE"
    And the JSON response field "message.actionReason" should be "Violation of applied sentence count constraints detected"
    And the response body should not contain "One. Two."

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/__readiness" until status 404
