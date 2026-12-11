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
Feature: Regex guardrail response checks
  As an API developer
  I want the upstream's replies checked against a regular expression before they reach the client
  So that a model's answer that breaks my rules is never delivered

  # The upstream is the testbench LLM mock (http://testbench:3008). Under /scripted/ it answers
  # with exactly what the request scripts in its x_testbench_reply field, as one JSON body with
  # status 200, so one request sets both the prompt the request check reads (the last message) and
  # the reply the response check reads (the default $.choices[0].message.content). Each API also
  # gets a GET /health route without the policy, polled until the API is deployed.
  #
  # The response check is off unless response.enabled is true. A refused reply is replaced with
  # 422 and a REGEX_GUARDRAIL body whose message.direction is RESPONSE. A malformed script makes
  # the mock answer 400 with a body that is not JSON, which is also refused with 422 and direction
  # RESPONSE, but with actionReason "Error extracting value from JSONPath". Each refusal therefore
  # asserts actionReason "Violation of regular expression detected.", which shows the pattern was
  # checked against the scripted reply.

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"

  # RG10: Each example enables the response check and sends one reply that passes and one that is
  # refused. The passing reply reaches the client byte for byte as the upstream sent it. The
  # refused reply is replaced with 422 and the guardrail's JSON error, and none of its content is
  # left in the body. The refused reply is sent as text/plain, so the application/json Content-Type
  # the client gets shows the policy set it. Without invert the reply must match; with invert it
  # must not.
  Scenario Outline: A reply that breaks the pattern is replaced with an error (<case>)
    Given I generate a unique value from "rg-resp-<key>" and store it as "apiName"
    And I generate a unique API version from "rg-resp-<key>" and store it as "apiVersion"
    And I generate a unique API context from "/rg-resp-<key>" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}                                                                                                                                                                                       |
      | name                   | ${CTX:apiName}                                                                                                                                                                                                  |
      | spec.displayName       | ${CTX:apiName}                                                                                                                                                                                                  |
      | spec.version           | ${CTX:apiVersion}                                                                                                                                                                                               |
      | spec.context           | ${CTX:apiContext}/$version                                                                                                                                                                                      |
      | spec.upstream.main.url | http://testbench:3008                                                                                                                                                                                           |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"POST","path":"/scripted/chat","policies":[{"name":"regex-guardrail","version":"v1","params":{"response":{"enabled":true,"regex":"<regex>","invert":<invert>}}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/scripted/chat" with body:
      """
      {"messages":[{"role":"user","content":"Hi"}],"x_testbench_reply":{"body":{"id":"chatcmpl-1","choices":[{"index":0,"message":{"role":"assistant","content":"<allowed>"}}]}}}
      """
    Then the response status code should be 200
    And the response body should be:
      """
      {"id":"chatcmpl-1","choices":[{"index":0,"message":{"role":"assistant","content":"<allowed>"}}]}
      """

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/scripted/chat" with body:
      """
      {"messages":[{"role":"user","content":"Hi"}],"x_testbench_reply":{"body":{"id":"chatcmpl-2","choices":[{"index":0,"message":{"role":"assistant","content":"<refused>"}}]},"contentType":"text/plain"}}
      """
    Then the response status code should be 422
    And the response header "Content-Type" should be "application/json"
    And the JSON response field "type" should be "REGEX_GUARDRAIL"
    And the JSON response field "message.action" should be "GUARDRAIL_INTERVENED"
    And the JSON response field "message.direction" should be "RESPONSE"
    And the JSON response field "message.interveningGuardrail" should be "regex-guardrail"
    And the JSON response field "message.actionReason" should be "Violation of regular expression detected."
    And the JSON response field "choices" should not exist
    And the response should match the expected error response "regex-guardrail-response-mismatch"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

    Examples:
      | case                 | key       | regex                            | invert | allowed                     | refused                         |
      | reply must match     | allowlist | ^Hello                           | false  | Hello, how can I help?      | Sorry, I cannot help with that. |
      | reply must not match | blocklist | (internal\|confidential\|secret) | true   | Here is the public summary. | This document is confidential.  |

  # RG11: The request and the response each have their own pattern and invert setting. The prompt
  # must look like ORDER-<digits>; the reply must not say "internal" in any letter case. A good
  # prompt with a good reply passes, and the client receives the reply's text. A good prompt with
  # a bad reply is refused with direction RESPONSE. A prompt that breaks its rule is refused with
  # direction REQUEST, so the response check never replaces it, even though its scripted reply
  # would also be refused.
  Scenario: The request and the response are each checked with their own settings
    Given I generate a unique value from "rg-both" and store it as "apiName"
    And I generate a unique API version from "rg-both" and store it as "apiVersion"
    And I generate a unique API context from "/rg-both" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}                                                                                                                                                                                                                             |
      | name                   | ${CTX:apiName}                                                                                                                                                                                                                                        |
      | spec.displayName       | ${CTX:apiName}                                                                                                                                                                                                                                        |
      | spec.version           | ${CTX:apiVersion}                                                                                                                                                                                                                                     |
      | spec.context           | ${CTX:apiContext}/$version                                                                                                                                                                                                                            |
      | spec.upstream.main.url | http://testbench:3008                                                                                                                                                                                                                                 |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"POST","path":"/scripted/chat","policies":[{"name":"regex-guardrail","version":"v1","params":{"request":{"regex":"^ORDER-[0-9]+$"},"response":{"enabled":true,"regex":"(?i)internal","invert":true}}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/scripted/chat" with body:
      """
      {"messages":[{"role":"user","content":"ORDER-1234"}],"x_testbench_reply":{"body":{"choices":[{"message":{"content":"Your order has shipped."}}]}}}
      """
    Then the response status code should be 200
    And the JSON response field "choices[0].message.content" should be "Your order has shipped."

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/scripted/chat" with body:
      """
      {"messages":[{"role":"user","content":"ORDER-1234"}],"x_testbench_reply":{"body":{"choices":[{"message":{"content":"This is Internal data."}}]}}}
      """
    Then the response status code should be 422
    And the JSON response field "type" should be "REGEX_GUARDRAIL"
    And the JSON response field "message.direction" should be "RESPONSE"
    And the JSON response field "message.actionReason" should be "Violation of regular expression detected."

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/scripted/chat" with body:
      """
      {"messages":[{"role":"user","content":"Hello"}],"x_testbench_reply":{"body":{"choices":[{"message":{"content":"This is Internal data."}}]}}}
      """
    Then the response status code should be 422
    And the JSON response field "type" should be "REGEX_GUARDRAIL"
    And the JSON response field "message.direction" should be "REQUEST"
    And the JSON response field "message.actionReason" should be "Violation of regular expression detected."

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404
