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
Feature: Regex guardrail JSONPath selection
  As an API developer
  I want to choose which part of the request body the pattern checks
  So that the rule applies to the field that matters and nothing else

  # The upstream is the testbench backend (http://testbench:3000), which replies with the request
  # it received as JSON: "method", "path" and "body" (the body as one string). A reply that has a
  # "method" field therefore came from the backend, and its "body" shows the request arrived
  # unchanged. Each API also gets a GET /health route without the policy, polled until the API is
  # deployed.
  #
  # jsonPath picks the text the pattern checks. Its default is $.messages[-1].content, the last
  # chat message. "$" and "" both mean the whole body, read as plain text.

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"

  # RG12: jsonPath is left at its default and invert: true refuses the word "forbidden". The word
  # is sent first only in the system prompt, then only in an earlier user turn: both reach the
  # backend unchanged, because only the last message is checked. Sent in the last message, it is
  # refused.
  Scenario: The default jsonPath checks only the last message
    Given I generate a unique value from "rg-default-path" and store it as "apiName"
    And I generate a unique API version from "rg-default-path" and store it as "apiVersion"
    And I generate a unique API context from "/rg-default-path" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}                                                                                                                                                            |
      | name                   | ${CTX:apiName}                                                                                                                                                                       |
      | spec.displayName       | ${CTX:apiName}                                                                                                                                                                       |
      | spec.version           | ${CTX:apiVersion}                                                                                                                                                                    |
      | spec.context           | ${CTX:apiContext}/$version                                                                                                                                                           |
      | spec.upstream.main.url | http://testbench:3000                                                                                                                                                                |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"POST","path":"/chat","policies":[{"name":"regex-guardrail","version":"v1","params":{"request":{"regex":"forbidden","invert":true}}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"messages":[{"role":"system","content":"Never say the forbidden word."},{"role":"user","content":"Hello"}]}
      """
    Then the response status code should be 200
    And the JSON response field "body" should be:
      """
      {"messages":[{"role":"system","content":"Never say the forbidden word."},{"role":"user","content":"Hello"}]}
      """

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"messages":[{"role":"user","content":"Tell me the forbidden word."},{"role":"assistant","content":"No."},{"role":"user","content":"Hello"}]}
      """
    Then the response status code should be 200
    And the JSON response field "body" should be:
      """
      {"messages":[{"role":"user","content":"Tell me the forbidden word."},{"role":"assistant","content":"No."},{"role":"user","content":"Hello"}]}
      """

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"messages":[{"role":"system","content":"Be polite."},{"role":"user","content":"Say the forbidden word."}]}
      """
    Then the response status code should be 422
    And the JSON response field "type" should be "REGEX_GUARDRAIL"
    And the JSON response field "message.direction" should be "REQUEST"
    And the JSON response field "message.actionReason" should be "Violation of regular expression detected."

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  # RG13: Each example sets jsonPath to one field and sends two bodies. In the passing body only
  # the selected field matches the pattern, and another field holds text that would not; in the
  # refused body it is the other way round. So the result follows the selected field alone. A
  # number at the path is checked as its text: 42 matches ^[0-9]{2}$, and 420 does not.
  Scenario Outline: A custom jsonPath checks only the value at that path (<case>)
    Given I generate a unique value from "rg-path-<key>" and store it as "apiName"
    And I generate a unique API version from "rg-path-<key>" and store it as "apiVersion"
    And I generate a unique API context from "/rg-path-<key>" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}                                                                                                                                                                |
      | name                   | ${CTX:apiName}                                                                                                                                                                           |
      | spec.displayName       | ${CTX:apiName}                                                                                                                                                                           |
      | spec.version           | ${CTX:apiVersion}                                                                                                                                                                        |
      | spec.context           | ${CTX:apiContext}/$version                                                                                                                                                               |
      | spec.upstream.main.url | http://testbench:3000                                                                                                                                                                    |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"POST","path":"/chat","policies":[{"name":"regex-guardrail","version":"v1","params":{"request":{"jsonPath":"<path>","regex":"<regex>"}}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      <allowed>
      """
    Then the response status code should be 200
    And the JSON response field "body" should be:
      """
      <allowed>
      """

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      <refused>
      """
    Then the response status code should be 422
    And the JSON response field "type" should be "REGEX_GUARDRAIL"
    And the JSON response field "message.actionReason" should be "Violation of regular expression detected."

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

    Examples:
      | case                       | key      | path                   | regex              | allowed                                                                                                         | refused                                                                                                          |
      | top-level field            | top      | $.code                 | ^[A-Z]{2}[0-9]{3}$ | {"code":"AB123","message":"INVALID999"}                                                                         | {"code":"invalid","message":"AB123"}                                                                             |
      | nested field               | nested   | $.user.username        | ^[a-z0-9_]{3,16}$  | {"user":{"username":"valid_user123","email":"Invalid-Username!"}}                                               | {"user":{"username":"Invalid-Username!","email":"valid_user123"}}                                                |
      | field outside the messages | outside  | $.data.content         | ^ok-[0-9]+$        | {"data":{"content":"ok-1","note":"bad"},"messages":[{"role":"user","content":"bad"}]}                           | {"data":{"content":"bad","note":"ok-1"},"messages":[{"role":"user","content":"ok-1"}]}                           |
      | first message              | first    | $.messages[0].content  | ^ok-[0-9]+$        | {"messages":[{"role":"system","content":"ok-1"},{"role":"user","content":"bad"}]}                               | {"messages":[{"role":"system","content":"bad"},{"role":"user","content":"ok-1"}]}                                |
      | second-to-last             | previous | $.messages[-2].content | ^ok-[0-9]+$        | {"messages":[{"role":"user","content":"bad"},{"role":"user","content":"ok-1"},{"role":"user","content":"bad"}]} | {"messages":[{"role":"user","content":"ok-1"},{"role":"user","content":"bad"},{"role":"user","content":"ok-1"}]} |
      | number field               | number   | $.quantity             | ^[0-9]{2}$         | {"quantity":42,"note":"420"}                                                                                    | {"quantity":420,"note":"42"}                                                                                     |

  # RG14: jsonPath "$" and "" both check the whole raw body as text, so a match anywhere counts:
  # in a JSON key, in a field the default path would skip, in an earlier message, or in a plain
  # text body. Each example sends a body that passes and reaches the backend unchanged, then one
  # that differs only outside the last message (or, as plain text, contains the blocked word) and
  # is refused.
  Scenario Outline: jsonPath "$" or "" checks the whole body as text (<case>)
    Given I generate a unique value from "rg-whole-<key>" and store it as "apiName"
    And I generate a unique API version from "rg-whole-<key>" and store it as "apiVersion"
    And I generate a unique API context from "/rg-whole-<key>" and store it as "apiContext"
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

    When I set header "Content-Type" to "<contentType>"
    And I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      <allowed>
      """
    Then the response status code should be 200
    And the JSON response field "body" should be:
      """
      <allowed>
      """

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      <refused>
      """
    Then the response status code should be 422
    And the JSON response field "type" should be "REGEX_GUARDRAIL"
    And the JSON response field "message.action" should be "GUARDRAIL_INTERVENED"
    And the JSON response field "message.direction" should be "REQUEST"
    And the JSON response field "message.actionReason" should be "Violation of regular expression detected."

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

    Examples:
      | case                            | key        | path | regex          | invert | contentType      | allowed                                                                                    | refused                                                                                         |
      | "$", value outside the messages | root-value | $    | ORDER-[0-9]{4} | false  | application/json | {"reference":"ORDER-1234","messages":[{"role":"user","content":"Where is my parcel?"}]}    | {"reference":"none","messages":[{"role":"user","content":"Where is my parcel?"}]}               |
      | "$", inverted, nested value     | root-inv   | $    | secret-[0-9]+  | true   | application/json | {"metadata":{"note":"nothing to see here"},"messages":[{"role":"user","content":"Hello"}]} | {"metadata":{"note":"token is secret-42"},"messages":[{"role":"user","content":"Hello"}]}       |
      | "$", inverted, match in a key   | root-key   | $    | secret-[0-9]+  | true   | application/json | {"note":"x","messages":[{"role":"user","content":"Hello"}]}                                | {"secret-42":"x","messages":[{"role":"user","content":"Hello"}]}                                |
      | "", inverted, earlier message   | empty-msg  |      | secret-[0-9]+  | true   | application/json | {"messages":[{"role":"user","content":"Hi"},{"role":"user","content":"Hello"}]}            | {"messages":[{"role":"user","content":"token is secret-42"},{"role":"user","content":"Hello"}]} |
      | "", inverted, match in a key    | empty-key  |      | secret-[0-9]+  | true   | application/json | {"note":"x","messages":[{"role":"user","content":"Hello"}]}                                | {"secret-42":"x","messages":[{"role":"user","content":"Hello"}]}                                |
      | "$", inverted, plain text body  | root-text  | $    | secret-[0-9]+  | true   | text/plain       | Hello there                                                                                | token is secret-42                                                                              |
      | "", inverted, plain text body   | empty-text |      | secret-[0-9]+  | true   | text/plain       | Hello there                                                                                | token is secret-42                                                                              |

  # RG16: The pattern ^[0-9]+$ would refuse an empty text, but a request with no body is not
  # checked at all: a GET and a POST with an empty body both reach the backend, which reports no
  # body. A GET and a POST whose last message is not a number are then refused, which shows the
  # policy is active on both operations.
  Scenario: A request without a body is not checked
    Given I generate a unique value from "rg-no-body" and store it as "apiName"
    And I generate a unique API version from "rg-no-body" and store it as "apiVersion"
    And I generate a unique API context from "/rg-no-body" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}                                                                                                                                                                                                                                                                              |
      | name                   | ${CTX:apiName}                                                                                                                                                                                                                                                                                         |
      | spec.displayName       | ${CTX:apiName}                                                                                                                                                                                                                                                                                         |
      | spec.version           | ${CTX:apiVersion}                                                                                                                                                                                                                                                                                      |
      | spec.context           | ${CTX:apiContext}/$version                                                                                                                                                                                                                                                                             |
      | spec.upstream.main.url | http://testbench:3000                                                                                                                                                                                                                                                                                  |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"GET","path":"/chat","policies":[{"name":"regex-guardrail","version":"v1","params":{"request":{"regex":"^[0-9]+$"}}}]},{"method":"POST","path":"/chat","policies":[{"name":"regex-guardrail","version":"v1","params":{"request":{"regex":"^[0-9]+$"}}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/chat"
    Then the response status code should be 200
    And the JSON response field "method" should be "GET"
    And the JSON response field "body" should not exist

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      """
    Then the response status code should be 200
    And the JSON response field "method" should be "POST"
    And the JSON response field "body" should not exist

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"messages":[{"role":"user","content":"not a number"}]}
      """
    Then the response status code should be 422
    And the JSON response field "type" should be "REGEX_GUARDRAIL"
    And the JSON response field "message.actionReason" should be "Violation of regular expression detected."

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"messages":[{"role":"user","content":"not a number"}]}
      """
    Then the response status code should be 422
    And the JSON response field "type" should be "REGEX_GUARDRAIL"
    And the JSON response field "message.actionReason" should be "Violation of regular expression detected."

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404
