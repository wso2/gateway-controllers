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
Feature: Word count guardrail counting
  As an API developer
  I want words counted the same way whatever the spacing, punctuation or JSON shape
  So that clients only exchange content of the word count the API allows

  # The upstream is the testbench capture service (${CTX:captureUpstream}/<API name>). It answers
  # 200 with a reflection of the request, and its /test/captured query answers 204 for a path that
  # never received a request. Each API also has GET /ready without the policy, polled until the API
  # is deployed.

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"
    And I resolve the "capture" service URL at "" and store it as "captureUpstream"

  # WCG14, WCG15, WCG16, WCG17, WCG18, WCG19, WCG20: The policy splits the text on any run of
  # whitespace and counts the non-empty parts. Each row sends the same text to an operation allowing
  # exactly the expected count, which passes, and to one allowing exactly one more, which refuses
  # it: together they pin the count. Tabs, newlines and carriage returns are sent as JSON escapes in
  # $.text.
  Scenario Outline: <id> Count the words of <case>
    Given I generate a unique value from "wcg-count-<key>" and store it as "apiName"
    And I generate a unique API version from "wcg-count-<key>" and store it as "apiVersion"
    And I generate a unique API context from "/wcg-count-<key>" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}             |
      | name                   | ${CTX:apiName}                        |
      | spec.displayName       | ${CTX:apiName}                        |
      | spec.version           | ${CTX:apiVersion}                     |
      | spec.context           | ${CTX:apiContext}/$version            |
      | spec.upstream.main.url | ${CTX:captureUpstream}/${CTX:apiName} |
      | spec.operations        | [{"method":"GET","path":"/ready"},{"method":"POST","path":"/exact","policies":[{"name":"word-count-guardrail","version":"v1","params":{"request":{<path>"min":<words>,"max":<words>}}}]},{"method":"POST","path":"/next","policies":[{"name":"word-count-guardrail","version":"v1","params":{"request":{<path>"min":<next>,"max":<next>}}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/ready" until status 200
    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/exact" with body:
      """
      <body>
      """
    Then the response status code should be 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/next" with body:
      """
      <body>
      """
    Then the response status code should be 422
    And the JSON response field "message.direction" should be "REQUEST"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/ready" until status 404

    Examples:
      | id    | case                                   | key            | path                 | body                                      | words | next |
      | WCG14 | single spaces                          | spaces         | "jsonPath":"$.text", | {"text":"one two three"}                  | 3     | 4    |
      | WCG14 | repeated spaces                        | many-spaces    | "jsonPath":"$.text", | {"text":"one   two    three"}             | 3     | 4    |
      | WCG15 | tabs                                   | tabs           | "jsonPath":"$.text", | {"text":"one\\ttwo\\tthree"}              | 3     | 4    |
      | WCG15 | newlines                               | newlines       | "jsonPath":"$.text", | {"text":"one\\ntwo\\nthree"}              | 3     | 4    |
      | WCG15 | mixed whitespace                       | mixed          | "jsonPath":"$.text", | {"text":"one \\t\\n two\\r\\nthree"}      | 3     | 4    |
      | WCG16 | leading and trailing spaces            | edges          | "jsonPath":"$.text", | {"text":"   one two   "}                  | 2     | 3    |
      | WCG16 | leading and trailing tabs and newlines | edge-mixed     | "jsonPath":"$.text", | {"text":"\\n\\tone two\\t\\n"}            | 2     | 3    |
      | WCG17 | punctuation attached to words          | punct          | "jsonPath":"$.text", | {"text":"hello, world!"}                  | 2     | 3    |
      | WCG17 | repeated punctuation                   | punct-many     | "jsonPath":"$.text", | {"text":"Hello... world!!! How are you?"} | 5     | 6    |
      | WCG18 | standalone punctuation                 | punct-alone    | "jsonPath":"$.text", | {"text":"hello , world !"}                | 4     | 5    |
      | WCG19 | hyphenated words                       | hyphen         | "jsonPath":"$.text", | {"text":"well-known state-of-the-art"}    | 2     | 3    |
      | WCG19 | apostrophes                            | apostrophe     | "jsonPath":"$.text", | {"text":"don't stop, it's fine"}          | 4     | 5    |
      | WCG19 | a hyphen between spaces                | hyphen-spaced  | "jsonPath":"$.text", | {"text":"well - known"}                   | 3     | 4    |
      | WCG20 | emoji between spaces                   | emoji          | "jsonPath":"$.text", | {"text":"👍🏽 👍🏽 👍🏽"}                        | 3     | 4    |
      | WCG20 | emoji attached to a word               | emoji-attached | "jsonPath":"$.text", | {"text":"hi👍🏽 there"}                      | 2     | 3    |

  # WCG13: Empty or whitespace-only content counts as zero words. With invert over 1-1000, zero
  # words is outside the excluded range and passes, while the same operation refuses one word. An
  # empty body with an empty jsonPath is counted the same way.
  Scenario Outline: WCG13 <case> counts as zero words
    Given I generate a unique value from "wcg-zero-<key>" and store it as "apiName"
    And I generate a unique API version from "wcg-zero-<key>" and store it as "apiVersion"
    And I generate a unique API context from "/wcg-zero-<key>" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}             |
      | name                   | ${CTX:apiName}                        |
      | spec.displayName       | ${CTX:apiName}                        |
      | spec.version           | ${CTX:apiVersion}                     |
      | spec.context           | ${CTX:apiContext}/$version            |
      | spec.upstream.main.url | ${CTX:captureUpstream}/${CTX:apiName} |
      | spec.operations        | [{"method":"GET","path":"/ready"},{"method":"POST","path":"/chat","policies":[{"name":"word-count-guardrail","version":"v1","params":{"request":{"min":1,"max":1000,"invert":true,"jsonPath":"<path>"}}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/ready" until status 200
    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      <body>
      """
    Then the response status code should be 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      <oneWord>
      """
    Then the response status code should be 422
    And the JSON response field "message.direction" should be "REQUEST"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/ready" until status 404

    Examples:
      | case                   | key        | path   | body                      | oneWord        |
      | an empty string        | empty      | $.text | {"text":""}               | {"text":"one"} |
      | spaces only            | spaces     | $.text | {"text":"     "}          | {"text":"one"} |
      | tabs and newlines only | whitespace | $.text | {"text":" \\t\\n\\r\\n "} | {"text":"one"} |
      | an empty body          | empty-body |        |                           | one            |

  # WCG21, WCG22, WCG23: jsonPath chooses what is counted. An empty jsonPath counts the whole body
  # as text, JSON punctuation included; a path counts only the value it selects; a number or boolean
  # counts as one word; an array's values are joined with spaces; an object counts its content
  # field. Without jsonPath the request flow reads $.messages[-1].content.
  Scenario Outline: <id> Count the words selected by <case>
    Given I generate a unique value from "wcg-path-<key>" and store it as "apiName"
    And I generate a unique API version from "wcg-path-<key>" and store it as "apiVersion"
    And I generate a unique API context from "/wcg-path-<key>" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}             |
      | name                   | ${CTX:apiName}                        |
      | spec.displayName       | ${CTX:apiName}                        |
      | spec.version           | ${CTX:apiVersion}                     |
      | spec.context           | ${CTX:apiContext}/$version            |
      | spec.upstream.main.url | ${CTX:captureUpstream}/${CTX:apiName} |
      | spec.operations        | [{"method":"GET","path":"/ready"},{"method":"POST","path":"/exact","policies":[{"name":"word-count-guardrail","version":"v1","params":{"request":{<path>"min":<words>,"max":<words>}}}]},{"method":"POST","path":"/next","policies":[{"name":"word-count-guardrail","version":"v1","params":{"request":{<path>"min":<next>,"max":<next>}}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/ready" until status 200
    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/exact" with body:
      """
      <body>
      """
    Then the response status code should be 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/next" with body:
      """
      <body>
      """
    Then the response status code should be 422
    And the JSON response field "message.direction" should be "REQUEST"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/ready" until status 404

    Examples:
      | id    | case                              | key        | path                         | body                                                                                         | words | next |
      | WCG21 | an empty jsonPath over plain text | empty-text | "jsonPath":"",               | one two three                                                                                | 3     | 4    |
      | WCG21 | an empty jsonPath over JSON       | empty-json | "jsonPath":"",               | {"text": "one two three"}                                                                    | 4     | 5    |
      | WCG22 | a top-level field                 | field      | "jsonPath":"$.text",         | {"text":"one two","other":"a b c d e f"}                                                     | 2     | 3    |
      | WCG22 | a nested field                    | nested     | "jsonPath":"$.data.content", | {"data":{"content":"one two three"},"metadata":"a b c d e f"}                                | 3     | 4    |
      | WCG22 | the default path                  | default    |                              | {"messages":[{"role":"system","content":"a b c d e f"},{"role":"user","content":"one two"}]} | 2     | 3    |
      | WCG23 | a number                          | number     | "jsonPath":"$.n",            | {"n":42}                                                                                     | 1     | 2    |
      | WCG23 | a decimal number                  | decimal    | "jsonPath":"$.n",            | {"n":3.14}                                                                                   | 1     | 2    |
      | WCG23 | a boolean                         | boolean    | "jsonPath":"$.flag",         | {"flag":true}                                                                                | 1     | 2    |
      | WCG23 | an array of strings               | array      | "jsonPath":"$.items",        | {"items":["one two","three"]}                                                                | 3     | 4    |
      | WCG23 | an object with content            | object     | "jsonPath":"$.msg",          | {"msg":{"role":"user","content":"one two"}}                                                  | 2     | 3    |

  # WCG24: A jsonPath that cannot be read (invalid syntax, or a field the body does not have) is
  # accepted when the API is created. A request then gets 422 with the actionReason "Error
  # extracting value from JSONPath" and never reaches the upstream; the gateway keeps serving the
  # API's other operation.
  Scenario Outline: WCG24 A jsonPath that cannot be read refuses the request (<case>)
    Given I generate a unique value from "wcg-bad-path-<key>" and store it as "apiName"
    And I generate a unique API version from "wcg-bad-path-<key>" and store it as "apiVersion"
    And I generate a unique API context from "/wcg-bad-path-<key>" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}             |
      | name                   | ${CTX:apiName}                        |
      | spec.displayName       | ${CTX:apiName}                        |
      | spec.version           | ${CTX:apiVersion}                     |
      | spec.context           | ${CTX:apiContext}/$version            |
      | spec.upstream.main.url | ${CTX:captureUpstream}/${CTX:apiName} |
      | spec.operations        | [{"method":"GET","path":"/ready"},{"method":"POST","path":"/chat","policies":[{"name":"word-count-guardrail","version":"v1","params":{"request":{"min":1,"max":10,"jsonPath":"<path>"}}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/ready" until status 200
    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"text":"one two"}
      """
    Then the response status code should be 422
    And the JSON response field "type" should be "WORD_COUNT_GUARDRAIL"
    And the JSON response field "message.direction" should be "REQUEST"
    And the JSON response field "message.actionReason" should be "Error extracting value from JSONPath"
    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:apiName}/chat"
    Then the response status code should be 204
    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/ready"
    Then the response status code should be 200

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/ready" until status 404

    Examples:
      | case            | key     | path                |
      | invalid syntax  | syntax  | $[                  |
      | a missing field | missing | $.nonexistent.field |
