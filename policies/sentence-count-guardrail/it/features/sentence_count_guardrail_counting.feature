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
Feature: Sentence count guardrail counting and JSONPath
  As an API developer
  I want sentences counted the same way for every kind of text
  So that the configured range means what it says

  # The upstream is the testbench backend (http://testbench:3000), which answers 200 to any request
  # that reaches it. Each API also has GET /get without the policy, polled until the API is deployed.
  # Every scenario here checks the request flow; the response flow counts with the same code.
  #
  # The policy counts sentences by splitting the text on ".", "!" and "?" and counting the pieces
  # that are not empty. A count outside the range is refused with 422 and the actionReason
  # "Violation of applied sentence count constraints detected"; a value the JSONPath cannot read is
  # refused with 422 and the actionReason "Error extracting value from JSONPath".

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"

  # SCG14, SCG15, SCG16, SCG17: The request flow allows exactly <count> sentences, so a prompt
  # passes only when it counts exactly that many. Text without punctuation is one sentence;
  # repeated marks, also when spaces separate them, do not add sentences; a newline does not end a
  # sentence. A second prompt with a different count is refused, which shows the policy is checking
  # the route.
  Scenario Outline: Count sentences exactly (<case>)
    Given I generate a unique value from "scg-count-<key>" and store it as "apiName"
    And I generate a unique API version from "scg-count-<key>" and store it as "apiVersion"
    And I generate a unique API context from "/scg-count-<key>" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}                                                                                                                                                                                  |
      | name                   | ${CTX:apiName}                                                                                                                                                                                             |
      | spec.displayName       | ${CTX:apiName}                                                                                                                                                                                             |
      | spec.version           | ${CTX:apiVersion}                                                                                                                                                                                          |
      | spec.context           | ${CTX:apiContext}/$version                                                                                                                                                                                 |
      | spec.upstream.main.url | http://testbench:3000                                                                                                                                                                                      |
      | spec.operations        | [{"method":"GET","path":"/get"},{"method":"POST","path":"/chat","policies":[{"name":"sentence-count-guardrail","version":"v1","params":{"request":{"min":<count>,"max":<count>,"jsonPath":"$.prompt"}}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get" until status 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"prompt":"<text>"}
      """
    Then the response status code should be 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"prompt":"<other>"}
      """
    Then the response status code should be 422
    And the JSON response field "message.actionReason" should be "Violation of applied sentence count constraints detected"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get" until status 404

    Examples:
      | case                           | key            | count | text                                  | other     |
      | no punctuation                 | no-punct       | 1     | Hello world without any punctuation   | One. Two. |
      | three different marks          | three-marks    | 3     | One. Two! Three?                      | One. Two. |
      | repeated marks                 | repeated       | 1     | Really?!...                           | One. Two. |
      | repeated marks after each word | repeated-each  | 2     | Hello!!! World???                     | One.      |
      | lines without punctuation      | newlines       | 1     | First line\\nSecond line\\nThird line | One. Two. |
      | newline inside a sentence      | newline-inside | 2     | First part\\nsecond part. Third part. | One.      |

    # SCG16 with spaces between the marks. Known issue: a request body or a reply that is not
    # streamed counts the space-only pieces between the marks as sentences, so "Hi. . ." counts 3
    # and the first request is refused with 422. A streamed reply ignores those pieces and counts 1.
    # The counting runner skips @known-issue.
    # Known issue: https://github.com/wso2/api-platform/issues/4600
    @known-issue
    Examples:
      | case                      | key    | count | text    | other     |
      | marks separated by spaces | spaced | 1     | Hi. . . | One. Two. |

  # SCG13: An empty or whitespace-only value counts as zero sentences. Each API has two operations
  # with the same JSONPath: one allows 0-1 sentences and lets the value through, the other needs
  # exactly one and refuses it as a count violation, not as a value it could not read. Together
  # they show the count is zero. jsonPath "" counts the whole body.
  Scenario Outline: An empty or whitespace-only value counts as zero sentences (<case>)
    Given I generate a unique value from "scg-zero-<key>" and store it as "apiName"
    And I generate a unique API version from "scg-zero-<key>" and store it as "apiVersion"
    And I generate a unique API context from "/scg-zero-<key>" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}                                                                                                                                                                                                                                                                                                                                                      |
      | name                   | ${CTX:apiName}                                                                                                                                                                                                                                                                                                                                                                 |
      | spec.displayName       | ${CTX:apiName}                                                                                                                                                                                                                                                                                                                                                                 |
      | spec.version           | ${CTX:apiVersion}                                                                                                                                                                                                                                                                                                                                                              |
      | spec.context           | ${CTX:apiContext}/$version                                                                                                                                                                                                                                                                                                                                                     |
      | spec.upstream.main.url | http://testbench:3000                                                                                                                                                                                                                                                                                                                                                          |
      | spec.operations        | [{"method":"GET","path":"/get"},{"method":"POST","path":"/zero-allowed","policies":[{"name":"sentence-count-guardrail","version":"v1","params":{"request":{"min":0,"max":1,"jsonPath":"<jsonPath>"}}}]},{"method":"POST","path":"/one-needed","policies":[{"name":"sentence-count-guardrail","version":"v1","params":{"request":{"min":1,"max":1,"jsonPath":"<jsonPath>"}}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get" until status 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/zero-allowed" with body:
      """
      <body>
      """
    Then the response status code should be 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/one-needed" with body:
      """
      <body>
      """
    Then the response status code should be 422
    And the JSON response field "message.actionReason" should be "Violation of applied sentence count constraints detected"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get" until status 404

    Examples:
      | case             | key         | jsonPath | body                     |
      | empty body       | empty-body  |          |                          |
      | empty field      | empty-field | $.prompt | {"prompt":""}            |
      | whitespace field | space-field | $.prompt | {"prompt":"   \\n\\t  "} |

  # SCG18: With jsonPath "" the whole raw body, JSON syntax included, is split on the marks, so the
  # sentences of every field count together. The body has a one-sentence field and a two-sentence
  # field: the whole body is over the limit of two and is refused, while an operation that reads
  # only $.b lets the same body through. A small JSON body is accepted by the whole-body operation,
  # which shows a JSON body is not refused as such.
  Scenario: An empty JSONPath counts the whole JSON body
    Given I generate a unique value from "scg-whole-body" and store it as "apiName"
    And I generate a unique API version from "scg-whole-body" and store it as "apiVersion"
    And I generate a unique API context from "/scg-whole-body" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}                                                                                                                                                                                                                                                                                                                         |
      | name                   | ${CTX:apiName}                                                                                                                                                                                                                                                                                                                                    |
      | spec.displayName       | ${CTX:apiName}                                                                                                                                                                                                                                                                                                                                    |
      | spec.version           | ${CTX:apiVersion}                                                                                                                                                                                                                                                                                                                                 |
      | spec.context           | ${CTX:apiContext}/$version                                                                                                                                                                                                                                                                                                                        |
      | spec.upstream.main.url | http://testbench:3000                                                                                                                                                                                                                                                                                                                             |
      | spec.operations        | [{"method":"GET","path":"/get"},{"method":"POST","path":"/whole","policies":[{"name":"sentence-count-guardrail","version":"v1","params":{"request":{"min":1,"max":2,"jsonPath":""}}}]},{"method":"POST","path":"/field","policies":[{"name":"sentence-count-guardrail","version":"v1","params":{"request":{"min":1,"max":2,"jsonPath":"$.b"}}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get" until status 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/whole" with body:
      """
      {"a":"One.","b":"Two. Three."}
      """
    Then the response status code should be 422
    And the JSON response field "message.actionReason" should be "Violation of applied sentence count constraints detected"

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/field" with body:
      """
      {"a":"One.","b":"Two. Three."}
      """
    Then the response status code should be 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/whole" with body:
      """
      {"a":"Hi"}
      """
    Then the response status code should be 200

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get" until status 404

  # SCG19: A JSONPath counts only the field it selects. The first body keeps the selected field
  # within the range and puts many sentences in another field, and passes; the second puts too many
  # sentences in the selected field, and is refused. Without a jsonPath the request flow reads the
  # last message's content ($.messages[-1].content), so a long earlier message is ignored.
  Scenario Outline: A JSONPath counts only the selected field (<case>)
    Given I generate a unique value from "scg-path-<key>" and store it as "apiName"
    And I generate a unique API version from "scg-path-<key>" and store it as "apiVersion"
    And I generate a unique API context from "/scg-path-<key>" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}                                                                                                                                       |
      | name                   | ${CTX:apiName}                                                                                                                                                  |
      | spec.displayName       | ${CTX:apiName}                                                                                                                                                  |
      | spec.version           | ${CTX:apiVersion}                                                                                                                                               |
      | spec.context           | ${CTX:apiContext}/$version                                                                                                                                      |
      | spec.upstream.main.url | http://testbench:3000                                                                                                                                           |
      | spec.operations        | [{"method":"GET","path":"/get"},{"method":"POST","path":"/chat","policies":[{"name":"sentence-count-guardrail","version":"v1","params":{"request":<params>}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get" until status 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      <passing>
      """
    Then the response status code should be 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      <refused>
      """
    Then the response status code should be 422
    And the JSON response field "message.actionReason" should be "Violation of applied sentence count constraints detected"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get" until status 404

    Examples:
      | case            | key     | params                                        | passing                                                                                                                                                                         | refused                                                                                                                         |
      | top-level field | top     | {"min":1,"max":5,"jsonPath":"$.message"}      | {"message":"Hello there. How are you?","metadata":"This field has many sentences. One here. Two here. Three here. Four here. But should be ignored."}                           | {"message":"First. Second. Third. Fourth. Fifth. Sixth. This exceeds the limit!","metadata":"short"}                            |
      | nested field    | nested  | {"min":1,"max":3,"jsonPath":"$.data.content"} | {"data":{"content":"Short message. Just two sentences.","timestamp":"2025-01-01"},"metadata":"This outer field has many sentences. But should be ignored. Completely ignored."} | {"data":{"content":"First sentence. Second sentence. Third sentence. Fourth sentence. This exceeds!","timestamp":"2025-01-01"}} |
      | default path    | default | {"min":1,"max":2}                             | {"messages":[{"role":"system","content":"One. Two. Three. Four."},{"role":"user","content":"Hello. Thanks."}]}                                                                  | {"messages":[{"role":"system","content":"One."},{"role":"user","content":"One. Two. Three."}]}                                  |

  # SCG20: When the JSONPath cannot read a value (the field is missing, the path is malformed, an
  # array index is out of range, or the body is not JSON) the request is refused with the policy's
  # own 422, not a gateway error, and the actionReason says the value could not be extracted.
  Scenario Outline: A JSONPath that cannot be read is refused predictably (<case>)
    Given I generate a unique value from "scg-bad-path-<key>" and store it as "apiName"
    And I generate a unique API version from "scg-bad-path-<key>" and store it as "apiVersion"
    And I generate a unique API context from "/scg-bad-path-<key>" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}                                                                                                                                                                             |
      | name                   | ${CTX:apiName}                                                                                                                                                                                        |
      | spec.displayName       | ${CTX:apiName}                                                                                                                                                                                        |
      | spec.version           | ${CTX:apiVersion}                                                                                                                                                                                     |
      | spec.context           | ${CTX:apiContext}/$version                                                                                                                                                                            |
      | spec.upstream.main.url | http://testbench:3000                                                                                                                                                                                 |
      | spec.operations        | [{"method":"GET","path":"/get"},{"method":"POST","path":"/validate","policies":[{"name":"sentence-count-guardrail","version":"v1","params":{"request":{"min":1,"max":10,"jsonPath":"<jsonPath>"}}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get" until status 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/validate" with body:
      """
      <body>
      """
    Then the response status code should be 422
    And the JSON response field "type" should be "SENTENCE_COUNT_GUARDRAIL"
    And the JSON response field "message.direction" should be "REQUEST"
    And the JSON response field "message.actionReason" should be "Error extracting value from JSONPath"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get" until status 404

    Examples:
      | case                  | key       | jsonPath              | body                                                                 |
      | missing field         | missing   | $.nonexistent.field   | {"message":"This field exists. But not the one we are looking for."} |
      | malformed path        | malformed | $.prompt[             | {"prompt":"Hello there."}                                            |
      | index out of range    | index     | $.messages[5].content | {"messages":[{"role":"user","content":"Hello there."}]}              |
      | body that is not JSON | not-json  | $.prompt              | Hello there. This is plain text.                                     |

  # The request flow counts a plain-text body (Content-Type text/plain) like any other: with
  # jsonPath "" a three-sentence body passes a 1-5 range and a seven-sentence body is refused. This
  # covers no spreadsheet row; it shows the content type does not change the count.
  Scenario: Plain-text content is sentence-counted the same as JSON content
    Given I generate a unique value from "scg-plaintext" and store it as "apiName"
    And I generate a unique API version from "scg-plaintext" and store it as "apiVersion"
    And I generate a unique API context from "/scg-plaintext" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}                                                                                                                                                                  |
      | name                   | ${CTX:apiName}                                                                                                                                                                             |
      | spec.displayName       | ${CTX:apiName}                                                                                                                                                                             |
      | spec.version           | ${CTX:apiVersion}                                                                                                                                                                          |
      | spec.context           | ${CTX:apiContext}/$version                                                                                                                                                                 |
      | spec.upstream.main.url | http://testbench:3000                                                                                                                                                                      |
      | spec.operations        | [{"method":"GET","path":"/get"},{"method":"POST","path":"/validate","policies":[{"name":"sentence-count-guardrail","version":"v1","params":{"request":{"min":1,"max":5,"jsonPath":""}}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get" until status 200

    When I set header "Content-Type" to "text/plain"
    And I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/validate" with body:
      """
      This is plain text. It has three sentences. All should be counted.
      """
    Then the response status code should be 200

    When I set header "Content-Type" to "text/plain"
    And I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/validate" with body:
      """
      One. Two. Three. Four. Five. Six. This exceeds the limit!
      """
    Then the response status code should be 422
    And the JSON response field "message.actionReason" should be "Violation of applied sentence count constraints detected"

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get" until status 404
