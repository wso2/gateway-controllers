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
Feature: Word count guardrail ranges and rejections
  As an API developer
  I want requests and replies outside the configured word count refused
  So that clients only exchange content of the word count the API allows

  # The upstream is the testbench LLM mock. Under /scripted/ it answers with exactly what the
  # request scripts in x_testbench_reply: a JSON body, or server-sent events flushed one by one.
  # Each API also has GET /__readiness without the policy, polled until the API is deployed.

  # WCG25's upstream is the testbench capture service (${CTX:captureUpstream}/<API name>). It
  # answers 200 with a reflection of the request, and its /test/captured query answers 204 for a
  # path that never received a request. That API is polled on GET /ready, which has no policy.

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"
    And I resolve the "capture" service URL at "" and store it as "captureUpstream"

  # WCG01, WCG06: Only an enabled flow is checked. The request flow is on by default and reads
  # $.prompt here; the response flow is off unless enabled is true, and reads the default
  # $.choices[0].message.content. A flow set to enabled false needs no range. Each row sends a
  # six-word prompt with a two-word reply, then a two-word prompt with a six-word reply; the range
  # is 1-3 words, so an enabled flow refuses its six-word side.
  Scenario Outline: Only the enabled flow is checked (<case>)
    Given I generate a unique value from "wcg-flow-<key>" and store it as "apiName"
    And I generate a unique API version from "wcg-flow-<key>" and store it as "apiVersion"
    And I generate a unique API context from "/wcg-flow-<key>" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3008      |
      | spec.operations        | [{"method":"GET","path":"/__readiness"},{"method":"POST","path":"/scripted/chat","policies":[{"name":"word-count-guardrail","version":"v1","params":<params>}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/__readiness" until status 200
    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/scripted/chat" with body:
      """
      {"prompt":"one two three four five six","x_testbench_reply":{"body":{"choices":[{"message":{"content":"short reply"}}]}}}
      """
    Then the response status code should be <longPromptStatus>
    And the JSON response field "<longPromptField>" should be "<longPromptValue>"

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/scripted/chat" with body:
      """
      {"prompt":"short prompt","x_testbench_reply":{"body":{"choices":[{"message":{"content":"one two three four five six"}}]}}}
      """
    Then the response status code should be <longReplyStatus>
    And the JSON response field "<longReplyField>" should be "<longReplyValue>"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/__readiness" until status 404

    Examples:
      | case                              | key          | params                                                                                          | longPromptStatus | longPromptField            | longPromptValue | longReplyStatus | longReplyField             | longReplyValue              |
      | request only                      | req          | {"request":{"min":1,"max":3,"jsonPath":"$.prompt"}}                                             | 422              | message.direction          | REQUEST         | 200             | choices[0].message.content | one two three four five six |
      | response only                     | resp         | {"response":{"enabled":true,"min":1,"max":3}}                                                   | 200              | choices[0].message.content | short reply     | 422             | message.direction          | RESPONSE                    |
      | both                              | both         | {"request":{"min":1,"max":3,"jsonPath":"$.prompt"},"response":{"enabled":true,"min":1,"max":3}} | 422              | message.direction          | REQUEST         | 422             | message.direction          | RESPONSE                    |
      | response range without enabled    | resp-default | {"request":{"min":1,"max":3,"jsonPath":"$.prompt"},"response":{"min":1,"max":3}}                | 422              | message.direction          | REQUEST         | 200             | choices[0].message.content | one two three four five six |
      | request disabled without a range  | req-off      | {"request":{"enabled":false},"response":{"enabled":true,"min":1,"max":3}}                       | 200              | choices[0].message.content | short reply     | 422             | message.direction          | RESPONSE                    |
      | response disabled without a range | resp-off     | {"request":{"min":1,"max":3,"jsonPath":"$.prompt"},"response":{"enabled":false}}                | 422              | message.direction          | REQUEST         | 200             | choices[0].message.content | one two three four five six |

  # WCG07, WCG08, WCG09, WCG10, WCG11, WCG12: The range 3-5 is inclusive. Without invert, 3 and 5
  # words pass and 2 and 6 words are refused with 422; with invert the same counts give the opposite
  # result. Each row checks one side (request prompt or response reply) and keeps the other side on
  # a count that passes, so the status shows the side under test.
  Scenario Outline: <id> A <side> of <words> words with invert <invert>
    Given I generate a unique value from "wcg-range-<key>" and store it as "apiName"
    And I generate a unique API version from "wcg-range-<key>" and store it as "apiVersion"
    And I generate a unique API context from "/wcg-range-<key>" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3008      |
      | spec.operations        | [{"method":"GET","path":"/__readiness"},{"method":"POST","path":"/scripted/chat","policies":[{"name":"word-count-guardrail","version":"v1","params":{"request":{"min":3,"max":5,"jsonPath":"$.prompt","invert":<invert>},"response":{"enabled":true,"min":3,"max":5,"invert":<invert>}}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/__readiness" until status 200
    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/scripted/chat" with body:
      """
      {"prompt":"<prompt>","x_testbench_reply":{"body":{"choices":[{"message":{"content":"<reply>"}}]}}}
      """
    Then the response status code should be <status>
    And the JSON response field "<field>" should be "<value>"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/__readiness" until status 404

    Examples:
      | id    | key             | invert | side     | words | prompt                      | reply                       | status | field                      | value                       |
      | WCG09 | request-2-norm  | false  | request  | 2     | one two                     | one two three four          | 422    | message.direction          | REQUEST                     |
      | WCG07 | request-3-norm  | false  | request  | 3     | one two three               | one two three four          | 200    | choices[0].message.content | one two three four          |
      | WCG08 | request-5-norm  | false  | request  | 5     | one two three four five     | one two three four          | 200    | choices[0].message.content | one two three four          |
      | WCG10 | request-6-norm  | false  | request  | 6     | one two three four five six | one two three four          | 422    | message.direction          | REQUEST                     |
      | WCG09 | response-2-norm | false  | response | 2     | one two three four          | one two                     | 422    | message.direction          | RESPONSE                    |
      | WCG07 | response-3-norm | false  | response | 3     | one two three four          | one two three               | 200    | choices[0].message.content | one two three               |
      | WCG08 | response-5-norm | false  | response | 5     | one two three four          | one two three four five     | 200    | choices[0].message.content | one two three four five     |
      | WCG10 | response-6-norm | false  | response | 6     | one two three four          | one two three four five six | 422    | message.direction          | RESPONSE                    |
      | WCG12 | request-2-inv   | true   | request  | 2     | one two                     | one                         | 200    | choices[0].message.content | one                         |
      | WCG11 | request-3-inv   | true   | request  | 3     | one two three               | one                         | 422    | message.direction          | REQUEST                     |
      | WCG11 | request-5-inv   | true   | request  | 5     | one two three four five     | one                         | 422    | message.direction          | REQUEST                     |
      | WCG12 | request-6-inv   | true   | request  | 6     | one two three four five six | one                         | 200    | choices[0].message.content | one                         |
      | WCG12 | response-2-inv  | true   | response | 2     | one                         | one two                     | 200    | choices[0].message.content | one two                     |
      | WCG11 | response-3-inv  | true   | response | 3     | one                         | one two three               | 422    | message.direction          | RESPONSE                    |
      | WCG11 | response-5-inv  | true   | response | 5     | one                         | one two three four five     | 422    | message.direction          | RESPONSE                    |
      | WCG12 | response-6-inv  | true   | response | 6     | one                         | one two three four five six | 200    | choices[0].message.content | one two three four five six |

  # WCG25: A request over the limit is answered by the gateway with 422 and never reaches the
  # upstream: the capture service has no record of it. The reply must match the error response
  # recorded from the policy (resources/expected-error-responses), so any change a client could
  # observe fails. A request within the limit reaches the upstream, which shows the capture check
  # can see a request that arrives.
  Scenario: WCG25 A request over the limit is refused before the upstream
    Given I generate a unique value from "wcg-request-blocked" and store it as "apiName"
    And I generate a unique API version from "wcg-request-blocked" and store it as "apiVersion"
    And I generate a unique API context from "/wcg-request-blocked" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}             |
      | name                   | ${CTX:apiName}                        |
      | spec.displayName       | ${CTX:apiName}                        |
      | spec.version           | ${CTX:apiVersion}                     |
      | spec.context           | ${CTX:apiContext}/$version            |
      | spec.upstream.main.url | ${CTX:captureUpstream}/${CTX:apiName} |
      | spec.operations        | [{"method":"GET","path":"/ready"},{"method":"POST","path":"/chat","policies":[{"name":"word-count-guardrail","version":"v1","params":{"request":{"min":1,"max":3,"jsonPath":""}}}]},{"method":"POST","path":"/allowed","policies":[{"name":"word-count-guardrail","version":"v1","params":{"request":{"min":1,"max":3,"jsonPath":""}}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/ready" until status 200
    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      one two three four
      """
    Then the response status code should be 422
    And the response should match the expected error response "word-count-guardrail-request-max"
    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:apiName}/chat"
    Then the response status code should be 204

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/allowed" with body:
      """
      one two three
      """
    Then the response status code should be 200
    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:apiName}/allowed"
    Then the response status code should be 200

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/ready" until status 404

  # WCG26: A reply over the limit is replaced: the client gets 422 with the guardrail's JSON error
  # for the RESPONSE direction instead of the upstream's reply, and none of the reply's text.
  Scenario: WCG26 A reply over the limit is replaced with 422
    Given I generate a unique value from "wcg-response-blocked" and store it as "apiName"
    And I generate a unique API version from "wcg-response-blocked" and store it as "apiVersion"
    And I generate a unique API context from "/wcg-response-blocked" and store it as "apiContext"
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
      {"x_testbench_reply":{"body":{"choices":[{"message":{"content":"upstream secret reply text here"}}]}}}
      """
    Then the response status code should be 422
    And the response header "Content-Type" should be "application/json"
    And the JSON response field "type" should be "WORD_COUNT_GUARDRAIL"
    And the JSON response field "message.action" should be "GUARDRAIL_INTERVENED"
    And the JSON response field "message.interveningGuardrail" should be "word-count-guardrail"
    And the JSON response field "message.direction" should be "RESPONSE"
    And the JSON response field "message.actionReason" should be "Violation of applied word count constraints detected"
    And the JSON response field "message.assessments" should not exist
    And the response body should not contain "upstream secret reply"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/__readiness" until status 404

  # WCG27: With showAssessment on, the 422 also explains the rule in message.assessments: the
  # allowed range, or the excluded range with invert. The measured word count itself is not in the
  # reply; the policy gives it only to the gateway's fault details, never to the client.
  Scenario Outline: <id> showAssessment explains the rule in the <flow> rejection
    Given I generate a unique value from "wcg-assess-<key>" and store it as "apiName"
    And I generate a unique API version from "wcg-assess-<key>" and store it as "apiVersion"
    And I generate a unique API context from "/wcg-assess-<key>" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3008      |
      | spec.operations        | [{"method":"GET","path":"/__readiness"},{"method":"POST","path":"/scripted/chat","policies":[{"name":"word-count-guardrail","version":"v1","params":<params>}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/__readiness" until status 200
    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/scripted/chat" with body:
      """
      <body>
      """
    Then the response status code should be 422
    And the JSON response field "message.direction" should be "<direction>"
    And the JSON response field "message.actionReason" should be "Violation of applied word count constraints detected"
    And the JSON response field "message.assessments" should be "<assessment>"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/__readiness" until status 404

    Examples:
      | id    | flow             | key     | params                                                                                  | body                                                                                                    | direction | assessment                                                                                     |
      | WCG27 | request          | req     | {"request":{"min":1,"max":3,"jsonPath":"$.prompt","showAssessment":true}}               | {"prompt":"one two three four","x_testbench_reply":{"body":{"choices":[{"message":{"content":"ok"}}]}}} | REQUEST   | Violation of word count detected. Expected word count to be between 1 and 3 words.             |
      | WCG27 | response         | resp    | {"response":{"enabled":true,"min":1,"max":3,"showAssessment":true}}                     | {"x_testbench_reply":{"body":{"choices":[{"message":{"content":"one two three four"}}]}}}               | RESPONSE  | Violation of word count detected. Expected word count to be between 1 and 3 words.             |
      | WCG27 | inverted request | req-inv | {"request":{"min":1,"max":3,"jsonPath":"$.prompt","invert":true,"showAssessment":true}} | {"prompt":"one two","x_testbench_reply":{"body":{"choices":[{"message":{"content":"ok"}}]}}}            | REQUEST   | Violation of word count detected. Expected word count to be outside the range of 1 to 3 words. |

  # WCG28: With showAssessment off (the default, or set to false), the 422 has the same fields
  # without message.assessments.
  Scenario Outline: WCG28 Without showAssessment the <flow> rejection has no assessment
    Given I generate a unique value from "wcg-no-assess-<key>" and store it as "apiName"
    And I generate a unique API version from "wcg-no-assess-<key>" and store it as "apiVersion"
    And I generate a unique API context from "/wcg-no-assess-<key>" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3008      |
      | spec.operations        | [{"method":"GET","path":"/__readiness"},{"method":"POST","path":"/scripted/chat","policies":[{"name":"word-count-guardrail","version":"v1","params":<params>}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/__readiness" until status 200
    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/scripted/chat" with body:
      """
      <body>
      """
    Then the response status code should be 422
    And the JSON response field "type" should be "WORD_COUNT_GUARDRAIL"
    And the JSON response field "message.direction" should be "<direction>"
    And the JSON response field "message.actionReason" should be "Violation of applied word count constraints detected"
    And the JSON response field "message.assessments" should not exist

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/__readiness" until status 404

    Examples:
      | flow     | key  | params                                                                     | body                                                                                                    | direction |
      | request  | req  | {"request":{"min":1,"max":3,"jsonPath":"$.prompt","showAssessment":false}} | {"prompt":"one two three four","x_testbench_reply":{"body":{"choices":[{"message":{"content":"ok"}}]}}} | REQUEST   |
      | response | resp | {"response":{"enabled":true,"min":1,"max":3}}                              | {"x_testbench_reply":{"body":{"choices":[{"message":{"content":"one two three four"}}]}}}               | RESPONSE  |

  # WCG45: A rejection marks the request's analytics event with isGuardrailHit and the guardrail's
  # name. A request the gateway answers itself is recorded under the API's context, without the
  # operation path; a replaced reply is recorded under <eventPath>.
  Scenario Outline: WCG45 A <flow> rejection is recorded in analytics as a guardrail hit
    Given I generate a unique value from "wcg-analytics-<key>" and store it as "apiName"
    And I generate a unique API version from "wcg-analytics-<key>" and store it as "apiVersion"
    And I generate a unique API context from "/wcg-analytics-<key>" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3008      |
      | spec.operations        | [{"method":"GET","path":"/__readiness"},{"method":"POST","path":"/scripted/chat","policies":[{"name":"word-count-guardrail","version":"v1","params":<params>}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/__readiness" until status 200
    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/scripted/chat" with body:
      """
      <body>
      """
    Then the response status code should be 422
    And the latest analytics event for path "<eventPath>" should have metadata field "isGuardrailHit" with value "true"
    And the latest analytics event for path "<eventPath>" should have metadata field "guardrailName" with value "word-count-guardrail"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/__readiness" until status 404

    Examples:
      | flow     | key  | params                                              | body                                                                                                    | eventPath                                         |
      | request  | req  | {"request":{"min":1,"max":3,"jsonPath":"$.prompt"}} | {"prompt":"one two three four","x_testbench_reply":{"body":{"choices":[{"message":{"content":"ok"}}]}}} | ${CTX:apiContext}/${CTX:apiVersion}               |
      | response | resp | {"response":{"enabled":true,"min":1,"max":3}}       | {"x_testbench_reply":{"body":{"choices":[{"message":{"content":"one two three four"}}]}}}               | ${CTX:apiContext}/${CTX:apiVersion}/scripted/chat |
