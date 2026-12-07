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
Feature: Sentence count guardrail rejections
  As an API developer
  I want a refused request or reply answered with the guardrail's own error
  So that clients and analytics can tell a guardrail rejection from any other failure

  # Most scenarios use the testbench LLM mock (http://testbench:3008) as the upstream. Under
  # /scripted/ it answers with exactly what the request scripts in its x_testbench_reply field, so
  # one request sets both the prompt the request flow counts ($.prompt) and the reply the response
  # flow counts (the default $.choices[0].message.content). Each API also has GET /__readiness
  # without the policy, polled until the API is deployed.
  #
  # SCG21's upstream is the testbench capture service (${CTX:captureUpstream}/<API name>). It
  # answers 200 to any request, and its /test/captured query answers 204 for a path that never
  # received a request. That API is polled on GET /ready, which has no policy. The two plain-text
  # scenarios near the end use the testbench backend (http://testbench:3000) and poll GET /get
  # instead.
  #
  # A rejection is a 422 with the JSON body {"type":"SENTENCE_COUNT_GUARDRAIL","message":{...}};
  # message.direction names the side that was refused (REQUEST or RESPONSE).

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"
    And I resolve the "capture" service URL at "" and store it as "captureUpstream"

  # SCG21: A request over the limit is answered by the gateway with 422 and never reaches the
  # upstream: the capture service has no record of it. The reply must match the error response
  # recorded from the policy (resources/expected-error-responses), so any change a client could
  # observe fails. A request within the limit reaches the upstream, which shows the capture check
  # can see a request that arrives.
  Scenario: A request over the limit is refused before the upstream
    Given I generate a unique value from "scg-request-blocked" and store it as "apiName"
    And I generate a unique API version from "scg-request-blocked" and store it as "apiVersion"
    And I generate a unique API context from "/scg-request-blocked" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}                                                                                                                                                                                                                                                                                                                         |
      | name                   | ${CTX:apiName}                                                                                                                                                                                                                                                                                                                                    |
      | spec.displayName       | ${CTX:apiName}                                                                                                                                                                                                                                                                                                                                    |
      | spec.version           | ${CTX:apiVersion}                                                                                                                                                                                                                                                                                                                                 |
      | spec.context           | ${CTX:apiContext}/$version                                                                                                                                                                                                                                                                                                                        |
      | spec.upstream.main.url | ${CTX:captureUpstream}/${CTX:apiName}                                                                                                                                                                                                                                                                                                             |
      | spec.operations        | [{"method":"GET","path":"/ready"},{"method":"POST","path":"/chat","policies":[{"name":"sentence-count-guardrail","version":"v1","params":{"request":{"min":1,"max":2,"jsonPath":""}}}]},{"method":"POST","path":"/allowed","policies":[{"name":"sentence-count-guardrail","version":"v1","params":{"request":{"min":1,"max":2,"jsonPath":""}}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/ready" until status 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      One. Two. Three. Four.
      """
    Then the response status code should be 422
    And the response should match the expected error response "sentence-count-guardrail-request-max"
    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:apiName}/chat"
    Then the response status code should be 204

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/allowed" with body:
      """
      One. Two.
      """
    Then the response status code should be 200
    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:apiName}/allowed"
    Then the response status code should be 200

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/ready" until status 404

  # SCG22: A reply over the limit is replaced: the client gets 422 with the guardrail's JSON error
  # for the RESPONSE direction instead of the upstream's reply, and none of the reply's text. The
  # reply must match the error response recorded from the policy.
  Scenario: A reply over the limit is replaced with 422
    Given I generate a unique value from "scg-response-blocked" and store it as "apiName"
    And I generate a unique API version from "scg-response-blocked" and store it as "apiVersion"
    And I generate a unique API context from "/scg-response-blocked" and store it as "apiContext"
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
      {"x_testbench_reply":{"body":{"choices":[{"message":{"content":"Upstream secret reply. Second. Third."}}]}}}
      """
    Then the response status code should be 422
    And the response header "Content-Type" should be "application/json"
    And the JSON response field "type" should be "SENTENCE_COUNT_GUARDRAIL"
    And the JSON response field "message.action" should be "GUARDRAIL_INTERVENED"
    And the JSON response field "message.interveningGuardrail" should be "sentence-count-guardrail"
    And the JSON response field "message.direction" should be "RESPONSE"
    And the JSON response field "message.actionReason" should be "Violation of applied sentence count constraints detected"
    And the JSON response field "message.assessments" should not exist
    And the response body should not contain "Upstream secret reply"
    And the response should match the expected error response "sentence-count-guardrail-response-max"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/__readiness" until status 404

  # SCG23: With showAssessment on, the 422 also explains the rule in message.assessments: the
  # allowed range, or the excluded range with invert. The other fields of the error are the same as
  # without it.
  Scenario Outline: showAssessment explains the rule in the rejection (<case>)
    Given I generate a unique value from "scg-assess-<key>" and store it as "apiName"
    And I generate a unique API version from "scg-assess-<key>" and store it as "apiVersion"
    And I generate a unique API context from "/scg-assess-<key>" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}                                                                                                                                            |
      | name                   | ${CTX:apiName}                                                                                                                                                       |
      | spec.displayName       | ${CTX:apiName}                                                                                                                                                       |
      | spec.version           | ${CTX:apiVersion}                                                                                                                                                    |
      | spec.context           | ${CTX:apiContext}/$version                                                                                                                                           |
      | spec.upstream.main.url | http://testbench:3008                                                                                                                                                |
      | spec.operations        | [{"method":"GET","path":"/__readiness"},{"method":"POST","path":"/scripted/chat","policies":[{"name":"sentence-count-guardrail","version":"v1","params":<params>}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/__readiness" until status 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/scripted/chat" with body:
      """
      <body>
      """
    Then the response status code should be 422
    And the JSON response field "type" should be "SENTENCE_COUNT_GUARDRAIL"
    And the JSON response field "message.action" should be "GUARDRAIL_INTERVENED"
    And the JSON response field "message.interveningGuardrail" should be "sentence-count-guardrail"
    And the JSON response field "message.direction" should be "<direction>"
    And the JSON response field "message.actionReason" should be "Violation of applied sentence count constraints detected"
    And the JSON response field "message.assessments" should be "<assessment>"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/__readiness" until status 404

    Examples:
      | case             | key     | params                                                                                  | body                                                                                                     | direction | assessment                                                                                                 |
      | request          | req     | {"request":{"min":1,"max":2,"jsonPath":"$.prompt","showAssessment":true}}               | {"prompt":"One. Two. Three.","x_testbench_reply":{"body":{"choices":[{"message":{"content":"Fine."}}]}}} | REQUEST   | Violation of sentence count detected. Expected sentence count to be between 1 and 2 sentences.             |
      | response         | resp    | {"response":{"enabled":true,"min":1,"max":2,"showAssessment":true}}                     | {"x_testbench_reply":{"body":{"choices":[{"message":{"content":"One. Two. Three."}}]}}}                  | RESPONSE  | Violation of sentence count detected. Expected sentence count to be between 1 and 2 sentences.             |
      | inverted request | req-inv | {"request":{"min":1,"max":2,"jsonPath":"$.prompt","invert":true,"showAssessment":true}} | {"prompt":"One. Two.","x_testbench_reply":{"body":{"choices":[{"message":{"content":"Fine."}}]}}}        | REQUEST   | Violation of sentence count detected. Expected sentence count to be outside the range of 1 to 2 sentences. |

  # SCG23: With showAssessment off (the default, or set to false), the 422 has the same fields
  # without message.assessments.
  Scenario Outline: Without showAssessment the rejection has no assessment (<case>)
    Given I generate a unique value from "scg-no-assess-<key>" and store it as "apiName"
    And I generate a unique API version from "scg-no-assess-<key>" and store it as "apiVersion"
    And I generate a unique API context from "/scg-no-assess-<key>" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}                                                                                                                                            |
      | name                   | ${CTX:apiName}                                                                                                                                                       |
      | spec.displayName       | ${CTX:apiName}                                                                                                                                                       |
      | spec.version           | ${CTX:apiVersion}                                                                                                                                                    |
      | spec.context           | ${CTX:apiContext}/$version                                                                                                                                           |
      | spec.upstream.main.url | http://testbench:3008                                                                                                                                                |
      | spec.operations        | [{"method":"GET","path":"/__readiness"},{"method":"POST","path":"/scripted/chat","policies":[{"name":"sentence-count-guardrail","version":"v1","params":<params>}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/__readiness" until status 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/scripted/chat" with body:
      """
      <body>
      """
    Then the response status code should be 422
    And the JSON response field "type" should be "SENTENCE_COUNT_GUARDRAIL"
    And the JSON response field "message.direction" should be "<direction>"
    And the JSON response field "message.actionReason" should be "Violation of applied sentence count constraints detected"
    And the JSON response field "message.assessments" should not exist

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/__readiness" until status 404

    Examples:
      | case                 | key       | params                                                                     | body                                                                                                     | direction |
      | request, set false   | req-false | {"request":{"min":1,"max":2,"jsonPath":"$.prompt","showAssessment":false}} | {"prompt":"One. Two. Three.","x_testbench_reply":{"body":{"choices":[{"message":{"content":"Fine."}}]}}} | REQUEST   |
      | response, by default | resp      | {"response":{"enabled":true,"min":1,"max":2}}                              | {"x_testbench_reply":{"body":{"choices":[{"message":{"content":"One. Two. Three."}}]}}}                  | RESPONSE  |

  # SCG23: A plain-text request over the limit with showAssessment on is refused with 422. The body
  # has the guardrail's type, action, name and direction, and includes assessments. The upstream is
  # the testbench backend (http://testbench:3000), which answers 200 to any request that reaches it.
  Scenario: Blocked response carries the complete guardrail error contract
    Given I generate a unique value from "scg-error-structure" and store it as "apiName"
    And I generate a unique API version from "scg-error-structure" and store it as "apiVersion"
    And I generate a unique API context from "/scg-error-structure" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}                                                                                                                                                                                        |
      | name                   | ${CTX:apiName}                                                                                                                                                                                                   |
      | spec.displayName       | ${CTX:apiName}                                                                                                                                                                                                   |
      | spec.version           | ${CTX:apiVersion}                                                                                                                                                                                                |
      | spec.context           | ${CTX:apiContext}/$version                                                                                                                                                                                       |
      | spec.upstream.main.url | http://testbench:3000                                                                                                                                                                                            |
      | spec.operations        | [{"method":"GET","path":"/get"},{"method":"POST","path":"/validate","policies":[{"name":"sentence-count-guardrail","version":"v1","params":{"request":{"min":1,"max":2,"jsonPath":"","showAssessment":true}}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get" until status 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/validate" with body:
      """
      First sentence. Second sentence. Third sentence. This will fail!
      """
    Then the response status code should be 422
    And the response should be valid JSON
    And the JSON response field "type" should be "SENTENCE_COUNT_GUARDRAIL"
    And the JSON response field "message.action" should be "GUARDRAIL_INTERVENED"
    And the JSON response field "message.interveningGuardrail" should be "sentence-count-guardrail"
    And the JSON response field "message.direction" should be "REQUEST"
    And the response body should contain "assessments"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get" until status 404

  # SCG23: A plain-text request over the limit with showAssessment on is refused with 422, and the
  # body mentions sentences. The upstream is the testbench backend (http://testbench:3000), which
  # answers 200 to any request that reaches it.
  Scenario: Blocked response includes the assessment detail when showAssessment is enabled
    Given I generate a unique value from "scg-assessment" and store it as "apiName"
    And I generate a unique API version from "scg-assessment" and store it as "apiVersion"
    And I generate a unique API context from "/scg-assessment" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}                                                                                                                                                                                        |
      | name                   | ${CTX:apiName}                                                                                                                                                                                                   |
      | spec.displayName       | ${CTX:apiName}                                                                                                                                                                                                   |
      | spec.version           | ${CTX:apiVersion}                                                                                                                                                                                                |
      | spec.context           | ${CTX:apiContext}/$version                                                                                                                                                                                       |
      | spec.upstream.main.url | http://testbench:3000                                                                                                                                                                                            |
      | spec.operations        | [{"method":"GET","path":"/get"},{"method":"POST","path":"/validate","policies":[{"name":"sentence-count-guardrail","version":"v1","params":{"request":{"min":1,"max":2,"jsonPath":"","showAssessment":true}}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get" until status 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/validate" with body:
      """
      First. Second. Third. Fourth. This exceeds the max of two sentences!
      """
    Then the response status code should be 422
    And the response should be valid JSON
    And the response body should contain "sentence"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get" until status 404

  # SCG34: A rejection marks the request's analytics event with isGuardrailHit and the guardrail's
  # name. A request the gateway answers itself is recorded under the API's context, without the
  # operation path; a replaced reply is recorded under the operation's full path.
  Scenario Outline: A rejection is recorded in analytics as a guardrail hit (<case>)
    Given I generate a unique value from "scg-analytics-<key>" and store it as "apiName"
    And I generate a unique API version from "scg-analytics-<key>" and store it as "apiVersion"
    And I generate a unique API context from "/scg-analytics-<key>" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}                                                                                                                                            |
      | name                   | ${CTX:apiName}                                                                                                                                                       |
      | spec.displayName       | ${CTX:apiName}                                                                                                                                                       |
      | spec.version           | ${CTX:apiVersion}                                                                                                                                                    |
      | spec.context           | ${CTX:apiContext}/$version                                                                                                                                           |
      | spec.upstream.main.url | http://testbench:3008                                                                                                                                                |
      | spec.operations        | [{"method":"GET","path":"/__readiness"},{"method":"POST","path":"/scripted/chat","policies":[{"name":"sentence-count-guardrail","version":"v1","params":<params>}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/__readiness" until status 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/scripted/chat" with body:
      """
      <body>
      """
    Then the response status code should be 422
    And the latest analytics event for path "<eventPath>" should have metadata field "isGuardrailHit" with value "true"
    And the latest analytics event for path "<eventPath>" should have metadata field "guardrailName" with value "sentence-count-guardrail"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/__readiness" until status 404

    Examples:
      | case     | key  | params                                              | body                                                                                                     | eventPath                                         |
      | request  | req  | {"request":{"min":1,"max":2,"jsonPath":"$.prompt"}} | {"prompt":"One. Two. Three.","x_testbench_reply":{"body":{"choices":[{"message":{"content":"Fine."}}]}}} | ${CTX:apiContext}/${CTX:apiVersion}               |
      | response | resp | {"response":{"enabled":true,"min":1,"max":2}}       | {"x_testbench_reply":{"body":{"choices":[{"message":{"content":"One. Two. Three."}}]}}}                  | ${CTX:apiContext}/${CTX:apiVersion}/scripted/chat |
