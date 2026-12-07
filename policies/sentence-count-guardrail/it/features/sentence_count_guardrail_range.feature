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
Feature: Sentence count guardrail ranges
  As an API developer
  I want requests and replies outside the configured sentence count refused
  So that clients only exchange content of the length the API allows

  # Most scenarios use the testbench LLM mock (http://testbench:3008) as the upstream. Under
  # /scripted/ it answers with exactly what the request scripts in its x_testbench_reply field, so
  # one request sets both the prompt the request flow counts ($.prompt) and the reply the response
  # flow counts (the default $.choices[0].message.content). The Scenario Outlines also give each
  # API a GET /__readiness route without the policy, polled until the API is deployed; the
  # plain-text scenarios at the end use the testbench backend and poll GET /get instead.
  #
  # The policy counts sentences by splitting the text on ".", "!" and "?" and counting the pieces
  # that are not empty, so "One. Two." is two sentences. A refusal is a 422 whose JSON body names
  # the side that was refused in message.direction (REQUEST or RESPONSE).

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"

  # SCG01, SCG06: Only an enabled flow is checked. The request flow is on by default; the response
  # flow is off unless enabled is true. A flow set to enabled false needs no range. The range is
  # 1-2 sentences. Each example sends a three-sentence prompt with a one-sentence reply, then a
  # one-sentence prompt with a three-sentence reply, so an enabled flow refuses its long side and a
  # flow that is off lets its long side through unchanged.
  Scenario Outline: Only the enabled flow is checked (<case>)
    Given I generate a unique value from "scg-flow-<key>" and store it as "apiName"
    And I generate a unique API version from "scg-flow-<key>" and store it as "apiVersion"
    And I generate a unique API context from "/scg-flow-<key>" and store it as "apiContext"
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
      {"prompt":"One. Two. Three.","x_testbench_reply":{"body":{"choices":[{"message":{"content":"Short reply."}}]}}}
      """
    Then the response status code should be <longPromptStatus>
    And the JSON response field "<longPromptField>" should be "<longPromptValue>"

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/scripted/chat" with body:
      """
      {"prompt":"Short prompt.","x_testbench_reply":{"body":{"choices":[{"message":{"content":"One. Two. Three."}}]}}}
      """
    Then the response status code should be <longReplyStatus>
    And the JSON response field "<longReplyField>" should be "<longReplyValue>"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/__readiness" until status 404

    Examples:
      | case                              | key          | params                                                                                          | longPromptStatus | longPromptField            | longPromptValue | longReplyStatus | longReplyField             | longReplyValue   |
      | request only                      | req          | {"request":{"min":1,"max":2,"jsonPath":"$.prompt"}}                                             | 422              | message.direction          | REQUEST         | 200             | choices[0].message.content | One. Two. Three. |
      | response only                     | resp         | {"response":{"enabled":true,"min":1,"max":2}}                                                   | 200              | choices[0].message.content | Short reply.    | 422             | message.direction          | RESPONSE         |
      | both                              | both         | {"request":{"min":1,"max":2,"jsonPath":"$.prompt"},"response":{"enabled":true,"min":1,"max":2}} | 422              | message.direction          | REQUEST         | 422             | message.direction          | RESPONSE         |
      | response range without enabled    | resp-default | {"request":{"min":1,"max":2,"jsonPath":"$.prompt"},"response":{"min":1,"max":2}}                | 422              | message.direction          | REQUEST         | 200             | choices[0].message.content | One. Two. Three. |
      | request disabled without a range  | req-off      | {"request":{"enabled":false},"response":{"enabled":true,"min":1,"max":2}}                       | 200              | choices[0].message.content | Short reply.    | 422             | message.direction          | RESPONSE         |
      | response disabled without a range | resp-off     | {"request":{"min":1,"max":2,"jsonPath":"$.prompt"},"response":{"enabled":false}}                | 422              | message.direction          | REQUEST         | 200             | choices[0].message.content | One. Two. Three. |

  # SCG07, SCG08, SCG09, SCG10, SCG11, SCG12: The range 2-4 is inclusive. Without invert, 2 and 4
  # sentences pass and 1 and 5 are refused with 422; with invert the same counts give the opposite
  # result, so the edges 2 and 4 are refused too. Each example checks one side (the request's
  # prompt or the response's reply) and keeps the other side on a count that passes, so the status
  # shows the side under test. A passing example also checks the reply reached the client unchanged.
  Scenario Outline: The range is inclusive and invert reverses it (<case>)
    Given I generate a unique value from "scg-range-<key>" and store it as "apiName"
    And I generate a unique API version from "scg-range-<key>" and store it as "apiVersion"
    And I generate a unique API context from "/scg-range-<key>" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}                                                                                                                                                                                                                                                                       |
      | name                   | ${CTX:apiName}                                                                                                                                                                                                                                                                                  |
      | spec.displayName       | ${CTX:apiName}                                                                                                                                                                                                                                                                                  |
      | spec.version           | ${CTX:apiVersion}                                                                                                                                                                                                                                                                               |
      | spec.context           | ${CTX:apiContext}/$version                                                                                                                                                                                                                                                                      |
      | spec.upstream.main.url | http://testbench:3008                                                                                                                                                                                                                                                                           |
      | spec.operations        | [{"method":"GET","path":"/__readiness"},{"method":"POST","path":"/scripted/chat","policies":[{"name":"sentence-count-guardrail","version":"v1","params":{"request":{"min":2,"max":4,"jsonPath":"$.prompt","invert":<invert>},"response":{"enabled":true,"min":2,"max":4,"invert":<invert>}}}]}] |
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
      | case                    | key             | invert | prompt                       | reply                             | status | field                      | value                             |
      | request of 1, normal    | request-1-norm  | false  | One.                         | One. Two. Three.                  | 422    | message.direction          | REQUEST                           |
      | request of 2, normal    | request-2-norm  | false  | One. Two.                    | One. Two. Three.                  | 200    | choices[0].message.content | One. Two. Three.                  |
      | request of 4, normal    | request-4-norm  | false  | One. Two. Three. Four.       | One. Two. Three.                  | 200    | choices[0].message.content | One. Two. Three.                  |
      | request of 5, normal    | request-5-norm  | false  | One. Two. Three. Four. Five. | One. Two. Three.                  | 422    | message.direction          | REQUEST                           |
      | response of 1, normal   | response-1-norm | false  | One. Two. Three.             | One.                              | 422    | message.direction          | RESPONSE                          |
      | response of 2, normal   | response-2-norm | false  | One. Two. Three.             | One. Two.                         | 200    | choices[0].message.content | One. Two.                         |
      | response of 4, normal   | response-4-norm | false  | One. Two. Three.             | One. Two. Three. Four.            | 200    | choices[0].message.content | One. Two. Three. Four.            |
      | response of 5, normal   | response-5-norm | false  | One. Two. Three.             | One. Two. Three. Four. Five.      | 422    | message.direction          | RESPONSE                          |
      | request of 1, inverted  | request-1-inv   | true   | One.                         | One. Two. Three. Four. Five. Six. | 200    | choices[0].message.content | One. Two. Three. Four. Five. Six. |
      | request of 2, inverted  | request-2-inv   | true   | One. Two.                    | One. Two. Three. Four. Five. Six. | 422    | message.direction          | REQUEST                           |
      | request of 4, inverted  | request-4-inv   | true   | One. Two. Three. Four.       | One. Two. Three. Four. Five. Six. | 422    | message.direction          | REQUEST                           |
      | request of 5, inverted  | request-5-inv   | true   | One. Two. Three. Four. Five. | One. Two. Three. Four. Five. Six. | 200    | choices[0].message.content | One. Two. Three. Four. Five. Six. |
      | response of 1, inverted | response-1-inv  | true   | One.                         | One.                              | 200    | choices[0].message.content | One.                              |
      | response of 2, inverted | response-2-inv  | true   | One.                         | One. Two.                         | 422    | message.direction          | RESPONSE                          |
      | response of 4, inverted | response-4-inv  | true   | One.                         | One. Two. Three. Four.            | 422    | message.direction          | RESPONSE                          |
      | response of 5, inverted | response-5-inv  | true   | One.                         | One. Two. Three. Four. Five.      | 200    | choices[0].message.content | One. Two. Three. Four. Five.      |

  # SCG10: A plain-text request body of five sentences is refused by a request flow that allows
  # one to three, and a two-sentence body passes. jsonPath "" counts the whole body. The upstream is
  # the testbench backend (http://testbench:3000), which answers 200 to any request that reaches it.
  Scenario: Request exceeding the maximum sentence count is blocked
    Given I generate a unique value from "scg-max" and store it as "apiName"
    And I generate a unique API version from "scg-max" and store it as "apiVersion"
    And I generate a unique API context from "/scg-max" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}                                                                                                                                                                  |
      | name                   | ${CTX:apiName}                                                                                                                                                                             |
      | spec.displayName       | ${CTX:apiName}                                                                                                                                                                             |
      | spec.version           | ${CTX:apiVersion}                                                                                                                                                                          |
      | spec.context           | ${CTX:apiContext}/$version                                                                                                                                                                 |
      | spec.upstream.main.url | http://testbench:3000                                                                                                                                                                      |
      | spec.operations        | [{"method":"GET","path":"/get"},{"method":"POST","path":"/validate","policies":[{"name":"sentence-count-guardrail","version":"v1","params":{"request":{"min":1,"max":3,"jsonPath":""}}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get" until status 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/validate" with body:
      """
      Hello world. This is fine.
      """
    Then the response status code should be 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/validate" with body:
      """
      One. Two. Three. Four. Five.
      """
    Then the response status code should be 422

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get" until status 404

  # SCG09: A plain-text request body of one sentence is refused by a request flow that needs at
  # least three, and a four-sentence body passes. jsonPath "" counts the whole body. The upstream is
  # the testbench backend (http://testbench:3000), which answers 200 to any request that reaches it.
  Scenario: Request below the minimum sentence count is blocked
    Given I generate a unique value from "scg-min" and store it as "apiName"
    And I generate a unique API version from "scg-min" and store it as "apiVersion"
    And I generate a unique API context from "/scg-min" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}                                                                                                                                                                    |
      | name                   | ${CTX:apiName}                                                                                                                                                                               |
      | spec.displayName       | ${CTX:apiName}                                                                                                                                                                               |
      | spec.version           | ${CTX:apiVersion}                                                                                                                                                                            |
      | spec.context           | ${CTX:apiContext}/$version                                                                                                                                                                   |
      | spec.upstream.main.url | http://testbench:3000                                                                                                                                                                        |
      | spec.operations        | [{"method":"GET","path":"/get"},{"method":"POST","path":"/validate","policies":[{"name":"sentence-count-guardrail","version":"v1","params":{"request":{"min":3,"max":100,"jsonPath":""}}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get" until status 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/validate" with body:
      """
      Only one sentence here.
      """
    Then the response status code should be 422

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/validate" with body:
      """
      First sentence. Second sentence. Third sentence. Fourth sentence.
      """
    Then the response status code should be 200

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get" until status 404
