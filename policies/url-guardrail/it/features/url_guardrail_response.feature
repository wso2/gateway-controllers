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

@url-guardrail
Feature: URL guardrail policy on responses
  As an API developer
  I want URLs in upstream responses to be validated
  So that clients do not receive invalid or unreachable URLs

  # Response validation of ordinary (not streamed) replies, alone and together with request
  # validation. A "response" object turns response validation on, since "enabled" defaults to true
  # there. Most scenarios use the LLM mock, which replies with the body named in the request's
  # x_testbench_reply field.

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"

  # Request validation stays off, its default, so only the reply is checked.
  Scenario Outline: Configure response-only validation or omit flow settings (<case>)
    Given I generate a unique value from "ug-response-only" and store it as "apiName"
    And I generate a unique API version from "ug-response-only" and store it as "apiVersion"
    And I generate a unique API context from "/ug-response-only" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3008/scripted |
      | spec.operations        | [{"method":"GET","path":"/get"},{"method":"POST","path":"/chat","policies":[{"name":"url-guardrail","version":"v1","params":<params>}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" until status 200 with body:
      """
      {"messages":[{"role":"user","content":"hello"}],"x_testbench_reply":{"body":{"choices":[{"message":{"role":"assistant","content":"ready"}}]}}}
      """

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"messages":[{"role":"user","content":"see http://ug-unresolvable.invalid/x"}],"x_testbench_reply":{"body":{"choices":[{"message":{"role":"assistant","content":"hello"}}]}}}
      """
    Then the response status code should be 200
    And the JSON response field "choices[0].message.content" should be "hello"

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"messages":[{"role":"user","content":"hello"}],"x_testbench_reply":{"body":{"choices":[{"message":{"role":"assistant","content":"see http://ug-unresolvable.invalid/x"}}]}}}
      """
    Then the response status code should be 422
    And the JSON response field "type" should be "URL_GUARDRAIL"
    And the JSON response field "message.actionReason" should be "Violation of url validity detected."
    And the JSON response field "message.direction" should be "RESPONSE"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get" until status 404

    Examples:
      | case                      | params                         |
      | response-only             | {"response":{"enabled":true}}  |
      | response settings omitted | {"response":{}}                |

  # The upstream is the capture service, which answers /clean and /bad-reply with the replies
  # stored for them. Only the reply for /bad-reply names a URL, the 404 one.
  Scenario: Configure both request and response validation
    Given I generate a unique value from "ug-both-flows" and store it as "apiName"
    And I generate a unique API version from "ug-both-flows" and store it as "apiVersion"
    And I generate a unique API context from "/ug-both-flows" and store it as "apiContext"
    And I resolve the "capture" service URL at "" and store it as "captureUpstream"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | ${CTX:captureUpstream}/${CTX:apiName} |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"POST","path":"/clean","policies":[{"name":"url-guardrail","version":"v1","params":{"request":{"enabled":true,"timeout":5000},"response":{"timeout":5000}}}]},{"method":"POST","path":"/bad-reply","policies":[{"name":"url-guardrail","version":"v1","params":{"request":{"enabled":true,"timeout":5000},"response":{"timeout":5000}}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I send a "PUT" request to the "capture" service at "/test/responses?path=/${CTX:apiName}/clean" with body:
      """
      {"status":200,"contentType":"application/json","body":"{\"choices\":[{\"message\":{\"role\":\"assistant\",\"content\":\"hello\"}}]}"}
      """
    Then the response status code should be 200

    When I send a "PUT" request to the "capture" service at "/test/responses?path=/${CTX:apiName}/bad-reply" with body:
      """
      {"status":200,"contentType":"application/json","body":"{\"choices\":[{\"message\":{\"role\":\"assistant\",\"content\":\"see http://testbench:3000/x?statusCode=404\"}}]}"}
      """
    Then the response status code should be 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/clean" with body:
      """
      {"messages":[{"role":"user","content":"see http://testbench:3000/x?statusCode=404"}]}
      """
    Then the response status code should be 422
    And the JSON response field "type" should be "URL_GUARDRAIL"
    And the JSON response field "message.actionReason" should be "Violation of url validity detected."
    And the JSON response field "message.direction" should be "REQUEST"

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/bad-reply" with body:
      """
      {"messages":[{"role":"user","content":"hello"}]}
      """
    Then the response status code should be 422
    And the JSON response field "type" should be "URL_GUARDRAIL"
    And the JSON response field "message.actionReason" should be "Violation of url validity detected."
    And the JSON response field "message.direction" should be "RESPONSE"

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/clean" with body:
      """
      {"messages":[{"role":"user","content":"hello"}]}
      """
    Then the response status code should be 200
    And the JSON response field "choices[0].message.content" should be "hello"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  Scenario: Trigger a response-side violation
    Given I generate a unique value from "ug-resp-block" and store it as "apiName"
    And I generate a unique API version from "ug-resp-block" and store it as "apiVersion"
    And I generate a unique API context from "/ug-resp-block" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3008/scripted |
      | spec.operations        | [{"method":"GET","path":"/get"},{"method":"POST","path":"/chat","policies":[{"name":"url-guardrail","version":"v1","params":{"response":{"timeout":5000}}}]}] |
    Then the resource creation response should indicate successful deployment

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" until status 200 with body:
      """
      {"messages":[{"role":"user","content":"hello"}],"x_testbench_reply":{"body":{"choices":[{"message":{"role":"assistant","content":"see http://testbench:3000/health"}}]}}}
      """
    Then the JSON response field "choices[0].message.content" should be "see http://testbench:3000/health"

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"messages":[{"role":"user","content":"hello"}],"x_testbench_reply":{"body":{"choices":[{"message":{"role":"assistant","content":"ug-reply-marker see http://testbench:3000/x?statusCode=404"}}]}}}
      """
    Then the response status code should be 422
    And the JSON response field "type" should be "URL_GUARDRAIL"
    And the JSON response field "message.actionReason" should be "Violation of url validity detected."
    And the JSON response field "message.direction" should be "RESPONSE"
    And the response body should not contain "ug-reply-marker"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get" until status 404

  # A violation found in a response has an analytics event under the operation's path.
  Scenario: Trigger a violation with analytics enabled (response violation)
    Given I generate a unique value from "ug-analytics-resp" and store it as "apiName"
    And I generate a unique API version from "ug-analytics-resp" and store it as "apiVersion"
    And I generate a unique API context from "/ug-analytics-resp" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3008/scripted |
      | spec.operations        | [{"method":"GET","path":"/get"},{"method":"POST","path":"/chat","policies":[{"name":"url-guardrail","version":"v1","params":{"response":{"timeout":5000}}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" until status 200 with body:
      """
      {"messages":[{"role":"user","content":"hello"}],"x_testbench_reply":{"body":{"choices":[{"message":{"role":"assistant","content":"ready"}}]}}}
      """

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"messages":[{"role":"user","content":"hello"}],"x_testbench_reply":{"body":{"choices":[{"message":{"role":"assistant","content":"see http://testbench:3000/x?statusCode=404"}}]}}}
      """
    Then the response status code should be 422
    And the JSON response field "type" should be "URL_GUARDRAIL"
    And the JSON response field "message.actionReason" should be "Violation of url validity detected."
    And the JSON response field "message.direction" should be "RESPONSE"
    And the latest analytics event for path "${CTX:apiContext}/${CTX:apiVersion}/chat" should have metadata field "isGuardrailHit" with value "true"
    And the latest analytics event for path "${CTX:apiContext}/${CTX:apiVersion}/chat" should have metadata field "guardrailName" with value "url-guardrail"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get" until status 404

  # The reply has no value at the response JSONPath, so it cannot be read. showAssessment is on, so
  # the error names the missing key.
  Scenario: Configure a JSONPath that does not exist (response)
    Given I generate a unique value from "ug-resp-invalid-path" and store it as "apiName"
    And I generate a unique API version from "ug-resp-invalid-path" and store it as "apiVersion"
    And I generate a unique API context from "/ug-resp-invalid-path" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3008/scripted |
      | spec.operations        | [{"method":"GET","path":"/get"},{"method":"POST","path":"/chat","policies":[{"name":"url-guardrail","version":"v1","params":{"response":{"jsonPath":"$.nonexistent.field","showAssessment":true,"timeout":5000}}}]}] |
    Then the resource creation response should indicate successful deployment

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" until status 200 with body:
      """
      {"messages":[{"role":"user","content":"hello"}],"x_testbench_reply":{"body":{"nonexistent":{"field":"see http://testbench:3000/health"}}}}
      """
    Then the JSON response field "nonexistent.field" should be "see http://testbench:3000/health"

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"messages":[{"role":"user","content":"hello"}],"x_testbench_reply":{"body":{"choices":[{"message":{"role":"assistant","content":"hello"}}]}}}
      """
    Then the response status code should be 422
    And the JSON response field "type" should be "URL_GUARDRAIL"
    And the JSON response field "message.actionReason" should be "Error extracting value from JSONPath"
    And the JSON response field "message.direction" should be "RESPONSE"
    And the JSON response field "message.assessments" should be "key not found: nonexistent"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get" until status 404
