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

@byo-guardrail
Feature: BYO guardrail policy on responses
  # The upstream replies are scripted on the capture service. A streamed reply is buffered, its
  # fragments are joined and checked once.

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"
    And I resolve the "capture" service URL at "" and store it as "captureUpstream"

  Scenario: An allow decision delivers the reply, and the service receives the reply text
    Given I generate a unique value from "byog-r-allow" and store it as "apiName"
    And I generate a unique API version from "byog-r-allow" and store it as "apiVersion"
    And I generate a unique API context from "/byog-r-allow" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | ${CTX:captureUpstream}/${CTX:apiName}/up |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"POST","path":"/chat","policies":[{"name":"byo-guardrail","version":"v0","params":{"endpoint":"${CTX:captureUpstream}/${CTX:apiName}/guard","response":{}}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200
    When I send a "PUT" request to the "capture" service at "/test/responses?path=/${CTX:apiName}/guard" with body:
      """
      {"status":200,"contentType":"application/json","body":"{\"action\":\"allow\"}"}
      """
    Then the response status code should be 200
    When I send a "PUT" request to the "capture" service at "/test/responses?path=/${CTX:apiName}/up/chat" with body:
      """
      {"status":200,"contentType":"application/json","body":"{\"choices\":[{\"message\":{\"role\":\"assistant\",\"content\":\"byog-reply\"}}]}"}
      """
    Then the response status code should be 200
    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"model":"m1","messages":[{"role":"user","content":"hello"}]}
      """
    Then the response status code should be 200
    And the JSON response field "choices[0].message.content" should be "byog-reply"
    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:apiName}/guard" until status 200
    Then the captured guardrail request should be:
      """
      {"contractVersion":"v1","inputType":"response","texts":["byog-reply"],"metadata":{"apiName":"${CTX:apiName}","apiVersion":"${CTX:apiVersion}"}}
      """
    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  Scenario: A block decision replaces the reply
    Given I generate a unique value from "byog-r-block" and store it as "apiName"
    And I generate a unique API version from "byog-r-block" and store it as "apiVersion"
    And I generate a unique API context from "/byog-r-block" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | ${CTX:captureUpstream}/${CTX:apiName}/up |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"POST","path":"/chat","policies":[{"name":"byo-guardrail","version":"v0","params":{"endpoint":"${CTX:captureUpstream}/${CTX:apiName}/guard","response":{}}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200
    When I send a "PUT" request to the "capture" service at "/test/responses?path=/${CTX:apiName}/guard" with body:
      """
      {"status":200,"contentType":"application/json","body":"{\"action\":\"block\",\"reason\":\"byog-block-reason\"}"}
      """
    Then the response status code should be 200
    When I send a "PUT" request to the "capture" service at "/test/responses?path=/${CTX:apiName}/up/chat" with body:
      """
      {"status":200,"contentType":"application/json","body":"{\"choices\":[{\"message\":{\"role\":\"assistant\",\"content\":\"byog-leak\"}}]}"}
      """
    Then the response status code should be 200
    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"model":"m1","messages":[{"role":"user","content":"hello"}]}
      """
    Then the response status code should be 422
    And the JSON response field "type" should be "BYO_GUARDRAIL"
    And the JSON response field "message.action" should be "GUARDRAIL_INTERVENED"
    And the JSON response field "message.interveningGuardrail" should be "BYO Guardrail"
    And the JSON response field "message.actionReason" should be "Violation of guardrail detected."
    And the JSON response field "message.direction" should be "RESPONSE"
    And the response body should not contain "byog-leak"
    And the response should match the expected error response "byo-guardrail-response-block"
    And the latest analytics event for path "${CTX:apiContext}/${CTX:apiVersion}/chat" should have metadata field "isGuardrailHit" with value "true"
    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  Scenario: A modify decision rewrites the reply text
    Given I generate a unique value from "byog-r-modify" and store it as "apiName"
    And I generate a unique API version from "byog-r-modify" and store it as "apiVersion"
    And I generate a unique API context from "/byog-r-modify" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | ${CTX:captureUpstream}/${CTX:apiName}/up |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"POST","path":"/chat","policies":[{"name":"byo-guardrail","version":"v0","params":{"endpoint":"${CTX:captureUpstream}/${CTX:apiName}/guard","response":{}}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200
    When I send a "PUT" request to the "capture" service at "/test/responses?path=/${CTX:apiName}/guard" with body:
      """
      {"status":200,"contentType":"application/json","body":"{\"action\":\"modify\",\"texts\":[\"byog-masked\"]}"}
      """
    Then the response status code should be 200
    When I send a "PUT" request to the "capture" service at "/test/responses?path=/${CTX:apiName}/up/chat" with body:
      """
      {"status":200,"contentType":"application/json","body":"{\"choices\":[{\"message\":{\"role\":\"assistant\",\"content\":\"byog-original\"}}]}"}
      """
    Then the response status code should be 200
    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"model":"m1","messages":[{"role":"user","content":"hello"}]}
      """
    Then the response status code should be 200
    And the JSON response field "choices[0].message.content" should be "byog-masked"
    And the response body should not contain "byog-original"
    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  Scenario: Both phases are checked on the same operation
    Given I generate a unique value from "byog-both" and store it as "apiName"
    And I generate a unique API version from "byog-both" and store it as "apiVersion"
    And I generate a unique API context from "/byog-both" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | ${CTX:captureUpstream}/${CTX:apiName}/up |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"POST","path":"/chat","policies":[{"name":"byo-guardrail","version":"v0","params":{"endpoint":"${CTX:captureUpstream}/${CTX:apiName}/guard","request":{},"response":{}}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200
    When I send a "PUT" request to the "capture" service at "/test/responses?path=/${CTX:apiName}/guard" with body:
      """
      {"status":200,"contentType":"application/json","body":"{\"action\":\"allow\"}"}
      """
    Then the response status code should be 200
    When I send a "PUT" request to the "capture" service at "/test/responses?path=/${CTX:apiName}/up/chat" with body:
      """
      {"status":200,"contentType":"application/json","body":"{\"choices\":[{\"message\":{\"role\":\"assistant\",\"content\":\"byog-out\"}}]}"}
      """
    Then the response status code should be 200
    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"model":"m1","messages":[{"role":"user","content":"byog-in"}]}
      """
    Then the response status code should be 200
    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:apiName}/guard" until status 200
    Then the captured guardrail request should be:
      """
      {"contractVersion":"v1","inputType":"response","texts":["byog-out"],"metadata":{"apiName":"${CTX:apiName}","apiVersion":"${CTX:apiVersion}"}}
      """
    When I send a "PUT" request to the "capture" service at "/test/responses?path=/${CTX:apiName}/guard" with body:
      """
      {"status":200,"contentType":"application/json","body":"{\"action\":\"block\",\"reason\":\"byog-block-reason\"}"}
      """
    Then the response status code should be 200
    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"model":"m1","messages":[{"role":"user","content":"byog-in"}]}
      """
    Then the response status code should be 422
    And the JSON response field "type" should be "BYO_GUARDRAIL"
    And the JSON response field "message.action" should be "GUARDRAIL_INTERVENED"
    And the JSON response field "message.interveningGuardrail" should be "BYO Guardrail"
    And the JSON response field "message.actionReason" should be "Violation of guardrail detected."
    And the JSON response field "message.direction" should be "REQUEST"
    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  Scenario: A disabled phase is not checked
    Given I generate a unique value from "byog-disabled" and store it as "apiName"
    And I generate a unique API version from "byog-disabled" and store it as "apiVersion"
    And I generate a unique API context from "/byog-disabled" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | ${CTX:captureUpstream}/${CTX:apiName}/up |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"POST","path":"/request-only","policies":[{"name":"byo-guardrail","version":"v0","params":{"endpoint":"${CTX:captureUpstream}/${CTX:apiName}/guard","request":{}}}]},{"method":"POST","path":"/response-only","policies":[{"name":"byo-guardrail","version":"v0","params":{"endpoint":"${CTX:captureUpstream}/${CTX:apiName}/guard","request":{"enabled":false},"response":{}}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200
    When I send a "PUT" request to the "capture" service at "/test/responses?path=/${CTX:apiName}/guard" with body:
      """
      {"status":200,"contentType":"application/json","body":"{\"action\":\"allow\"}"}
      """
    Then the response status code should be 200
    When I send a "PUT" request to the "capture" service at "/test/responses?path=/${CTX:apiName}/up/request-only" with body:
      """
      {"status":200,"contentType":"application/json","body":"{\"choices\":[{\"message\":{\"role\":\"assistant\",\"content\":\"reply-a\"}}]}"}
      """
    Then the response status code should be 200
    When I send a "PUT" request to the "capture" service at "/test/responses?path=/${CTX:apiName}/up/response-only" with body:
      """
      {"status":200,"contentType":"application/json","body":"{\"choices\":[{\"message\":{\"role\":\"assistant\",\"content\":\"reply-b\"}}]}"}
      """
    Then the response status code should be 200
    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/request-only" with body:
      """
      {"model":"m1","messages":[{"role":"user","content":"byog-only-request"}]}
      """
    Then the response status code should be 200
    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:apiName}/guard" until status 200
    Then the captured guardrail request should be:
      """
      {"contractVersion":"v1","inputType":"request","texts":["byog-only-request"],"metadata":{"apiName":"${CTX:apiName}","apiVersion":"${CTX:apiVersion}"}}
      """
    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/response-only" with body:
      """
      {"model":"m1","messages":[{"role":"user","content":"byog-never-sent"}]}
      """
    Then the response status code should be 200
    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:apiName}/guard" until status 200
    Then the captured guardrail request should be:
      """
      {"contractVersion":"v1","inputType":"response","texts":["reply-b"],"metadata":{"apiName":"${CTX:apiName}","apiVersion":"${CTX:apiVersion}"}}
      """
    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  Scenario: An upstream error reply is delivered without a check
    Given I generate a unique value from "byog-r-error" and store it as "apiName"
    And I generate a unique API version from "byog-r-error" and store it as "apiVersion"
    And I generate a unique API context from "/byog-r-error" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | ${CTX:captureUpstream}/${CTX:apiName}/up |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"POST","path":"/chat","policies":[{"name":"byo-guardrail","version":"v0","params":{"endpoint":"${CTX:captureUpstream}/${CTX:apiName}/guard","response":{}}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200
    When I send a "PUT" request to the "capture" service at "/test/responses?path=/${CTX:apiName}/guard" with body:
      """
      {"status":200,"contentType":"application/json","body":"{\"action\":\"block\",\"reason\":\"byog-block-reason\"}"}
      """
    Then the response status code should be 200
    When I send a "PUT" request to the "capture" service at "/test/responses?path=/${CTX:apiName}/up/chat" with body:
      """
      {"status":429,"contentType":"application/json","body":"{\"error\":{\"message\":\"byog-upstream-error\"}}"}
      """
    Then the response status code should be 200
    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"model":"m1","messages":[{"role":"user","content":"hello"}]}
      """
    Then the response status code should be 429
    And the JSON response field "error.message" should be "byog-upstream-error"
    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:apiName}/guard" until status 204
    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  Scenario: onError decides what happens to a reply that could not be checked
    Given I generate a unique value from "byog-r-onerror" and store it as "apiName"
    And I generate a unique API version from "byog-r-onerror" and store it as "apiVersion"
    And I generate a unique API context from "/byog-r-onerror" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | ${CTX:captureUpstream}/${CTX:apiName}/up |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"POST","path":"/closed","policies":[{"name":"byo-guardrail","version":"v0","params":{"endpoint":"${CTX:captureUpstream}/${CTX:apiName}/guard","response":{"showAssessment":true}}}]},{"method":"POST","path":"/open","policies":[{"name":"byo-guardrail","version":"v0","params":{"endpoint":"${CTX:captureUpstream}/${CTX:apiName}/guard","onError":"allow","response":{}}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200
    When I send a "PUT" request to the "capture" service at "/test/responses?path=/${CTX:apiName}/guard" with body:
      """
      {"status":500,"contentType":"application/json","body":"boom"}
      """
    Then the response status code should be 200
    When I send a "PUT" request to the "capture" service at "/test/responses?path=/${CTX:apiName}/up/closed" with body:
      """
      {"status":200,"contentType":"application/json","body":"{\"choices\":[{\"message\":{\"role\":\"assistant\",\"content\":\"byog-closed\"}}]}"}
      """
    Then the response status code should be 200
    When I send a "PUT" request to the "capture" service at "/test/responses?path=/${CTX:apiName}/up/open" with body:
      """
      {"status":200,"contentType":"application/json","body":"{\"choices\":[{\"message\":{\"role\":\"assistant\",\"content\":\"byog-open\"}}]}"}
      """
    Then the response status code should be 200
    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/closed" with body:
      """
      {"model":"m1","messages":[{"role":"user","content":"hello"}]}
      """
    Then the response status code should be 422
    And the JSON response field "type" should be "BYO_GUARDRAIL"
    And the JSON response field "message.action" should be "GUARDRAIL_INTERVENED"
    And the JSON response field "message.interveningGuardrail" should be "BYO Guardrail"
    And the JSON response field "message.actionReason" should be "Guardrail check could not be completed."
    And the JSON response field "message.direction" should be "RESPONSE"
    And the response body should not contain "byog-closed"
    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/open" with body:
      """
      {"model":"m1","messages":[{"role":"user","content":"hello"}]}
      """
    Then the response status code should be 200
    And the JSON response field "choices[0].message.content" should be "byog-open"
    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  Scenario: A streamed reply is checked as one text and delivered when allowed
    Given I generate a unique value from "byog-sse-allow" and store it as "apiName"
    And I generate a unique API version from "byog-sse-allow" and store it as "apiVersion"
    And I generate a unique API context from "/byog-sse-allow" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | ${CTX:captureUpstream}/${CTX:apiName}/up |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"POST","path":"/chat","policies":[{"name":"byo-guardrail","version":"v0","params":{"endpoint":"${CTX:captureUpstream}/${CTX:apiName}/guard","response":{}}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200
    When I send a "PUT" request to the "capture" service at "/test/responses?path=/${CTX:apiName}/guard" with body:
      """
      {"status":200,"contentType":"application/json","body":"{\"action\":\"allow\"}"}
      """
    Then the response status code should be 200
    When I send a "PUT" request to the "capture" service at "/test/responses?path=/${CTX:apiName}/up/chat" with body:
      """
      {"status":200,"contentType":"text/event-stream","body":"data: {\"choices\":[{\"delta\":{\"content\":\"byog-\"}}]}\n\ndata: {\"choices\":[{\"delta\":{\"content\":\"streamed\"}}]}\n\ndata: [DONE]\n\n"}
      """
    Then the response status code should be 200
    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"model":"m1","messages":[{"role":"user","content":"hello"}]}
      """
    Then the response status code should be 200
    And the response header "Content-Type" should contain "text/event-stream"
    And the response body should contain "streamed"
    And the response body should contain "data: [DONE]"
    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:apiName}/guard" until status 200
    Then the captured guardrail request should be:
      """
      {"contractVersion":"v1","inputType":"response","texts":["byog-streamed"],"metadata":{"apiName":"${CTX:apiName}","apiVersion":"${CTX:apiVersion}"}}
      """
    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  Scenario: A blocked or modified streamed reply is withheld
    Given I generate a unique value from "byog-sse-block" and store it as "apiName"
    And I generate a unique API version from "byog-sse-block" and store it as "apiVersion"
    And I generate a unique API context from "/byog-sse-block" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | ${CTX:captureUpstream}/${CTX:apiName}/up |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"POST","path":"/chat","policies":[{"name":"byo-guardrail","version":"v0","params":{"endpoint":"${CTX:captureUpstream}/${CTX:apiName}/guard","response":{}}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200
    When I send a "PUT" request to the "capture" service at "/test/responses?path=/${CTX:apiName}/up/chat" with body:
      """
      {"status":200,"contentType":"text/event-stream","body":"data: {\"choices\":[{\"delta\":{\"content\":\"byog-\"}}]}\n\ndata: {\"choices\":[{\"delta\":{\"content\":\"leak\"}}]}\n\ndata: [DONE]\n\n"}
      """
    Then the response status code should be 200
    When I send a "PUT" request to the "capture" service at "/test/responses?path=/${CTX:apiName}/guard" with body:
      """
      {"status":200,"contentType":"application/json","body":"{\"action\":\"block\",\"reason\":\"byog-block-reason\"}"}
      """
    Then the response status code should be 200
    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"model":"m1","messages":[{"role":"user","content":"hello"}]}
      """
    Then the response status code should be 422
    And the JSON response field "type" should be "BYO_GUARDRAIL"
    And the JSON response field "message.action" should be "GUARDRAIL_INTERVENED"
    And the JSON response field "message.interveningGuardrail" should be "BYO Guardrail"
    And the JSON response field "message.actionReason" should be "Violation of guardrail detected."
    And the JSON response field "message.direction" should be "RESPONSE"
    And the response body should not contain "leak"
    When I send a "PUT" request to the "capture" service at "/test/responses?path=/${CTX:apiName}/guard" with body:
      """
      {"status":200,"contentType":"application/json","body":"{\"action\":\"modify\",\"texts\":[\"masked\"]}"}
      """
    Then the response status code should be 200
    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"model":"m1","messages":[{"role":"user","content":"hello"}]}
      """
    Then the response status code should be 422
    And the JSON response field "type" should be "BYO_GUARDRAIL"
    And the JSON response field "message.action" should be "GUARDRAIL_INTERVENED"
    And the JSON response field "message.interveningGuardrail" should be "BYO Guardrail"
    And the JSON response field "message.actionReason" should be "Violation of guardrail detected."
    And the JSON response field "message.direction" should be "RESPONSE"
    And the response body should not contain "leak"
    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  Scenario: A malformed stream is an error, not an empty reply
    Given I generate a unique value from "byog-sse-bad" and store it as "apiName"
    And I generate a unique API version from "byog-sse-bad" and store it as "apiVersion"
    And I generate a unique API context from "/byog-sse-bad" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | ${CTX:captureUpstream}/${CTX:apiName}/up |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"POST","path":"/chat","policies":[{"name":"byo-guardrail","version":"v0","params":{"endpoint":"${CTX:captureUpstream}/${CTX:apiName}/guard","response":{"showAssessment":true}}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200
    When I send a "PUT" request to the "capture" service at "/test/responses?path=/${CTX:apiName}/guard" with body:
      """
      {"status":200,"contentType":"application/json","body":"{\"action\":\"allow\"}"}
      """
    Then the response status code should be 200
    When I send a "PUT" request to the "capture" service at "/test/responses?path=/${CTX:apiName}/up/chat" with body:
      """
      {"status":200,"contentType":"text/event-stream","body":"data: {byog-broken\n\ndata: [DONE]\n\n"}
      """
    Then the response status code should be 200
    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"model":"m1","messages":[{"role":"user","content":"hello"}]}
      """
    Then the response status code should be 422
    And the JSON response field "type" should be "BYO_GUARDRAIL"
    And the JSON response field "message.action" should be "GUARDRAIL_INTERVENED"
    And the JSON response field "message.interveningGuardrail" should be "BYO Guardrail"
    And the JSON response field "message.actionReason" should be "Guardrail check could not be completed."
    And the JSON response field "message.direction" should be "RESPONSE"
    And the JSON response field "message.assessments" should be "Error extracting text from the payload"
    And the response body should not contain "byog-broken"
    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:apiName}/guard" until status 204
    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404
