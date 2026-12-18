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
Feature: BYO guardrail policy on requests
  # The guardrail service and the upstream are both the capture service, on separate paths under the
  # API's name, so a scenario scripts the guardrail's decision and reads what each one received.

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"
    And I resolve the "capture" service URL at "" and store it as "captureUpstream"

  Scenario: An allow decision passes the request on unchanged, and the service receives the v1 contract
    Given I generate a unique value from "byog-allow" and store it as "apiName"
    And I generate a unique API version from "byog-allow" and store it as "apiVersion"
    And I generate a unique API context from "/byog-allow" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | ${CTX:captureUpstream}/${CTX:apiName}/up |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"POST","path":"/chat","policies":[{"name":"byo-guardrail","version":"v0","params":{"endpoint":"${CTX:captureUpstream}/${CTX:apiName}/guard","auth":{"token":"byog-secret-token"},"request":{}}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200
    When I send a "PUT" request to the "capture" service at "/test/responses?path=/${CTX:apiName}/guard" with body:
      """
      {"status":200,"contentType":"application/json","body":"{\"action\":\"allow\"}"}
      """
    Then the response status code should be 200
    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"model":"m1","messages":[{"role":"user","content":"byog-hello"}]}
      """
    Then the response status code should be 200
    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:apiName}/guard" until status 200
    Then the JSON response field "method" should be "POST"
    And the JSON response field "headers.Authorization[0]" should be "Bearer byog-secret-token"
    And the JSON response field "headers.Content-Type[0]" should be "application/json"
    Then the captured guardrail request should be:
      """
      {"contractVersion":"v1","inputType":"request","texts":["byog-hello"],"metadata":{"apiName":"${CTX:apiName}","apiVersion":"${CTX:apiVersion}"}}
      """
    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:apiName}/up/chat" until status 200
    Then the captured body should be the JSON:
      """
      {"model":"m1","messages":[{"role":"user","content":"byog-hello"}]}
      """
    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  Scenario: A block decision rejects the request before it reaches the upstream
    Given I generate a unique value from "byog-block" and store it as "apiName"
    And I generate a unique API version from "byog-block" and store it as "apiVersion"
    And I generate a unique API context from "/byog-block" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | ${CTX:captureUpstream}/${CTX:apiName}/up |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"POST","path":"/chat","policies":[{"name":"byo-guardrail","version":"v0","params":{"endpoint":"${CTX:captureUpstream}/${CTX:apiName}/guard","request":{}}}]},{"method":"POST","path":"/explained","policies":[{"name":"byo-guardrail","version":"v0","params":{"endpoint":"${CTX:captureUpstream}/${CTX:apiName}/guard","request":{"showAssessment":true}}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200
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
    And the JSON response field "message.direction" should be "REQUEST"
    And the response header "Content-Type" should contain "application/json"
    And the response body should not contain "byog-block-reason"
    And the response should match the expected error response "byo-guardrail-request-block"
    And the latest analytics event for path "${CTX:apiContext}/${CTX:apiVersion}" should have response status 422
    And the latest analytics event for path "${CTX:apiContext}/${CTX:apiVersion}" should have metadata field "isGuardrailHit" with value "true"
    And the latest analytics event for path "${CTX:apiContext}/${CTX:apiVersion}" should have metadata field "guardrailName" with value "BYO Guardrail"
    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:apiName}/up/chat" until status 204
    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/explained" with body:
      """
      {"model":"m1","messages":[{"role":"user","content":"hello"}]}
      """
    Then the response status code should be 422
    And the JSON response field "message.assessments" should be "byog-block-reason"
    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:apiName}/up/explained" until status 204
    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  Scenario: A modify decision replaces only the checked text
    Given I generate a unique value from "byog-modify" and store it as "apiName"
    And I generate a unique API version from "byog-modify" and store it as "apiVersion"
    And I generate a unique API context from "/byog-modify" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | ${CTX:captureUpstream}/${CTX:apiName}/up |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"POST","path":"/chat","policies":[{"name":"byo-guardrail","version":"v0","params":{"endpoint":"${CTX:captureUpstream}/${CTX:apiName}/guard","request":{}}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200
    When I send a "PUT" request to the "capture" service at "/test/responses?path=/${CTX:apiName}/guard" with body:
      """
      {"status":200,"contentType":"application/json","body":"{\"action\":\"modify\",\"texts\":[\"byog-masked <a&b>\"]}"}
      """
    Then the response status code should be 200
    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"model":"m1","seed":9007199254740993,"messages":[{"role":"system","content":"keep"},{"role":"user","content":"byog-original"}]}
      """
    Then the response status code should be 200
    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:apiName}/up/chat" until status 200
    Then the captured body should be the JSON:
      """
      {"model":"m1","seed":9007199254740993,"messages":[{"role":"system","content":"keep"},{"role":"user","content":"byog-masked <a&b>"}]}
      """
    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  Scenario: Each text part of a content array is checked and replaced, and other parts are kept
    Given I generate a unique value from "byog-parts" and store it as "apiName"
    And I generate a unique API version from "byog-parts" and store it as "apiVersion"
    And I generate a unique API context from "/byog-parts" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | ${CTX:captureUpstream}/${CTX:apiName}/up |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"POST","path":"/chat","policies":[{"name":"byo-guardrail","version":"v0","params":{"endpoint":"${CTX:captureUpstream}/${CTX:apiName}/guard","request":{}}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200
    When I send a "PUT" request to the "capture" service at "/test/responses?path=/${CTX:apiName}/guard" with body:
      """
      {"status":200,"contentType":"application/json","body":"{\"action\":\"modify\",\"texts\":[\"masked-one\",\"masked-two\"]}"}
      """
    Then the response status code should be 200
    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"messages":[{"role":"user","content":[{"type":"text","text":"one"},{"type":"image_url","image_url":{"url":"http://example.invalid/i.png"}},{"type":"text","text":"two"}]}]}
      """
    Then the response status code should be 200
    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:apiName}/guard" until status 200
    Then the captured guardrail request should be:
      """
      {"contractVersion":"v1","inputType":"request","texts":["one","two"],"metadata":{"apiName":"${CTX:apiName}","apiVersion":"${CTX:apiVersion}"}}
      """
    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:apiName}/up/chat" until status 200
    Then the captured body should be the JSON:
      """
      {"messages":[{"role":"user","content":[{"type":"text","text":"masked-one"},{"type":"image_url","image_url":{"url":"http://example.invalid/i.png"}},{"type":"text","text":"masked-two"}]}]}
      """
    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  Scenario: An empty jsonPath checks and replaces the whole body
    Given I generate a unique value from "byog-whole" and store it as "apiName"
    And I generate a unique API version from "byog-whole" and store it as "apiVersion"
    And I generate a unique API context from "/byog-whole" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | ${CTX:captureUpstream}/${CTX:apiName}/up |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"POST","path":"/raw","policies":[{"name":"byo-guardrail","version":"v0","params":{"endpoint":"${CTX:captureUpstream}/${CTX:apiName}/guard","request":{"jsonPath":""}}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200
    When I send a "PUT" request to the "capture" service at "/test/responses?path=/${CTX:apiName}/guard" with body:
      """
      {"status":200,"contentType":"application/json","body":"{\"action\":\"modify\",\"texts\":[\"replaced body\"]}"}
      """
    Then the response status code should be 200
    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/raw" with body:
      """
      plain byog text
      """
    Then the response status code should be 200
    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:apiName}/guard" until status 200
    Then the captured guardrail request should be:
      """
      {"contractVersion":"v1","inputType":"request","texts":["plain byog text"],"metadata":{"apiName":"${CTX:apiName}","apiVersion":"${CTX:apiVersion}"}}
      """
    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:apiName}/up/raw" until status 200
    Then the JSON response field "body" should be "replaced body"
    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  Scenario: A custom jsonPath selects the checked text
    Given I generate a unique value from "byog-path" and store it as "apiName"
    And I generate a unique API version from "byog-path" and store it as "apiVersion"
    And I generate a unique API context from "/byog-path" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | ${CTX:captureUpstream}/${CTX:apiName}/up |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"POST","path":"/prompt","policies":[{"name":"byo-guardrail","version":"v0","params":{"endpoint":"${CTX:captureUpstream}/${CTX:apiName}/guard","request":{"jsonPath":"$.input.prompt"}}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200
    When I send a "PUT" request to the "capture" service at "/test/responses?path=/${CTX:apiName}/guard" with body:
      """
      {"status":200,"contentType":"application/json","body":"{\"action\":\"allow\"}"}
      """
    Then the response status code should be 200
    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/prompt" with body:
      """
      {"input":{"prompt":"byog-selected"},"other":"not-sent"}
      """
    Then the response status code should be 200
    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:apiName}/guard" until status 200
    Then the captured guardrail request should be:
      """
      {"contractVersion":"v1","inputType":"request","texts":["byog-selected"],"metadata":{"apiName":"${CTX:apiName}","apiVersion":"${CTX:apiVersion}"}}
      """
    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  Scenario: The token is sent as given for raw auth, and no Authorization header without auth
    Given I generate a unique value from "byog-auth" and store it as "apiName"
    And I generate a unique API version from "byog-auth" and store it as "apiVersion"
    And I generate a unique API context from "/byog-auth" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | ${CTX:captureUpstream}/${CTX:apiName}/up |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"POST","path":"/raw-auth","policies":[{"name":"byo-guardrail","version":"v0","params":{"endpoint":"${CTX:captureUpstream}/${CTX:apiName}/guard","auth":{"type":"raw","token":"byog-raw-token"},"request":{}}}]},{"method":"POST","path":"/no-auth","policies":[{"name":"byo-guardrail","version":"v0","params":{"endpoint":"${CTX:captureUpstream}/${CTX:apiName}/guard","request":{}}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200
    When I send a "PUT" request to the "capture" service at "/test/responses?path=/${CTX:apiName}/guard" with body:
      """
      {"status":200,"contentType":"application/json","body":"{\"action\":\"allow\"}"}
      """
    Then the response status code should be 200
    When I clear all headers
    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/raw-auth" with body:
      """
      {"model":"m1","messages":[{"role":"user","content":"hello"}]}
      """
    Then the response status code should be 200
    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:apiName}/guard" until status 200
    Then the JSON response field "headers.Authorization[0]" should be "byog-raw-token"
    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/no-auth" with body:
      """
      {"model":"m1","messages":[{"role":"user","content":"hello"}]}
      """
    Then the response status code should be 200
    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:apiName}/guard" until status 200
    Then the JSON response field "headers.Authorization" should not exist
    When I authenticate using basic auth as "admin"
    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  Scenario: Nothing to check is passed on without calling the guardrail
    Given I generate a unique value from "byog-empty" and store it as "apiName"
    And I generate a unique API version from "byog-empty" and store it as "apiVersion"
    And I generate a unique API context from "/byog-empty" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | ${CTX:captureUpstream}/${CTX:apiName}/up |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"POST","path":"/chat","policies":[{"name":"byo-guardrail","version":"v0","params":{"endpoint":"${CTX:captureUpstream}/${CTX:apiName}/guard","request":{}}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200
    When I send a "PUT" request to the "capture" service at "/test/responses?path=/${CTX:apiName}/guard" with body:
      """
      {"status":200,"contentType":"application/json","body":"{\"action\":\"block\",\"reason\":\"byog-block-reason\"}"}
      """
    Then the response status code should be 200
    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"messages":[{"role":"assistant","content":null}]}
      """
    Then the response status code should be 200
    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"model":"m1","messages":[{"role":"user","content":"   "}]}
      """
    Then the response status code should be 200
    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:apiName}/guard" until status 204
    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  Scenario: Neither the token nor the checked text is written to the gateway logs
    Given I generate a unique value from "byog-logs" and store it as "apiName"
    And I generate a unique API version from "byog-logs" and store it as "apiVersion"
    And I generate a unique API context from "/byog-logs" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | ${CTX:captureUpstream}/${CTX:apiName}/up |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"POST","path":"/chat","policies":[{"name":"byo-guardrail","version":"v0","params":{"endpoint":"${CTX:captureUpstream}/${CTX:apiName}/guard","auth":{"token":"byog-log-token-7c1e"},"request":{}}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200
    When I send a "PUT" request to the "capture" service at "/test/responses?path=/${CTX:apiName}/guard" with body:
      """
      {"status":500,"contentType":"application/json","body":"byog-service-body-7c1e"}
      """
    Then the response status code should be 200
    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"model":"m1","messages":[{"role":"user","content":"byog-log-text-7c1e"}]}
      """
    Then the response status code should be 422
    And the "gateway-runtime" service logs should contain "BYOGuardrail: guardrail check failed"
    And the "gateway-runtime" service logs should not contain "byog-log-token-7c1e"
    And the "gateway-runtime" service logs should not contain "byog-log-text-7c1e"
    And the "gateway-runtime" service logs should not contain "byog-service-body-7c1e"
    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404
