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
Feature: BYO guardrail policy when no decision is obtained
  # Anything short of a well-formed decision is an error, never an allow. onError decides what
  # happens to the traffic, and monitor mode never blocks.

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"
    And I resolve the "capture" service URL at "" and store it as "captureUpstream"

  Scenario Outline: An invalid reply blocks the request by default (<case>)
    Given I generate a unique value from "byog-invalid" and store it as "apiName"
    And I generate a unique API version from "byog-invalid" and store it as "apiVersion"
    And I generate a unique API context from "/byog-invalid" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | ${CTX:captureUpstream}/${CTX:apiName}/up |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"POST","path":"/chat","policies":[{"name":"byo-guardrail","version":"v0","params":{"endpoint":"${CTX:captureUpstream}/${CTX:apiName}/guard","request":{"showAssessment":true}}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200
    When I send a "PUT" request to the "capture" service at "/test/responses?path=/${CTX:apiName}/guard" with body:
      """
      <reply>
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
    And the JSON response field "message.direction" should be "REQUEST"
    And the JSON response field "message.assessments" should be "<assessment>"
    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:apiName}/up/chat" until status 204
    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

    Examples:
      | case | reply | assessment |
      | server error | {"status":500,"contentType":"application/json","body":"boom"} | Guardrail service returned an unexpected status |
      | redirect | {"status":302,"contentType":"application/json","body":""} | Guardrail service returned an unexpected status |
      | not JSON | {"status":200,"contentType":"application/json","body":"not json"} | Guardrail service returned an invalid response |
      | no action | {"status":200,"contentType":"application/json","body":"{}"} | Guardrail service returned an invalid response |
      | unknown action | {"status":200,"contentType":"application/json","body":"{\\"action\\":\\"maybe\\"}"} | Guardrail service returned an invalid response |
      | texts with allow | {"status":200,"contentType":"application/json","body":"{\\"action\\":\\"allow\\",\\"texts\\":[\\"x\\"]}"} | Guardrail service returned an invalid response |
      | modify without texts | {"status":200,"contentType":"application/json","body":"{\\"action\\":\\"modify\\"}"} | Guardrail service returned an invalid response |
      | wrong text count | {"status":200,"contentType":"application/json","body":"{\\"action\\":\\"modify\\",\\"texts\\":[\\"a\\",\\"b\\"]}"} | Guardrail service returned an invalid response |
      | null text | {"status":200,"contentType":"application/json","body":"{\\"action\\":\\"modify\\",\\"texts\\":[null]}"} | Guardrail service returned an invalid response |

  Scenario: onError allow passes an unchecked request on unchanged
    Given I generate a unique value from "byog-open" and store it as "apiName"
    And I generate a unique API version from "byog-open" and store it as "apiVersion"
    And I generate a unique API context from "/byog-open" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | ${CTX:captureUpstream}/${CTX:apiName}/up |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"POST","path":"/chat","policies":[{"name":"byo-guardrail","version":"v0","params":{"endpoint":"${CTX:captureUpstream}/${CTX:apiName}/guard","onError":"allow","request":{}}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200
    When I send a "PUT" request to the "capture" service at "/test/responses?path=/${CTX:apiName}/guard" with body:
      """
      {"status":503,"contentType":"application/json","body":"down"}
      """
    Then the response status code should be 200
    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"model":"m1","messages":[{"role":"user","content":"byog-unchecked"}]}
      """
    Then the response status code should be 200
    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:apiName}/up/chat" until status 200
    Then the captured body should be the JSON:
      """
      {"model":"m1","messages":[{"role":"user","content":"byog-unchecked"}]}
      """
    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  Scenario: A body the text cannot be extracted from is blocked without calling the guardrail
    Given I generate a unique value from "byog-extract" and store it as "apiName"
    And I generate a unique API version from "byog-extract" and store it as "apiVersion"
    And I generate a unique API context from "/byog-extract" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | ${CTX:captureUpstream}/${CTX:apiName}/up |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"POST","path":"/chat","policies":[{"name":"byo-guardrail","version":"v0","params":{"endpoint":"${CTX:captureUpstream}/${CTX:apiName}/guard","request":{"showAssessment":true}}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200
    When I send a "PUT" request to the "capture" service at "/test/responses?path=/${CTX:apiName}/guard" with body:
      """
      {"status":200,"contentType":"application/json","body":"{\"action\":\"allow\"}"}
      """
    Then the response status code should be 200
    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      this is not json
      """
    Then the response status code should be 422
    And the JSON response field "type" should be "BYO_GUARDRAIL"
    And the JSON response field "message.action" should be "GUARDRAIL_INTERVENED"
    And the JSON response field "message.interveningGuardrail" should be "BYO Guardrail"
    And the JSON response field "message.actionReason" should be "Guardrail check could not be completed."
    And the JSON response field "message.direction" should be "REQUEST"
    And the JSON response field "message.assessments" should be "Error extracting text from the payload"
    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"prompt":"no messages here"}
      """
    Then the response status code should be 422
    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:apiName}/guard" until status 204
    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  Scenario: A service slower than the timeout is an error
    Given I generate a unique value from "byog-timeout" and store it as "apiName"
    And I generate a unique API version from "byog-timeout" and store it as "apiVersion"
    And I generate a unique API context from "/byog-timeout" and store it as "apiContext"
    And I resolve the "fault-injection" service URL at "/${CTX:apiName}" and store it as "faultUpstream"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | ${CTX:captureUpstream}/${CTX:apiName}/up |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"POST","path":"/chat","policies":[{"name":"byo-guardrail","version":"v0","params":{"endpoint":"${CTX:faultUpstream}","timeout":"500ms","request":{"showAssessment":true}}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200
    When I send a "PUT" request to the "fault-injection" service at "/test/scripts/${CTX:apiName}" with body:
      """
      {"forwardPort":3010,"steps":[{"delayMs":5000}]}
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
    And the JSON response field "message.direction" should be "REQUEST"
    And the JSON response field "message.assessments" should be "Guardrail service timed out"
    And the gateway should have responded within "4" seconds
    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  Scenario: An unreachable service is an error
    Given I generate a unique value from "byog-refused" and store it as "apiName"
    And I generate a unique API version from "byog-refused" and store it as "apiVersion"
    And I generate a unique API context from "/byog-refused" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | ${CTX:captureUpstream}/${CTX:apiName}/up |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"POST","path":"/chat","policies":[{"name":"byo-guardrail","version":"v0","params":{"endpoint":"http://testbench:1/guard","request":{"showAssessment":true}}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200
    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"model":"m1","messages":[{"role":"user","content":"hello"}]}
      """
    Then the response status code should be 422
    And the JSON response field "type" should be "BYO_GUARDRAIL"
    And the JSON response field "message.action" should be "GUARDRAIL_INTERVENED"
    And the JSON response field "message.interveningGuardrail" should be "BYO Guardrail"
    And the JSON response field "message.actionReason" should be "Guardrail check could not be completed."
    And the JSON response field "message.direction" should be "REQUEST"
    And the JSON response field "message.assessments" should be "Error calling the guardrail service"
    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  Scenario: Monitor mode never blocks or modifies
    Given I generate a unique value from "byog-monitor" and store it as "apiName"
    And I generate a unique API version from "byog-monitor" and store it as "apiVersion"
    And I generate a unique API context from "/byog-monitor" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | ${CTX:captureUpstream}/${CTX:apiName}/up |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"POST","path":"/chat","policies":[{"name":"byo-guardrail","version":"v0","params":{"endpoint":"${CTX:captureUpstream}/${CTX:apiName}/guard","mode":"monitor","request":{}}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200
    When I send a "PUT" request to the "capture" service at "/test/responses?path=/${CTX:apiName}/guard" with body:
      """
      {"status":200,"contentType":"application/json","body":"{\"action\":\"block\",\"reason\":\"byog-block-reason\"}"}
      """
    Then the response status code should be 200
    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"model":"m1","messages":[{"role":"user","content":"byog-blocked"}]}
      """
    Then the response status code should be 200
    And the latest analytics event for path "${CTX:apiContext}/${CTX:apiVersion}/chat" should have metadata field "isGuardrailHit" with value "true"
    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:apiName}/up/chat" until status 200
    Then the captured body should be the JSON:
      """
      {"model":"m1","messages":[{"role":"user","content":"byog-blocked"}]}
      """
    When I send a "PUT" request to the "capture" service at "/test/responses?path=/${CTX:apiName}/guard" with body:
      """
      {"status":200,"contentType":"application/json","body":"{\"action\":\"modify\",\"texts\":[\"masked\"]}"}
      """
    Then the response status code should be 200
    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"model":"m1","messages":[{"role":"user","content":"byog-kept"}]}
      """
    Then the response status code should be 200
    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:apiName}/up/chat" until status 200
    Then the captured body should be the JSON:
      """
      {"model":"m1","messages":[{"role":"user","content":"byog-kept"}]}
      """
    When I send a "PUT" request to the "capture" service at "/test/responses?path=/${CTX:apiName}/guard" with body:
      """
      {"status":500,"contentType":"application/json","body":"boom"}
      """
    Then the response status code should be 200
    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"model":"m1","messages":[{"role":"user","content":"byog-errored"}]}
      """
    Then the response status code should be 200
    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:apiName}/up/chat" until status 200
    Then the captured body should be the JSON:
      """
      {"model":"m1","messages":[{"role":"user","content":"byog-errored"}]}
      """
    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404
