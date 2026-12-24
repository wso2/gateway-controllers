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

# The testbench has no switchyard-server. Where a scenario needs an answer, the capture service
# stands in for /v1/decision: the scenario scripts the reply for its own path and reads back what the
# policy sent. The failure scenarios point switchyardEndpoint at an address that fails in a known way:
# port 1 refuses the connection, and the echo service (port 3002) answers /status/<code> with that
# status and /json with JSON that is not a decision. The echo service is also the upstream of the REST
# APIs, so the response shows the request the policy sent on, including its model.

@nvidia-switchyard-router
Feature: Switchyard router policy
  As an API developer
  I want the nvidia-switchyard-router policy to behave as documented
  So that a change to it is caught before it reaches a release

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"
    And I resolve the "capture" service URL at "" and store it as "captureUpstream"

  Scenario: Routes to the fallback model when switchyard-server is unreachable
    Given I generate a unique value from "sy-fallback" and store it as "apiName"
    And I generate a unique API version from "sy-fallback" and store it as "apiVersion"
    And I generate a unique API context from "/sy-fallback" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3002      |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"POST","path":"/chat/completions","policies":[{"name":"nvidia-switchyard-router","version":"v0","params":{"profile":"coding-agents","modelPool":[{"model":"efficient-model","tier":"efficient"},{"model":"capable-model","tier":"capable"}],"fallback":{"mode":"model","model":"capable-model"},"switchyardEndpoint":"http://testbench:1/v1/decision","switchyardTimeout":"2s","requestModel":{"location":"payload","identifier":"$.model"}}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I set header "Content-Type" to "application/json"
    And I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat/completions" until header "x-switchyard-outcome" is "fallback" with body:
      """
      {"model":"client-model","messages":[{"role":"user","content":"Hello"}]}
      """
    Then the response status code should be 200
    And the JSON response field "json.model" should be "capable-model"
    And the response header "x-switchyard-outcome" should be "fallback"
    And the response header "x-switchyard-error" should be "unavailable"
    And the response header "x-switchyard-tier" should be "capable"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  Scenario Outline: Records why no decision was made: <case>
    Given I generate a unique value from "sy-<slug>" and store it as "apiName"
    And I generate a unique API version from "sy-<slug>" and store it as "apiVersion"
    And I generate a unique API context from "/sy-<slug>" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3002      |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"POST","path":"/chat/completions","policies":[{"name":"nvidia-switchyard-router","version":"v0","params":{"profile":"coding-agents","modelPool":[{"model":"efficient-model","tier":"efficient"},{"model":"capable-model","tier":"capable"}],"fallback":{"mode":"model","model":"efficient-model"},"switchyardEndpoint":"<endpoint>","switchyardTimeout":"2s","requestModel":{"location":"payload","identifier":"$.model"}}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I set header "Content-Type" to "application/json"
    And I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat/completions" until header "x-switchyard-outcome" is "fallback" with body:
      """
      {"model":"client-model","messages":[{"role":"user","content":"Hello"}]}
      """
    Then the response status code should be 200
    And the JSON response field "json.model" should be "efficient-model"
    And the response header "x-switchyard-outcome" should be "fallback"
    And the response header "x-switchyard-error" should be "<reason>"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

    # Only a 404 carrying switchyard-server's model_not_found code means an unknown profile; the
    # echo service's bare 404, like a wrong endpoint path, is a server problem.
    Examples:
      | case                          | slug         | endpoint                         | reason           |
      | server error                  | status-503   | http://testbench:3002/status/503 | unavailable      |
      | 404 without a profile error   | status-404   | http://testbench:3002/status/404 | unavailable      |
      | answer that is not a decision | not-decision | http://testbench:3002/json       | invalid_decision |

  Scenario: Rejects the request when the fallback mode is error
    Given I generate a unique value from "sy-reject" and store it as "apiName"
    And I generate a unique API version from "sy-reject" and store it as "apiVersion"
    And I generate a unique API context from "/sy-reject" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3002      |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"POST","path":"/chat/completions","policies":[{"name":"nvidia-switchyard-router","version":"v0","params":{"profile":"coding-agents","modelPool":[{"model":"efficient-model","tier":"efficient"},{"model":"capable-model","tier":"capable"}],"fallback":{"mode":"error"},"switchyardEndpoint":"http://testbench:1/v1/decision","switchyardTimeout":"2s","requestModel":{"location":"payload","identifier":"$.model"}}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I set header "Content-Type" to "application/json"
    And I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat/completions" until header "x-switchyard-outcome" is "rejected" with body:
      """
      {"model":"client-model","messages":[{"role":"user","content":"Hello"}]}
      """
    Then the response status code should be 503
    And the response should match the expected error response "nvidia-switchyard-router-decision-failed"
    And the response header "x-switchyard-outcome" should be "rejected"
    And the response header "x-switchyard-error" should be "unavailable"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  Scenario: Leaves the request unchanged in observe-only mode when no decision is made
    Given I generate a unique value from "sy-observe" and store it as "apiName"
    And I generate a unique API version from "sy-observe" and store it as "apiVersion"
    And I generate a unique API context from "/sy-observe" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3002      |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"POST","path":"/chat/completions","policies":[{"name":"nvidia-switchyard-router","version":"v0","params":{"profile":"coding-agents","mode":"observe_only","modelPool":[{"model":"efficient-model","tier":"efficient"},{"model":"capable-model","tier":"capable"}],"fallback":{"mode":"error"},"switchyardEndpoint":"http://testbench:1/v1/decision","switchyardTimeout":"2s","requestModel":{"location":"payload","identifier":"$.model"}}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I set header "Content-Type" to "application/json"
    And I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat/completions" until header "x-switchyard-outcome" is "decision_failed" with body:
      """
      {"model":"client-model","messages":[{"role":"user","content":"Hello"}]}
      """
    Then the response status code should be 200
    And the JSON response field "json.model" should be "client-model"
    And the response header "x-switchyard-outcome" should be "decision_failed"
    And the response header "x-switchyard-error" should be "unavailable"
    And the response header "x-switchyard-tier" should not exist

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  Scenario: Falls back without asking the server when the path has no known LLM format
    Given I generate a unique value from "sy-format" and store it as "apiName"
    And I generate a unique API version from "sy-format" and store it as "apiVersion"
    And I generate a unique API context from "/sy-format" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3002      |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"POST","path":"/chat","policies":[{"name":"nvidia-switchyard-router","version":"v0","params":{"profile":"coding-agents","modelPool":[{"model":"efficient-model","tier":"efficient"},{"model":"capable-model","tier":"capable"}],"fallback":{"mode":"model","model":"efficient-model"},"switchyardEndpoint":"http://testbench:1/v1/decision","switchyardTimeout":"2s","requestModel":{"location":"payload","identifier":"$.model"}}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I set header "Content-Type" to "application/json"
    And I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" until header "x-switchyard-outcome" is "fallback" with body:
      """
      {"model":"client-model","messages":[{"role":"user","content":"Hello"}]}
      """
    Then the response status code should be 200
    And the JSON response field "json.model" should be "efficient-model"
    And the response header "x-switchyard-outcome" should be "fallback"
    And the response header "x-switchyard-error" should be "unknown_format"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  Scenario: Passes a body that is not a JSON object through unchanged
    Given I generate a unique value from "sy-passthrough" and store it as "apiName"
    And I generate a unique API version from "sy-passthrough" and store it as "apiVersion"
    And I generate a unique API context from "/sy-passthrough" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3002      |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"POST","path":"/chat/completions","policies":[{"name":"nvidia-switchyard-router","version":"v0","params":{"profile":"coding-agents","modelPool":[{"model":"efficient-model","tier":"efficient"},{"model":"capable-model","tier":"capable"}],"fallback":{"mode":"error"},"switchyardEndpoint":"http://testbench:1/v1/decision","switchyardTimeout":"2s","requestModel":{"location":"payload","identifier":"$.model"}}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I set header "Content-Type" to "text/plain"
    And I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat/completions" until status 200 and the response body contains "not json" with body:
      """
      not json
      """
    Then the response status code should be 200
    And the JSON response field "data" should be "not json"
    And the response header "x-switchyard-outcome" should not exist

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  Scenario: Omits the routing headers when responseHeaders is false
    Given I generate a unique value from "sy-noheaders" and store it as "apiName"
    And I generate a unique API version from "sy-noheaders" and store it as "apiVersion"
    And I generate a unique API context from "/sy-noheaders" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3002      |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"POST","path":"/chat/completions","policies":[{"name":"nvidia-switchyard-router","version":"v0","params":{"profile":"coding-agents","responseHeaders":false,"modelPool":[{"model":"efficient-model","tier":"efficient"},{"model":"capable-model","tier":"capable"}],"fallback":{"mode":"model","model":"capable-model"},"switchyardEndpoint":"http://testbench:1/v1/decision","switchyardTimeout":"2s","requestModel":{"location":"payload","identifier":"$.model"}}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I set header "Content-Type" to "application/json"
    And I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat/completions" until status 200 and the response body contains "capable-model" with body:
      """
      {"model":"client-model","messages":[{"role":"user","content":"Hello"}]}
      """
    Then the response status code should be 200
    And the JSON response field "json.model" should be "capable-model"
    And the response header "x-switchyard-outcome" should not exist
    And the response header "x-switchyard-tier" should not exist

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  Scenario: Rejects a configuration without a model pool
    Given I generate a unique value from "sy-nopool" and store it as "apiName"
    And I generate a unique API version from "sy-nopool" and store it as "apiVersion"
    And I generate a unique API context from "/sy-nopool" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3002      |
      | spec.operations        | [{"method":"POST","path":"/chat/completions","policies":[{"name":"nvidia-switchyard-router","version":"v0","params":{"profile":"coding-agents"}}]}] |
    Then the response status code should be 400
    And the response should list a validation error for field "spec.operations[0].policies[0].params" with message "modelPool is required"

    When I get the API "${CTX:apiName}"
    Then the response status code should be 404

  Scenario Outline: Routes to the tier switchyard-server selects: <tier>
    Given I generate a unique value from "sy-routed-<tier>" and store it as "apiName"
    And I generate a unique API version from "sy-routed-<tier>" and store it as "apiVersion"
    And I generate a unique API context from "/sy-routed-<tier>" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3002      |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"POST","path":"/chat/completions","policies":[{"name":"nvidia-switchyard-router","version":"v0","params":{"profile":"coding-agents","modelPool":[{"model":"efficient-model","tier":"efficient"},{"model":"capable-model","tier":"capable"}],"fallback":{"mode":"error"},"switchyardEndpoint":"${CTX:captureUpstream}/${CTX:apiName}/decision","switchyardTimeout":"2s","requestModel":{"location":"payload","identifier":"$.model"}}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I send a "PUT" request to the "capture" service at "/test/responses?path=/${CTX:apiName}/decision" with body:
      """
      {"status": 200, "contentType": "application/json", "body": "{\"selected\":{\"target\":\"<tier>\"},\"fallbacks\":[]}"}
      """
    Then the response status code should be 200

    When I set header "Content-Type" to "application/json"
    And I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat/completions" until header "x-switchyard-outcome" is "routed" with body:
      """
      {"model":"client-model","messages":[{"role":"user","content":"Hello"}]}
      """
    Then the response status code should be 200
    And the JSON response field "json.model" should be "<tier>-model"
    And the response header "x-switchyard-tier" should be "<tier>"
    And the response header "x-switchyard-error" should not exist

    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:apiName}/decision"
    Then the response status code should be 200
    And the JSON response field "method" should be "POST"
    And the JSON response field "body" should contain "openai_chat"
    And the JSON response field "body" should contain "coding-agents"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

    Examples:
      | tier      |
      | efficient |
      | capable   |

  Scenario: Sends switchyard-server only the user's requests by default
    Given I generate a unique value from "sy-disc-default" and store it as "apiName"
    And I generate a unique API version from "sy-disc-default" and store it as "apiVersion"
    And I generate a unique API context from "/sy-disc-default" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3002      |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"POST","path":"/chat/completions","policies":[{"name":"nvidia-switchyard-router","version":"v0","params":{"profile":"coding-agents","modelPool":[{"model":"efficient-model","tier":"efficient"},{"model":"capable-model","tier":"capable"}],"fallback":{"mode":"error"},"switchyardEndpoint":"${CTX:captureUpstream}/${CTX:apiName}/decision","switchyardTimeout":"2s","requestModel":{"location":"payload","identifier":"$.model"}}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I send a "PUT" request to the "capture" service at "/test/responses?path=/${CTX:apiName}/decision" with body:
      """
      {"status": 200, "contentType": "application/json", "body": "{\"selected\":{\"target\":\"capable\"},\"fallbacks\":[]}"}
      """
    Then the response status code should be 200

    When I set header "Content-Type" to "application/json"
    And I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat/completions" until header "x-switchyard-outcome" is "routed" with body:
      """
      {"model":"client-model","messages":[{"role":"system","content":"system-secret"},{"role":"user","content":"opening-task"},{"role":"assistant","content":"assistant-prose"},{"role":"user","content":"latest-task"}]}
      """
    Then the response status code should be 200
    # The routed request is never redacted.
    And the response body should contain "system-secret"
    And the response body should contain "opening-task"
    And the response body should contain "assistant-prose"
    And the response body should contain "latest-task"

    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:apiName}/decision"
    Then the response status code should be 200
    And the response body should contain "opening-task"
    And the response body should contain "latest-task"
    And the response body should not contain "system-secret"
    And the response body should not contain "assistant-prose"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  Scenario: Sends switchyard-server no prompt text with disclosure none
    Given I generate a unique value from "sy-disc-none" and store it as "apiName"
    And I generate a unique API version from "sy-disc-none" and store it as "apiVersion"
    And I generate a unique API context from "/sy-disc-none" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3002      |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"POST","path":"/chat/completions","policies":[{"name":"nvidia-switchyard-router","version":"v0","params":{"profile":"coding-agents","modelPool":[{"model":"efficient-model","tier":"efficient"},{"model":"capable-model","tier":"capable"}],"fallback":{"mode":"error"},"switchyardEndpoint":"${CTX:captureUpstream}/${CTX:apiName}/decision","switchyardTimeout":"2s","requestModel":{"location":"payload","identifier":"$.model"},"promptDisclosure":"none"}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I send a "PUT" request to the "capture" service at "/test/responses?path=/${CTX:apiName}/decision" with body:
      """
      {"status": 200, "contentType": "application/json", "body": "{\"selected\":{\"target\":\"capable\"},\"fallbacks\":[]}"}
      """
    Then the response status code should be 200

    When I set header "Content-Type" to "application/json"
    And I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat/completions" until header "x-switchyard-outcome" is "routed" with body:
      """
      {"model":"client-model","messages":[{"role":"system","content":"system-secret"},{"role":"user","content":"opening-task"},{"role":"assistant","content":"assistant-prose"},{"role":"user","content":"latest-task"}]}
      """
    Then the response status code should be 200
    # The routed request is never redacted.
    And the response body should contain "system-secret"
    And the response body should contain "opening-task"
    And the response body should contain "assistant-prose"
    And the response body should contain "latest-task"

    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:apiName}/decision"
    Then the response status code should be 200
    And the response body should contain "redacted"
    And the response body should not contain "system-secret"
    And the response body should not contain "opening-task"
    And the response body should not contain "assistant-prose"
    And the response body should not contain "latest-task"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  Scenario: Sends switchyard-server the whole request with disclosure full
    Given I generate a unique value from "sy-disc-full" and store it as "apiName"
    And I generate a unique API version from "sy-disc-full" and store it as "apiVersion"
    And I generate a unique API context from "/sy-disc-full" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3002      |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"POST","path":"/chat/completions","policies":[{"name":"nvidia-switchyard-router","version":"v0","params":{"profile":"coding-agents","modelPool":[{"model":"efficient-model","tier":"efficient"},{"model":"capable-model","tier":"capable"}],"fallback":{"mode":"error"},"switchyardEndpoint":"${CTX:captureUpstream}/${CTX:apiName}/decision","switchyardTimeout":"2s","requestModel":{"location":"payload","identifier":"$.model"},"promptDisclosure":"full"}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I send a "PUT" request to the "capture" service at "/test/responses?path=/${CTX:apiName}/decision" with body:
      """
      {"status": 200, "contentType": "application/json", "body": "{\"selected\":{\"target\":\"capable\"},\"fallbacks\":[]}"}
      """
    Then the response status code should be 200

    When I set header "Content-Type" to "application/json"
    And I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat/completions" until header "x-switchyard-outcome" is "routed" with body:
      """
      {"model":"client-model","messages":[{"role":"system","content":"system-secret"},{"role":"user","content":"opening-task"},{"role":"assistant","content":"assistant-prose"},{"role":"user","content":"latest-task"}]}
      """
    Then the response status code should be 200
    # The routed request is never redacted.
    And the response body should contain "system-secret"
    And the response body should contain "opening-task"
    And the response body should contain "assistant-prose"
    And the response body should contain "latest-task"

    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:apiName}/decision"
    Then the response status code should be 200
    And the response body should contain "system-secret"
    And the response body should contain "opening-task"
    And the response body should contain "assistant-prose"
    And the response body should contain "latest-task"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  Scenario: Reads an Anthropic messages request and keeps only its tool activity
    Given I generate a unique value from "sy-anthropic" and store it as "apiName"
    And I generate a unique API version from "sy-anthropic" and store it as "apiVersion"
    And I generate a unique API context from "/sy-anthropic" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3002      |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"POST","path":"/messages","policies":[{"name":"nvidia-switchyard-router","version":"v0","params":{"profile":"coding-agents","modelPool":[{"model":"efficient-model","tier":"efficient"},{"model":"capable-model","tier":"capable"}],"fallback":{"mode":"error"},"switchyardEndpoint":"${CTX:captureUpstream}/${CTX:apiName}/decision","switchyardTimeout":"2s","requestModel":{"location":"payload","identifier":"$.model"},"promptDisclosure":"tool_activity"}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I send a "PUT" request to the "capture" service at "/test/responses?path=/${CTX:apiName}/decision" with body:
      """
      {"status": 200, "contentType": "application/json", "body": "{\"selected\":{\"target\":\"efficient\"},\"fallbacks\":[]}"}
      """
    Then the response status code should be 200

    When I set header "Content-Type" to "application/json"
    And I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/messages" until header "x-switchyard-outcome" is "routed" with body:
      """
      {"model":"client-model","max_tokens":64,"messages":[{"role":"user","content":"user-prose"},{"role":"assistant","content":[{"type":"tool_use","id":"t1","name":"kept_tool","input":{}}]},{"role":"user","content":[{"type":"tool_result","tool_use_id":"t1","content":"done"}]}]}
      """
    Then the response status code should be 200
    And the JSON response field "json.model" should be "efficient-model"

    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:apiName}/decision"
    Then the response status code should be 200
    And the JSON response field "body" should contain "anthropic_messages"
    And the response body should contain "kept_tool"
    And the response body should not contain "user-prose"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  Scenario: Reads an OpenAI responses request and keeps only its tool activity
    Given I generate a unique value from "sy-responses" and store it as "apiName"
    And I generate a unique API version from "sy-responses" and store it as "apiVersion"
    And I generate a unique API context from "/sy-responses" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3002      |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"POST","path":"/responses","policies":[{"name":"nvidia-switchyard-router","version":"v0","params":{"profile":"coding-agents","modelPool":[{"model":"efficient-model","tier":"efficient"},{"model":"capable-model","tier":"capable"}],"fallback":{"mode":"error"},"switchyardEndpoint":"${CTX:captureUpstream}/${CTX:apiName}/decision","switchyardTimeout":"2s","requestModel":{"location":"payload","identifier":"$.model"},"promptDisclosure":"tool_activity"}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I send a "PUT" request to the "capture" service at "/test/responses?path=/${CTX:apiName}/decision" with body:
      """
      {"status": 200, "contentType": "application/json", "body": "{\"selected\":{\"target\":\"efficient\"},\"fallbacks\":[]}"}
      """
    Then the response status code should be 200

    When I set header "Content-Type" to "application/json"
    And I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/responses" until header "x-switchyard-outcome" is "routed" with body:
      """
      {"model":"client-model","input":[{"role":"user","content":"user-prose"},{"type":"function_call","call_id":"c1","name":"kept_tool","arguments":"{}"},{"type":"function_call_output","call_id":"c1","output":"done"}]}
      """
    Then the response status code should be 200
    And the JSON response field "json.model" should be "efficient-model"

    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:apiName}/decision"
    Then the response status code should be 200
    And the JSON response field "body" should contain "openai_responses"
    And the response body should contain "kept_tool"
    And the response body should not contain "user-prose"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  Scenario: Forwards the session ID and the API key to switchyard-server
    Given I generate a unique value from "sy-session" and store it as "apiName"
    And I generate a unique API version from "sy-session" and store it as "apiVersion"
    And I generate a unique API context from "/sy-session" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3002      |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"POST","path":"/chat/completions","policies":[{"name":"nvidia-switchyard-router","version":"v0","params":{"profile":"coding-agents","modelPool":[{"model":"efficient-model","tier":"efficient"},{"model":"capable-model","tier":"capable"}],"fallback":{"mode":"error"},"switchyardEndpoint":"${CTX:captureUpstream}/${CTX:apiName}/decision","switchyardTimeout":"2s","requestModel":{"location":"payload","identifier":"$.model"},"sessionHeader":"x-agent-run","switchyardApiKey":"proxy-key"}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I send a "PUT" request to the "capture" service at "/test/responses?path=/${CTX:apiName}/decision" with body:
      """
      {"status": 200, "contentType": "application/json", "body": "{\"selected\":{\"target\":\"capable\"},\"fallbacks\":[]}"}
      """
    Then the response status code should be 200

    When I set header "Content-Type" to "application/json"
    And I set header "x-agent-run" to "run-4711"
    And I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat/completions" until header "x-switchyard-outcome" is "routed" with body:
      """
      {"model":"client-model","messages":[{"role":"user","content":"Hello"}]}
      """
    Then the response status code should be 200

    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:apiName}/decision"
    Then the response status code should be 200
    And the response body should contain "run-4711"
    And the response body should contain "Bearer proxy-key"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  Scenario: Derives a session ID from the first user message when the client sends none
    Given I generate a unique value from "sy-prompt-session" and store it as "apiName"
    And I generate a unique API version from "sy-prompt-session" and store it as "apiVersion"
    And I generate a unique API context from "/sy-prompt-session" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3002      |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"POST","path":"/chat/completions","policies":[{"name":"nvidia-switchyard-router","version":"v0","params":{"profile":"coding-agents","modelPool":[{"model":"efficient-model","tier":"efficient"},{"model":"capable-model","tier":"capable"}],"fallback":{"mode":"error"},"switchyardEndpoint":"${CTX:captureUpstream}/${CTX:apiName}/decision","switchyardTimeout":"2s","requestModel":{"location":"payload","identifier":"$.model"},"sessionFromPrompt":true}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I send a "PUT" request to the "capture" service at "/test/responses?path=/${CTX:apiName}/decision" with body:
      """
      {"status": 200, "contentType": "application/json", "body": "{\"selected\":{\"target\":\"capable\"},\"fallbacks\":[]}"}
      """
    Then the response status code should be 200

    When I set header "Content-Type" to "application/json"
    And I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat/completions" until header "x-switchyard-outcome" is "routed" with body:
      """
      {"model":"client-model","messages":[{"role":"user","content":"Hello"}]}
      """
    Then the response status code should be 200

    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:apiName}/decision"
    Then the response status code should be 200
    And the response body should contain "prompt-"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  Scenario: Records the decision without changing the request in observe-only mode
    Given I generate a unique value from "sy-observed" and store it as "apiName"
    And I generate a unique API version from "sy-observed" and store it as "apiVersion"
    And I generate a unique API context from "/sy-observed" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3002      |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"POST","path":"/chat/completions","policies":[{"name":"nvidia-switchyard-router","version":"v0","params":{"profile":"coding-agents","modelPool":[{"model":"efficient-model","tier":"efficient"},{"model":"capable-model","tier":"capable"}],"fallback":{"mode":"error"},"switchyardEndpoint":"${CTX:captureUpstream}/${CTX:apiName}/decision","switchyardTimeout":"2s","requestModel":{"location":"payload","identifier":"$.model"},"mode":"observe_only"}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I send a "PUT" request to the "capture" service at "/test/responses?path=/${CTX:apiName}/decision" with body:
      """
      {"status": 200, "contentType": "application/json", "body": "{\"selected\":{\"target\":\"capable\"},\"fallbacks\":[]}"}
      """
    Then the response status code should be 200

    When I set header "Content-Type" to "application/json"
    And I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat/completions" until header "x-switchyard-outcome" is "observed" with body:
      """
      {"model":"client-model","messages":[{"role":"user","content":"Hello"}]}
      """
    Then the response status code should be 200
    And the JSON response field "json.model" should be "client-model"
    And the response header "x-switchyard-tier" should be "capable"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  Scenario Outline: Falls back on an unusable answer: <case>
    Given I generate a unique value from "sy-unusable-<slug>" and store it as "apiName"
    And I generate a unique API version from "sy-unusable-<slug>" and store it as "apiVersion"
    And I generate a unique API context from "/sy-unusable-<slug>" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3002      |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"POST","path":"/chat/completions","policies":[{"name":"nvidia-switchyard-router","version":"v0","params":{"profile":"coding-agents","modelPool":[{"model":"efficient-model","tier":"efficient"},{"model":"capable-model","tier":"capable"}],"fallback":{"mode":"model","model":"efficient-model"},"switchyardEndpoint":"${CTX:captureUpstream}/${CTX:apiName}/decision","switchyardTimeout":"2s","requestModel":{"location":"payload","identifier":"$.model"}}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I send a "PUT" request to the "capture" service at "/test/responses?path=/${CTX:apiName}/decision" with body:
      """
      {"status":<status>,"contentType":"application/json","body":"<reply>"}
      """
    Then the response status code should be 200

    When I set header "Content-Type" to "application/json"
    And I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat/completions" until header "x-switchyard-outcome" is "fallback" with body:
      """
      {"model":"client-model","messages":[{"role":"user","content":"Hello"}]}
      """
    Then the response status code should be 200
    And the JSON response field "json.model" should be "efficient-model"
    And the response header "x-switchyard-error" should be "<reason>"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

    Examples:
      | case              | slug    | status | reply                                     | reason            |
      | unknown profile   | profile | 404    | {\\"error\\":{\\"code\\":\\"model_not_found\\"}} | profile_not_found |
      | unknown tier name | tier    | 200    | {\\"selected\\":{\\"target\\":\\"medium\\"}}      | invalid_decision  |
      | no selected tier  | empty   | 200    | {\\"selected\\":{}}                           | invalid_decision  |

  Scenario: Falls back when switchyard-server answers too slowly
    Given I generate a unique resource name from "sy-slow" and store it as "scriptId"
    And I resolve the "fault-injection" service URL at "/${CTX:scriptId}" and store it as "slowDecision"
    And I generate a unique value from "sy-timeout" and store it as "apiName"
    And I generate a unique API version from "sy-timeout" and store it as "apiVersion"
    And I generate a unique API context from "/sy-timeout" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3002      |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"POST","path":"/chat/completions","policies":[{"name":"nvidia-switchyard-router","version":"v0","params":{"profile":"coding-agents","modelPool":[{"model":"efficient-model","tier":"efficient"},{"model":"capable-model","tier":"capable"}],"fallback":{"mode":"model","model":"capable-model"},"switchyardEndpoint":"${CTX:slowDecision}/decision","switchyardTimeout":"500ms","requestModel":{"location":"payload","identifier":"$.model"}}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I send a "PUT" request to the "fault-injection" service at "/test/scripts/${CTX:scriptId}" with body:
      """
      {"forwardPort":3002,"steps":[{"delayMs":5000}]}
      """
    Then the response status code should be 200

    When I set header "Content-Type" to "application/json"
    And I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat/completions" until header "x-switchyard-outcome" is "fallback" with body:
      """
      {"model":"client-model","messages":[{"role":"user","content":"Hello"}]}
      """
    Then the response status code should be 200
    And the JSON response field "json.model" should be "capable-model"
    And the response header "x-switchyard-error" should be "timeout"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  Scenario: Rotates through a tier by weight with round_robin
    Given I generate a unique value from "sy-round-robin" and store it as "apiName"
    And I generate a unique API version from "sy-round-robin" and store it as "apiVersion"
    And I generate a unique API context from "/sy-round-robin" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3002      |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"POST","path":"/chat/completions","policies":[{"name":"nvidia-switchyard-router","version":"v0","params":{"profile":"coding-agents","modelPool":[{"model":"efficient-a","tier":"efficient","weight":2},{"model":"efficient-b","tier":"efficient"},{"model":"capable-model","tier":"capable"}],"fallback":{"mode":"error"},"switchyardEndpoint":"${CTX:captureUpstream}/${CTX:apiName}/decision","switchyardTimeout":"2s","requestModel":{"location":"payload","identifier":"$.model"},"tierBalancing":"round_robin"}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I send a "PUT" request to the "capture" service at "/test/responses?path=/${CTX:apiName}/decision" with body:
      """
      {"status": 200, "contentType": "application/json", "body": "{\"selected\":{\"target\":\"efficient\"},\"fallbacks\":[]}"}
      """
    Then the response status code should be 200

    When I set header "Content-Type" to "application/json"
    And I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat/completions" until header "x-switchyard-outcome" is "routed" with body:
      """
      {"model":"client-model","messages":[{"role":"user","content":"Hello"}]}
      """
    And the JSON response field "json.model" should be "efficient-a"
    And I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat/completions" with body:
      """
      {"model":"client-model","messages":[{"role":"user","content":"Hello"}]}
      """
    And the JSON response field "json.model" should be "efficient-a"
    And I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat/completions" with body:
      """
      {"model":"client-model","messages":[{"role":"user","content":"Hello"}]}
      """
    And the JSON response field "json.model" should be "efficient-b"
    And I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat/completions" with body:
      """
      {"model":"client-model","messages":[{"role":"user","content":"Hello"}]}
      """
    And the JSON response field "json.model" should be "efficient-a"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  # Without a session ID these requests would alternate between the two models.
  Scenario: Keeps a session on one model with session_affinity
    Given I generate a unique value from "sy-affinity" and store it as "apiName"
    And I generate a unique API version from "sy-affinity" and store it as "apiVersion"
    And I generate a unique API context from "/sy-affinity" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3002      |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"POST","path":"/chat/completions","policies":[{"name":"nvidia-switchyard-router","version":"v0","params":{"profile":"coding-agents","modelPool":[{"model":"efficient-a","tier":"efficient"},{"model":"efficient-b","tier":"efficient"},{"model":"capable-model","tier":"capable"}],"fallback":{"mode":"error"},"switchyardEndpoint":"${CTX:captureUpstream}/${CTX:apiName}/decision","switchyardTimeout":"2s","requestModel":{"location":"payload","identifier":"$.model"},"tierBalancing":"session_affinity"}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I send a "PUT" request to the "capture" service at "/test/responses?path=/${CTX:apiName}/decision" with body:
      """
      {"status": 200, "contentType": "application/json", "body": "{\"selected\":{\"target\":\"efficient\"},\"fallbacks\":[]}"}
      """
    Then the response status code should be 200

    When I set header "Content-Type" to "application/json"
    And I set header "x-switchyard-session-id" to "run-4711"
    And I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat/completions" until header "x-switchyard-outcome" is "routed" with body:
      """
      {"model":"client-model","messages":[{"role":"user","content":"Hello"}]}
      """
    And I store the JSON response field "json.model" as "pinnedModel"
    And I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat/completions" with body:
      """
      {"model":"client-model","messages":[{"role":"user","content":"Hello"}]}
      """
    And the JSON response field "json.model" should be "${CTX:pinnedModel}"
    And I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat/completions" with body:
      """
      {"model":"client-model","messages":[{"role":"user","content":"Hello"}]}
      """
    And the JSON response field "json.model" should be "${CTX:pinnedModel}"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  Scenario Outline: Sends the request to the provider of the selected tier: <tier>
    Given I generate a unique resource name from "sy-primary-<tier>" and store it as "primaryName"
    And I generate a unique API context from "/sy-primary-<tier>" and store it as "primaryContext"
    And I generate a unique resource name from "sy-capable-<tier>" and store it as "capableName"
    And I generate a unique API context from "/sy-capable-<tier>" and store it as "capableContext"
    And I generate a unique resource name from "sy-proxy-<tier>" and store it as "proxyName"
    And I generate a unique API context from "/sy-proxy-<tier>" and store it as "proxyContext"
    When I create LLM provider from "resources/templates/llm-provider.yaml" with values:
      | apiVersion         | ${CTX:gatewaySpecVersion}      |
      | name               | ${CTX:primaryName}             |
      | displayName        | ${CTX:primaryName}             |
      | version            | v1.0                           |
      | template           | openai                         |
      | spec.context       | ${CTX:primaryContext}          |
      | spec.upstream.url  | ${CTX:captureUpstream}/primary |
      | accessControl.mode | allow_all                      |
    Then the response status code should be 201
    When I create LLM provider from "resources/templates/llm-provider.yaml" with values:
      | apiVersion         | ${CTX:gatewaySpecVersion}      |
      | name               | ${CTX:capableName}             |
      | displayName        | ${CTX:capableName}             |
      | version            | v1.0                           |
      | template           | openai                         |
      | spec.context       | ${CTX:capableContext}          |
      | spec.upstream.url  | ${CTX:captureUpstream}/capable |
      | accessControl.mode | allow_all                      |
    Then the response status code should be 201
    When I create LLM proxy from "resources/templates/llm-proxy.yaml" with values:
      | apiVersion               | ${CTX:gatewaySpecVersion} |
      | name                     | ${CTX:proxyName} |
      | displayName              | ${CTX:proxyName} |
      | version                  | v1.0 |
      | context                  | ${CTX:proxyContext} |
      | provider.id              | ${CTX:primaryName} |
      | spec.additionalProviders | [{"id":"${CTX:capableName}","as":"capable-provider"}] |
      | spec.policies            | [{"name":"nvidia-switchyard-router","version":"v0","paths":[{"path":"/chat/completions","methods":["POST"],"params":{"profile":"coding-agents","modelPool":[{"model":"efficient-model","tier":"efficient"},{"provider":"capable-provider","model":"capable-model","tier":"capable"}],"fallback":{"mode":"error"},"switchyardEndpoint":"${CTX:captureUpstream}/${CTX:proxyName}/decision","switchyardTimeout":"2s","requestModel":{"location":"payload","identifier":"$.model"}}}]}] |
    Then the response status code should be 201

    When I send a "PUT" request to the "capture" service at "/test/responses?path=/${CTX:proxyName}/decision" with body:
      """
      {"status": 200, "contentType": "application/json", "body": "{\"selected\":{\"target\":\"<tier>\"}}"}
      """
    Then the response status code should be 200
    And I send a "POST" request to "${CTX:proxyContext}/chat/completions" until header "x-switchyard-outcome" is "routed" with body:
      """
      {"model":"client-model","messages":[{"role":"user","content":"Hello"}]}
      """
    Then the response status code should be 200
    And the JSON response field "path" should be "/<upstream>/chat/completions"
    And the JSON response field "body" should contain "<tier>-model"

    When I delete the LLM proxy "${CTX:proxyName}"
    Then the response should be successful
    When I delete the LLM provider "${CTX:capableName}"
    Then the response should be successful
    When I delete the LLM provider "${CTX:primaryName}"
    Then the response should be successful

    Examples:
      | tier      | upstream |
      | efficient | primary  |
      | capable   | capable  |
