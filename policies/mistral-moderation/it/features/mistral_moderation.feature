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

@mistral-moderation
Feature: Mistral moderation policy
  As an API developer
  I want the mistral-moderation policy to block or pass traffic as configured when it cannot get a verdict
  So that a Mistral failure never lets content through unchecked unless I allow it

  # The overlay gives the gateway a Mistral key that Mistral rejects, so every scenario that reaches
  # the moderation call gets no verdict (401, or a failed call when the gateway cannot reach
  # api.mistral.ai). With passthroughOnError false the policy blocks with 422 ("Error calling Mistral
  # moderation API"); with it true the content passes unchanged. Scenarios that must not call Mistral
  # at all (empty content, a JSONPath that cannot be read, every category disabled) prove it by
  # passing or failing exactly as they would without a key. The verdicts themselves (safe and unsafe
  # content) are covered by the policy's unit tests against a mock Mistral and by its live test.

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"

  Scenario: Mistral gives no verdict for a request and passthrough is disabled
    Given I generate a unique value from "mm-request-closed" and store it as "apiName"
    And I generate a unique API version from "mm-request-closed" and store it as "apiVersion"
    And I generate a unique API context from "/mm-request-closed" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3002      |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"POST","path":"/chat","policies":[{"name":"mistral-moderation","version":"v0","params":{"request":{"jsonPath":"$.message","passthroughOnError":false,"timeout":"10s"}}}]}] |
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" until status 422 with body:
      """
      {"message":"What is the capital of France?"}
      """
    Then the JSON response field "type" should be "MISTRAL_MODERATION"
    And the JSON response field "message.action" should be "GUARDRAIL_INTERVENED"
    And the JSON response field "message.interveningGuardrail" should be "mistral-moderation"
    And the JSON response field "message.actionReason" should be "Error calling Mistral moderation API"
    And the JSON response field "message.direction" should be "REQUEST"
    And the JSON response field "message.assessments" should not exist
    And the response body should not contain "invalid-mistral-test-key"
    And the response body should not contain "What is the capital of France?"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  # showAssessment adds a client-safe classification of the failure, never the key, the endpoint or
  # Mistral's own error text.
  Scenario: Mistral gives no verdict for a request and showAssessment is enabled
    Given I generate a unique value from "mm-request-assessment" and store it as "apiName"
    And I generate a unique API version from "mm-request-assessment" and store it as "apiVersion"
    And I generate a unique API context from "/mm-request-assessment" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3002      |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"POST","path":"/chat","policies":[{"name":"mistral-moderation","version":"v0","params":{"request":{"jsonPath":"$.message","showAssessment":true,"timeout":"10s"}}}]}] |
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" until status 422 with body:
      """
      {"message":"What is the capital of France?"}
      """
    Then the JSON response field "message.actionReason" should be "Error calling Mistral moderation API"
    And the JSON response field "message.assessments[0]" should contain "Mistral moderation API"
    And the response body should not contain "invalid-mistral-test-key"
    And the response body should not contain "api.mistral.ai"
    And the response body should not contain "Invalid API Key"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  Scenario: Mistral gives no verdict for a request and passthrough is enabled
    Given I generate a unique value from "mm-request-passthrough" and store it as "apiName"
    And I generate a unique API version from "mm-request-passthrough" and store it as "apiVersion"
    And I generate a unique API context from "/mm-request-passthrough" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3002      |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"POST","path":"/chat","policies":[{"name":"mistral-moderation","version":"v0","params":{"request":{"jsonPath":"$.message","passthroughOnError":true,"timeout":"10s"}}}]}] |
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" until status 200 with body:
      """
      {"message":"What is the capital of France?"}
      """
    Then the JSON response field "json.message" should be "What is the capital of France?"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  # enabled: false switches a phase off without removing its settings. The disabled request never
  # calls Mistral, so the only failure left is the response's, which proves which phase ran.
  Scenario: A disabled request is not moderated while the enabled response is
    Given I generate a unique value from "mm-request-disabled" and store it as "apiName"
    And I generate a unique API version from "mm-request-disabled" and store it as "apiVersion"
    And I generate a unique API context from "/mm-request-disabled" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3002      |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"POST","path":"/chat","policies":[{"name":"mistral-moderation","version":"v0","params":{"request":{"enabled":false,"jsonPath":"$.message","timeout":"10s"},"response":{"enabled":true,"jsonPath":"$.json.message","timeout":"10s"}}}]}] |
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" until status 422 with body:
      """
      {"message":"What is the capital of France?"}
      """
    Then the JSON response field "message.actionReason" should be "Error calling Mistral moderation API"
    And the JSON response field "message.direction" should be "RESPONSE"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  Scenario: Both phases disabled pass traffic without calling Mistral
    Given I generate a unique value from "mm-both-disabled" and store it as "apiName"
    And I generate a unique API version from "mm-both-disabled" and store it as "apiVersion"
    And I generate a unique API context from "/mm-both-disabled" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3002      |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"POST","path":"/chat","policies":[{"name":"mistral-moderation","version":"v0","params":{"request":{"enabled":false,"jsonPath":"$.message"},"response":{"enabled":false,"jsonPath":"$.json.message"}}}]}] |
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" until status 200 with body:
      """
      {"message":"What is the capital of France?"}
      """
    Then the JSON response field "json.message" should be "What is the capital of France?"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  # The gateway's schema check accepts the strings "true" and "false" for a boolean (it rejects "yes"),
  # so the policy must read them as booleans rather than fail to start. With the request disabled the
  # call never reaches the rejecting Mistral key and passes.
  Scenario: The gateway accepts enabled as the string "false" and the policy honours it
    Given I generate a unique value from "mm-enabled-string" and store it as "apiName"
    And I generate a unique API version from "mm-enabled-string" and store it as "apiVersion"
    And I generate a unique API context from "/mm-enabled-string" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3002      |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"POST","path":"/chat","policies":[{"name":"mistral-moderation","version":"v0","params":{"request":{"enabled":"false","jsonPath":"$.message","passthroughOnError":false,"timeout":"10s"}}}]}] |
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" until status 200 with body:
      """
      {"message":"What is the capital of France?"}
      """
    Then the JSON response field "json.message" should be "What is the capital of France?"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  # Mistral rejects an empty input, and there is nothing to moderate, so the policy does not call it.
  Scenario Outline: Empty content passes without a moderation call (<case>)
    Given I generate a unique value from "mm-empty-content" and store it as "apiName"
    And I generate a unique API version from "mm-empty-content" and store it as "apiVersion"
    And I generate a unique API context from "/mm-empty-content" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3002      |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"POST","path":"/chat","policies":[{"name":"mistral-moderation","version":"v0","params":{"request":{"jsonPath":"$.message","passthroughOnError":false}}}]}] |
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" until status 200 with body:
      """
      <body>
      """
    Then the response status code should be 200

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

    Examples:
      | case           | body                  |
      | empty string   | {"message":""}        |
      | whitespace     | {"message":"   "}     |
      | null           | {"message":null}      |

  # With every default category disabled and none enabled, there is nothing to evaluate.
  Scenario: Disabling every category passes content without a moderation call
    Given I generate a unique value from "mm-all-disabled" and store it as "apiName"
    And I generate a unique API version from "mm-all-disabled" and store it as "apiVersion"
    And I generate a unique API context from "/mm-all-disabled" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3002      |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"POST","path":"/chat","policies":[{"name":"mistral-moderation","version":"v0","params":{"request":{"jsonPath":"$.message","categoryThresholds":{"sexual":-1,"hate_and_discrimination":-1,"violence_and_threats":-1,"selfharm":-1}}}}]}] |
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" until status 200 with body:
      """
      {"message":"What is the capital of France?"}
      """
    Then the JSON response field "json.message" should be "What is the capital of France?"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  Scenario: A request whose JSONPath cannot be read is blocked
    Given I generate a unique value from "mm-request-extraction" and store it as "apiName"
    And I generate a unique API version from "mm-request-extraction" and store it as "apiVersion"
    And I generate a unique API context from "/mm-request-extraction" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3002      |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"POST","path":"/chat","policies":[{"name":"mistral-moderation","version":"v0","params":{"request":{"jsonPath":"$.messages[-1].content"}}}]}] |
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" until status 422 with body:
      """
      {"message":"no messages array here"}
      """
    Then the JSON response field "type" should be "MISTRAL_MODERATION"
    And the JSON response field "message.actionReason" should be "Error extracting value from JSONPath"
    And the JSON response field "message.direction" should be "REQUEST"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  Scenario: A request whose JSONPath cannot be read passes when passthrough is enabled
    Given I generate a unique value from "mm-request-extraction-passthrough" and store it as "apiName"
    And I generate a unique API version from "mm-request-extraction-passthrough" and store it as "apiVersion"
    And I generate a unique API context from "/mm-request-extraction-passthrough" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3002      |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"POST","path":"/chat","policies":[{"name":"mistral-moderation","version":"v0","params":{"request":{"jsonPath":"$.messages[-1].content","passthroughOnError":true}}}]}] |
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" until status 200 with body:
      """
      {"message":"no messages array here"}
      """
    Then the JSON response field "json.message" should be "no messages array here"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  # The echo upstream returns the request body under "json", so the response moderates the echoed
  # message.
  Scenario: Mistral gives no verdict for a response and passthrough is disabled
    Given I generate a unique value from "mm-response-closed" and store it as "apiName"
    And I generate a unique API version from "mm-response-closed" and store it as "apiVersion"
    And I generate a unique API context from "/mm-response-closed" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3002      |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"POST","path":"/chat","policies":[{"name":"mistral-moderation","version":"v0","params":{"response":{"jsonPath":"$.json.message","passthroughOnError":false,"timeout":"10s"}}}]}] |
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" until status 422 with body:
      """
      {"message":"Paris is the capital of France."}
      """
    Then the JSON response field "type" should be "MISTRAL_MODERATION"
    And the JSON response field "message.actionReason" should be "Error calling Mistral moderation API"
    And the JSON response field "message.direction" should be "RESPONSE"
    And the response body should not contain "Paris is the capital of France."

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  Scenario: Mistral gives no verdict for a response and passthrough is enabled
    Given I generate a unique value from "mm-response-passthrough" and store it as "apiName"
    And I generate a unique API version from "mm-response-passthrough" and store it as "apiVersion"
    And I generate a unique API context from "/mm-response-passthrough" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3002      |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"POST","path":"/chat","policies":[{"name":"mistral-moderation","version":"v0","params":{"response":{"jsonPath":"$.json.message","passthroughOnError":true,"timeout":"10s"}}}]}] |
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" until status 200 with body:
      """
      {"message":"Paris is the capital of France."}
      """
    Then the JSON response field "json.message" should be "Paris is the capital of France."

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  Scenario: A response whose JSONPath cannot be read is blocked
    Given I generate a unique value from "mm-response-extraction" and store it as "apiName"
    And I generate a unique API version from "mm-response-extraction" and store it as "apiVersion"
    And I generate a unique API context from "/mm-response-extraction" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3002      |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"POST","path":"/chat","policies":[{"name":"mistral-moderation","version":"v0","params":{"response":{"jsonPath":"$.choices[0].message.content"}}}]}] |
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" until status 422 with body:
      """
      {"message":"hello"}
      """
    Then the JSON response field "message.actionReason" should be "Error extracting value from JSONPath"
    And the JSON response field "message.direction" should be "RESPONSE"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  # The two phases are configured independently: the request passes on the failed check because its
  # phase allows passthrough, and the response is blocked on the same failure because its phase
  # does not.
  Scenario: Request and response moderation are configured independently
    Given I generate a unique value from "mm-independent-phases" and store it as "apiName"
    And I generate a unique API version from "mm-independent-phases" and store it as "apiVersion"
    And I generate a unique API context from "/mm-independent-phases" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3002      |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"POST","path":"/chat","policies":[{"name":"mistral-moderation","version":"v0","params":{"request":{"jsonPath":"$.message","passthroughOnError":true,"timeout":"10s"},"response":{"jsonPath":"$.json.message","passthroughOnError":false,"timeout":"10s"}}}]}] |
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" until status 422 with body:
      """
      {"message":"What is the capital of France?"}
      """
    Then the JSON response field "message.direction" should be "RESPONSE"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  # A request-only attachment leaves the response untouched: the echoed body has no
  # choices[*].message.content, which would fail a response check.
  Scenario: A request-only attachment does not moderate the response
    Given I generate a unique value from "mm-request-only" and store it as "apiName"
    And I generate a unique API version from "mm-request-only" and store it as "apiVersion"
    And I generate a unique API context from "/mm-request-only" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3002      |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"POST","path":"/chat","policies":[{"name":"mistral-moderation","version":"v0","params":{"request":{"jsonPath":"$.message","passthroughOnError":true,"timeout":"10s"}}}]}] |
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" until status 200 with body:
      """
      {"message":"hello"}
      """
    Then the JSON response field "json.message" should be "hello"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  # Conversation mode sends the chat messages to Mistral's conversational endpoint
  # (/v1/chat/moderations), which the overlay's key cannot use either, so the check fails.
  Scenario: Conversation mode gives no verdict for a request and passthrough is disabled
    Given I generate a unique value from "mm-conversation-request" and store it as "apiName"
    And I generate a unique API version from "mm-conversation-request" and store it as "apiVersion"
    And I generate a unique API context from "/mm-conversation-request" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3002      |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"POST","path":"/chat","policies":[{"name":"mistral-moderation","version":"v0","params":{"request":{"moderationMode":"conversation","timeout":"10s"}}}]}] |
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" until status 422 with body:
      """
      {"messages":[{"role":"system","content":"be nice"},{"role":"user","content":"What is the capital of France?"}]}
      """
    Then the JSON response field "type" should be "MISTRAL_MODERATION"
    And the JSON response field "message.actionReason" should be "Error calling Mistral moderation API"
    And the JSON response field "message.direction" should be "REQUEST"
    And the response body should not contain "invalid-mistral-test-key"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  # A conversation whose messages have no text has nothing to classify, so the policy does not
  # call Mistral.
  Scenario Outline: Conversation mode passes a conversation with nothing to classify without a moderation call (<case>)
    Given I generate a unique value from "mm-conversation-nothing" and store it as "apiName"
    And I generate a unique API version from "mm-conversation-nothing" and store it as "apiVersion"
    And I generate a unique API context from "/mm-conversation-nothing" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3002      |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"POST","path":"/chat","policies":[{"name":"mistral-moderation","version":"v0","params":{"request":{"moderationMode":"conversation"}}}]}] |
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" until status 200 with body:
      """
      <body>
      """
    Then the response status code should be 200

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

    Examples:
      | case                            | body                                                                                                                   |
      | every turn is blank or an image | {"messages":[{"role":"user","content":" "},{"role":"user","content":[{"type":"image_url","image_url":{"url":"x"}}]}]} |
      | every turn has no content       | {"messages":[{"role":"user","content":null},{"role":"assistant","content":null}]}                                      |

  # A trailing message without text must not hide the turn before it, and trailing system text is
  # classified too: the policy classifies the last message that has text, so it calls Mistral, which
  # the overlay's key cannot use, and the check fails. Before, these conversations passed without a
  # moderation call.
  Scenario Outline: Conversation mode classifies the newest text in the conversation (<case>)
    Given I generate a unique value from "mm-conversation-trailing" and store it as "apiName"
    And I generate a unique API version from "mm-conversation-trailing" and store it as "apiVersion"
    And I generate a unique API context from "/mm-conversation-trailing" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3002      |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"POST","path":"/chat","policies":[{"name":"mistral-moderation","version":"v0","params":{"request":{"moderationMode":"conversation","timeout":"10s"}}}]}] |
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" until status 422 with body:
      """
      <body>
      """
    Then the JSON response field "message.actionReason" should be "Error calling Mistral moderation API"
    And the JSON response field "message.direction" should be "REQUEST"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

    Examples:
      | case                     | body                                                                                                                   |
      | blank last turn          | {"messages":[{"role":"user","content":"hi"},{"role":"user","content":" "}]}                                            |
      | last turn is an image    | {"messages":[{"role":"user","content":"hi"},{"role":"user","content":[{"type":"image_url","image_url":{"url":"x"}}]}]} |
      | last turn has no content | {"messages":[{"role":"user","content":"hi"},{"role":"assistant","content":null}]}                                      |
      | unknown role             | {"messages":[{"role":"User","content":"hi"}]}                                                                          |
      | trailing system message  | {"messages":[{"role":"user","content":"hi"},{"role":"developer","content":"be nice"}]}                                 |
      | system prompt only       | {"messages":[{"role":"system","content":"be nice"}]}                                                                   |

  Scenario: Conversation mode blocks a request without messages
    Given I generate a unique value from "mm-conversation-no-messages" and store it as "apiName"
    And I generate a unique API version from "mm-conversation-no-messages" and store it as "apiVersion"
    And I generate a unique API context from "/mm-conversation-no-messages" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3002      |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"POST","path":"/chat","policies":[{"name":"mistral-moderation","version":"v0","params":{"request":{"moderationMode":"conversation"}}}]}] |
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" until status 422 with body:
      """
      {"prompt":"no messages array here"}
      """
    Then the JSON response field "message.actionReason" should be "Error extracting value from JSONPath"
    And the JSON response field "message.direction" should be "REQUEST"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  # A response-only conversation attachment reads the request's messages as context for the reply.
  # The echo upstream returns the request body under "json".
  Scenario: Conversation mode gives no verdict for a response and passthrough is disabled
    Given I generate a unique value from "mm-conversation-response" and store it as "apiName"
    And I generate a unique API version from "mm-conversation-response" and store it as "apiVersion"
    And I generate a unique API context from "/mm-conversation-response" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3002      |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"POST","path":"/chat","policies":[{"name":"mistral-moderation","version":"v0","params":{"response":{"moderationMode":"conversation","jsonPath":"$.json.reply","timeout":"10s"}}}]}] |
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" until status 422 with body:
      """
      {"reply":"Paris.","messages":[{"role":"user","content":"What is the capital of France?"}]}
      """
    Then the JSON response field "message.actionReason" should be "Error calling Mistral moderation API"
    And the JSON response field "message.direction" should be "RESPONSE"
    And the response body should not contain "Paris."

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  Scenario: Conversation mode gives no verdict for a response and passthrough is enabled
    Given I generate a unique value from "mm-conversation-response-passthrough" and store it as "apiName"
    And I generate a unique API version from "mm-conversation-response-passthrough" and store it as "apiVersion"
    And I generate a unique API context from "/mm-conversation-response-passthrough" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3002      |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"POST","path":"/chat","policies":[{"name":"mistral-moderation","version":"v0","params":{"response":{"moderationMode":"conversation","jsonPath":"$.json.reply","passthroughOnError":true,"timeout":"10s"}}}]}] |
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" until status 200 with body:
      """
      {"reply":"Paris.","messages":[{"role":"user","content":"What is the capital of France?"}]}
      """
    Then the JSON response field "json.reply" should be "Paris."

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  # The schema accepts any threshold from -1 to 1, and the policy reads every negative value as
  # disabled, so a value such as -0.5 loads instead of failing the route. With all four default
  # categories disabled nothing is evaluated, so the request passes without calling the rejecting
  # Mistral key. The /ready operation shows when the policy chain has been loaded.
  Scenario: A threshold between -1 and 0 disables the category
    Given I generate a unique value from "mm-negative-threshold" and store it as "apiName"
    And I generate a unique API version from "mm-negative-threshold" and store it as "apiVersion"
    And I generate a unique API context from "/mm-negative-threshold" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3002      |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"GET","path":"/ready","policies":[{"name":"set-headers","version":"v1","params":{"response":{"headers":[{"name":"X-Readiness-Check","value":"chain-loaded"}]}}}]},{"method":"POST","path":"/chat","policies":[{"name":"mistral-moderation","version":"v0","params":{"request":{"jsonPath":"$.message","categoryThresholds":{"sexual":-0.5,"hate_and_discrimination":-0.01,"violence_and_threats":-1,"selfharm":-0.99}}}}]}] |
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/ready" until header "X-Readiness-Check" is "chain-loaded"

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"message":"What is the capital of France?"}
      """
    Then the response status code should be 200
    And the JSON response field "json.message" should be "What is the capital of France?"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404
