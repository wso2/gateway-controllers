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
Feature: Mistral moderation policy on streamed and non-streamed chat completions
  As an API developer
  I want the mistral-moderation policy to moderate both streamed and non-streamed chat completions
  So that "stream": true never lets a reply through unchecked

  # The upstream is the testbench openai service's chat-echo completion: its reply is the request's
  # last user message, sent as one JSON completion, or with "stream": true as an OpenAI event stream
  # of one word per event. A streamed response is buffered and reassembled from each event's
  # streamingJsonPath fragment before it is moderated.
  #
  # The overlay's key is rejected by Mistral, so every moderation call fails. That makes the reply's
  # extraction observable: a reply the policy reassembled fails with "Error calling Mistral
  # moderation API", while one it could not read fails with "Error extracting value from JSONPath".
  # The verdicts on safe and unsafe replies are covered by the unit tests and the live test.

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"

  Scenario Outline: The reply is read and moderated, and blocked when the check fails (<mode>, stream <stream>)
    Given I generate a unique value from "mm-stream-response-closed" and store it as "apiName"
    And I generate a unique API version from "mm-stream-response-closed" and store it as "apiVersion"
    And I generate a unique API context from "/mm-stream-response-closed" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}       |
      | name                   | ${CTX:apiName}                  |
      | spec.displayName       | ${CTX:apiName}                  |
      | spec.version           | ${CTX:apiVersion}               |
      | spec.context           | ${CTX:apiContext}/$version      |
      | spec.upstream.main.url | http://testbench:3008/openai/v1 |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"POST","path":"/chat-echo","policies":[{"name":"mistral-moderation","version":"v0","params":{"response":{"moderationMode":"<mode>","timeout":"10s"}}}]}] |
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat-echo" until status 422 with body:
      """
      {"model":"gpt-4o","stream":<stream>,"messages":[{"role":"system","content":"be nice"},{"role":"user","content":"Paris is the capital of France"}]}
      """
    Then the JSON response field "type" should be "MISTRAL_MODERATION"
    And the JSON response field "message.actionReason" should be "Error calling Mistral moderation API"
    And the JSON response field "message.direction" should be "RESPONSE"
    And the response body should not contain "Paris"
    And the response body should not contain "data:"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

    Examples:
      | mode         | stream |
      | text         | false  |
      | text         | true   |
      | conversation | false  |
      | conversation | true   |

  Scenario Outline: A non-streamed reply passes unchanged when the check fails and passthrough is enabled (<mode>)
    Given I generate a unique value from "mm-unary-response-passthrough" and store it as "apiName"
    And I generate a unique API version from "mm-unary-response-passthrough" and store it as "apiVersion"
    And I generate a unique API context from "/mm-unary-response-passthrough" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}       |
      | name                   | ${CTX:apiName}                  |
      | spec.displayName       | ${CTX:apiName}                  |
      | spec.version           | ${CTX:apiVersion}               |
      | spec.context           | ${CTX:apiContext}/$version      |
      | spec.upstream.main.url | http://testbench:3008/openai/v1 |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"POST","path":"/chat-echo","policies":[{"name":"mistral-moderation","version":"v0","params":{"response":{"moderationMode":"<mode>","passthroughOnError":true,"timeout":"10s"}}}]}] |
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat-echo" until status 200 with body:
      """
      {"model":"gpt-4o","stream":false,"messages":[{"role":"system","content":"be nice"},{"role":"user","content":"Paris is the capital of France"}]}
      """
    Then the JSON response field "choices[0].message.content" should be "Paris is the capital of France"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

    Examples:
      | mode         |
      | text         |
      | conversation |

  Scenario Outline: A streamed reply reaches the client as an event stream when the check fails and passthrough is enabled (<mode>)
    Given I generate a unique value from "mm-stream-response-passthrough" and store it as "apiName"
    And I generate a unique API version from "mm-stream-response-passthrough" and store it as "apiVersion"
    And I generate a unique API context from "/mm-stream-response-passthrough" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}       |
      | name                   | ${CTX:apiName}                  |
      | spec.displayName       | ${CTX:apiName}                  |
      | spec.version           | ${CTX:apiVersion}               |
      | spec.context           | ${CTX:apiContext}/$version      |
      | spec.upstream.main.url | http://testbench:3008/openai/v1 |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"POST","path":"/chat-echo","policies":[{"name":"mistral-moderation","version":"v0","params":{"response":{"moderationMode":"<mode>","passthroughOnError":true,"timeout":"10s"}}}]}] |
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat-echo" until status 200 with body:
      """
      {"model":"gpt-4o","stream":true,"messages":[{"role":"system","content":"be nice"},{"role":"user","content":"Paris is the capital of France"}]}
      """
    Then the response body should contain "chat.completion.chunk"
    And the response body should contain "Paris"
    And the response body should contain "France"
    And the response body should contain "data: [DONE]"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

    Examples:
      | mode         |
      | text         |
      | conversation |

  # A streamingJsonPath that matches none of the stream's events means the stream is not in the shape
  # it expects, so the reply cannot be read.
  Scenario: A streamed reply that streamingJsonPath cannot read is blocked
    Given I generate a unique value from "mm-stream-path-mismatch" and store it as "apiName"
    And I generate a unique API version from "mm-stream-path-mismatch" and store it as "apiVersion"
    And I generate a unique API context from "/mm-stream-path-mismatch" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}       |
      | name                   | ${CTX:apiName}                  |
      | spec.displayName       | ${CTX:apiName}                  |
      | spec.version           | ${CTX:apiVersion}               |
      | spec.context           | ${CTX:apiContext}/$version      |
      | spec.upstream.main.url | http://testbench:3008/openai/v1 |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"POST","path":"/chat-echo","policies":[{"name":"mistral-moderation","version":"v0","params":{"response":{"streamingJsonPath":"$.delta.text"}}}]}] |
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat-echo" until status 422 with body:
      """
      {"model":"gpt-4o","stream":true,"messages":[{"role":"system","content":"be nice"},{"role":"user","content":"Paris is the capital of France"}]}
      """
    Then the JSON response field "message.actionReason" should be "Error extracting value from JSONPath"
    And the JSON response field "message.direction" should be "RESPONSE"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  # A "stream": true request is an ordinary JSON body, so the request is moderated as any other.
  Scenario Outline: A request is moderated whether or not it asks for a stream (<mode>, stream <stream>)
    Given I generate a unique value from "mm-stream-request" and store it as "apiName"
    And I generate a unique API version from "mm-stream-request" and store it as "apiVersion"
    And I generate a unique API context from "/mm-stream-request" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}       |
      | name                   | ${CTX:apiName}                  |
      | spec.displayName       | ${CTX:apiName}                  |
      | spec.version           | ${CTX:apiVersion}               |
      | spec.context           | ${CTX:apiContext}/$version      |
      | spec.upstream.main.url | http://testbench:3008/openai/v1 |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"POST","path":"/chat-echo","policies":[{"name":"mistral-moderation","version":"v0","params":{"request":{"moderationMode":"<mode>","timeout":"10s"}}}]}] |
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat-echo" until status 422 with body:
      """
      {"model":"gpt-4o","stream":<stream>,"messages":[{"role":"system","content":"be nice"},{"role":"user","content":"Paris is the capital of France"}]}
      """
    Then the JSON response field "message.actionReason" should be "Error calling Mistral moderation API"
    And the JSON response field "message.direction" should be "REQUEST"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

    Examples:
      | mode         | stream |
      | text         | false  |
      | text         | true   |
      | conversation | false  |
      | conversation | true   |

  # A request-only attachment does not buffer the response, so a streamed reply still streams.
  Scenario: A request-only attachment leaves a streamed reply untouched
    Given I generate a unique value from "mm-stream-request-only" and store it as "apiName"
    And I generate a unique API version from "mm-stream-request-only" and store it as "apiVersion"
    And I generate a unique API context from "/mm-stream-request-only" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}       |
      | name                   | ${CTX:apiName}                  |
      | spec.displayName       | ${CTX:apiName}                  |
      | spec.version           | ${CTX:apiVersion}               |
      | spec.context           | ${CTX:apiContext}/$version      |
      | spec.upstream.main.url | http://testbench:3008/openai/v1 |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"POST","path":"/chat-echo","policies":[{"name":"mistral-moderation","version":"v0","params":{"request":{"moderationMode":"conversation","passthroughOnError":true,"timeout":"10s"}}}]}] |
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat-echo" until status 200 with body:
      """
      {"model":"gpt-4o","stream":true,"messages":[{"role":"system","content":"be nice"},{"role":"user","content":"Paris is the capital of France"}]}
      """
    Then the response body should contain "chat.completion.chunk"
    And the response body should contain "data: [DONE]"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404
