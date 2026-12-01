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

@prompt-decorator
Feature: Prompt decorator scope
  As an API developer
  I want to choose which operations of an API the prompt decorator applies to
  So that only the requests I intend are changed

  # Two testbench backends are used:
  # - The echo service (http://testbench:3002) replies with the request it received. The body it
  #   received is under "json", so the assertions read "json.<path>" to see the prompt after the
  #   policy decorated it, or did not.
  # - The openai service's chat-echo path (http://testbench:3008/openai/v1/chat-echo) replies
  #   with a chat completion whose text is the last user message it received, in an envelope
  #   that is always the same. Its reply is fully known, so the client can check it arrived
  #   unchanged.

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"

  # PD48: The policy is attached to one operation, /decorated, and not to /plain. The same body
  # is sent to both: /decorated must reach the backend decorated, and /plain exactly as sent.
  Scenario: Decorate only the operation the policy is attached to
    Given I generate a unique value from "pd-one-operation" and store it as "apiName"
    And I generate a unique API version from "pd-one-operation" and store it as "apiVersion"
    And I generate a unique API context from "/pd-one-operation" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3002      |
      | spec.operations        | [{"method":"POST","path":"/decorated","policies":[{"name":"prompt-decorator","version":"v1","params":{"promptDecoratorConfig":{"text":"Be concise."}}}]},{"method":"POST","path":"/plain"}] |
    Then the resource creation response should indicate successful deployment

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/decorated" until status 200 with body:
      """
      {"messages":[{"role":"user","content":"Hello"}]}
      """
    Then the JSON response field "json" should equal JSON:
      """
      {"messages":[{"role":"user","content":"Be concise. Hello"}]}
      """

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/plain" until status 200 with body:
      """
      {"messages":[{"role":"user","content":"Hello"}]}
      """
    Then the JSON response field "json" should equal JSON:
      """
      {"messages":[{"role":"user","content":"Hello"}]}
      """

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/plain" until status 404

  # PD49: The policy is attached at API level (spec.policies) and the operations have none, so
  # it applies to both. The same body sent to each must reach the backend decorated the same
  # way. Both operations are POST: a GET has no body, so the policy would reject it (see PD47 in
  # prompt_decorator_errors.feature).
  Scenario: Decorate every operation when the policy is attached to the API
    Given I generate a unique value from "pd-api-level" and store it as "apiName"
    And I generate a unique API version from "pd-api-level" and store it as "apiVersion"
    And I generate a unique API context from "/pd-api-level" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3002      |
      | spec.policies          | [{"name":"prompt-decorator","version":"v1","params":{"promptDecoratorConfig":{"text":"Be concise."}}}] |
      | spec.operations        | [{"method":"POST","path":"/chat"},{"method":"POST","path":"/completions"}] |
    Then the resource creation response should indicate successful deployment

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" until status 200 with body:
      """
      {"messages":[{"role":"user","content":"Hello"}]}
      """
    Then the JSON response field "json" should equal JSON:
      """
      {"messages":[{"role":"user","content":"Be concise. Hello"}]}
      """

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/completions" until status 200 with body:
      """
      {"messages":[{"role":"user","content":"Hello"}]}
      """
    Then the JSON response field "json" should equal JSON:
      """
      {"messages":[{"role":"user","content":"Be concise. Hello"}]}
      """

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" until status 404

  # PD53, PD56: The policy adds "Be concise." to the request. The backend replies with the text
  # it received, so a reply of "Be concise. Hello" shows the request was decorated. The rest of
  # the reply never changes, and it must reach the client exactly as the backend sent it.
  Scenario: Return the backend's response unchanged
    Given I generate a unique value from "pd-response" and store it as "apiName"
    And I generate a unique API version from "pd-response" and store it as "apiVersion"
    And I generate a unique API context from "/pd-response" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}       |
      | name                   | ${CTX:apiName}                  |
      | spec.displayName       | ${CTX:apiName}                  |
      | spec.version           | ${CTX:apiVersion}               |
      | spec.context           | ${CTX:apiContext}/$version      |
      | spec.upstream.main.url | http://testbench:3008/openai/v1 |
      | spec.operations        | [{"method":"POST","path":"/chat-echo","policies":[{"name":"prompt-decorator","version":"v1","params":{"promptDecoratorConfig":{"text":"Be concise."}}}]},{"method":"GET","path":"/health"}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat-echo" until status 200 with body:
      """
      {"model":"gpt-4o","messages":[{"role":"user","content":"Hello"}]}
      """
    Then the response header "Content-Type" should contain "application/json"
    And the response body should be:
      """
      {"choices":[{"finish_reason":"stop","index":0,"logprobs":null,"message":{"annotations":[],"content":"Be concise. Hello","refusal":null,"role":"assistant"}}],"created":1741569952,"id":"chatcmpl-echo","model":"gpt-4o","object":"chat.completion","service_tier":"default","usage":{"completion_tokens":6,"completion_tokens_details":{"accepted_prediction_tokens":0,"audio_tokens":0,"reasoning_tokens":0,"rejected_prediction_tokens":0},"prompt_tokens":10,"prompt_tokens_details":{"audio_tokens":0,"cached_tokens":0},"total_tokens":16}}
      """

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  # PD57: The same request with "stream": true. The backend streams its reply in pieces (SSE),
  # split after each space: "Be ", "concise. ", "Hello". Those pieces show the request was
  # decorated. The JSON of every event must reach the client intact, and the stream must end
  # with [DONE]. The checks do not cover the order of the events or the SSE framing around them.
  Scenario: Decorate a streaming request and return every streamed event intact
    Given I generate a unique value from "pd-stream" and store it as "apiName"
    And I generate a unique API version from "pd-stream" and store it as "apiVersion"
    And I generate a unique API context from "/pd-stream" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}       |
      | name                   | ${CTX:apiName}                  |
      | spec.displayName       | ${CTX:apiName}                  |
      | spec.version           | ${CTX:apiVersion}               |
      | spec.context           | ${CTX:apiContext}/$version      |
      | spec.upstream.main.url | http://testbench:3008/openai/v1 |
      | spec.operations        | [{"method":"POST","path":"/chat-echo","policies":[{"name":"prompt-decorator","version":"v1","params":{"promptDecoratorConfig":{"text":"Be concise."}}}]},{"method":"GET","path":"/health"}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat-echo" until status 200 with body:
      """
      {"model":"gpt-4o","stream":true,"messages":[{"role":"user","content":"Hello"}]}
      """
    Then the response header "Content-Type" should contain "text/event-stream"
    And the response body should contain template literal:
      """
      {"choices":[{"delta":{"content":"","role":"assistant"},"finish_reason":null,"index":0}],"created":1741569952,"id":"chatcmpl-echo","model":"gpt-4o","object":"chat.completion.chunk"}
      """
    And the response body should contain template literal:
      """
      {"choices":[{"delta":{"content":"Be "},"finish_reason":null,"index":0}],"created":1741569952,"id":"chatcmpl-echo","model":"gpt-4o","object":"chat.completion.chunk"}
      """
    And the response body should contain template literal:
      """
      {"choices":[{"delta":{"content":"concise. "},"finish_reason":null,"index":0}],"created":1741569952,"id":"chatcmpl-echo","model":"gpt-4o","object":"chat.completion.chunk"}
      """
    And the response body should contain template literal:
      """
      {"choices":[{"delta":{"content":"Hello"},"finish_reason":null,"index":0}],"created":1741569952,"id":"chatcmpl-echo","model":"gpt-4o","object":"chat.completion.chunk"}
      """
    And the response body should contain template literal:
      """
      {"choices":[{"delta":{},"finish_reason":"stop","index":0}],"created":1741569952,"id":"chatcmpl-echo","model":"gpt-4o","object":"chat.completion.chunk"}
      """
    And the response body should contain "data: [DONE]"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404
