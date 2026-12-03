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

@prompt-template
Feature: Prompt template bodies and scope
  As an API developer
  I want to know which requests and responses the prompt template policy changes
  So that only the requests I intend are rewritten and every response reaches the client as sent

  # Two testbench backends are used:
  # - The echo service (http://testbench:3002) replies with the request it received: "data" holds
  #   the body exactly as text, and "json" holds it parsed, only when the body is valid JSON.
  # - The openai service's chat-echo path (http://testbench:3008/openai/v1/chat-echo) replies
  #   with a chat completion whose text is the last user message it received, in an envelope that
  #   is always the same. Its reply is fully known, so the client can check it arrived unchanged.

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"

  # PT51: A request with an empty body is forwarded as it is, without an error (the prompt
  # decorator, by contrast, rejects one). The backend must receive an empty body: "data" is empty
  # and there is no parsed "json". A request with a reference is sent first, to show the policy
  # runs on this route.
  Scenario: Forward an empty body without an error
    Given I generate a unique value from "pt-empty" and store it as "apiName"
    And I generate a unique API version from "pt-empty" and store it as "apiVersion"
    And I generate a unique API context from "/pt-empty" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}                                                                                                                                            |
      | name                   | ${CTX:apiName}                                                                                                                                                       |
      | spec.displayName       | ${CTX:apiName}                                                                                                                                                       |
      | spec.version           | ${CTX:apiVersion}                                                                                                                                                    |
      | spec.context           | ${CTX:apiContext}/$version                                                                                                                                           |
      | spec.upstream.main.url | http://testbench:3002                                                                                                                                                |
      | spec.operations        | [{"method":"POST","path":"/complete","policies":[{"name":"prompt-template","version":"v1","params":{"templates":[{"name":"greet","template":"Hello [[name]]."}]}}]}] |
    Then the resource creation response should indicate successful deployment

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/complete" until status 200 with body:
      """
      {"prompt":"template://greet?name=Ann"}
      """
    Then the JSON response field "data" should be:
      """
      {"prompt":"Hello Ann."}
      """

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/complete" with body:
      """
      """
    Then the response status code should be 200
    And the JSON response field "data" should be ""
    And the JSON response field "json" should not exist

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/complete" until status 404

  # PT52: With jsonPath not set, the policy treats the body as text, so a reference in a plain
  # text body is replaced too. The body is sent as text/plain, and the backend must receive the
  # same text with only the reference replaced; it is still not JSON, so there is no parsed
  # "json". The Content-Type header is sent on every later request, so it is cleared, and the
  # admin login with it, before the API is deleted.
  Scenario: Resolve a template reference in a plain text body
    Given I generate a unique value from "pt-plain-text" and store it as "apiName"
    And I generate a unique API version from "pt-plain-text" and store it as "apiVersion"
    And I generate a unique API context from "/pt-plain-text" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}                                                                                                                                            |
      | name                   | ${CTX:apiName}                                                                                                                                                       |
      | spec.displayName       | ${CTX:apiName}                                                                                                                                                       |
      | spec.version           | ${CTX:apiVersion}                                                                                                                                                    |
      | spec.context           | ${CTX:apiContext}/$version                                                                                                                                           |
      | spec.upstream.main.url | http://testbench:3002                                                                                                                                                |
      | spec.operations        | [{"method":"POST","path":"/complete","policies":[{"name":"prompt-template","version":"v1","params":{"templates":[{"name":"greet","template":"Hello [[name]]."}]}}]}] |
    Then the resource creation response should indicate successful deployment

    When I set header "Content-Type" to "text/plain"
    And I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/complete" until status 200 with body:
      """
      Please say template://greet?name=Ann to the user.
      """
    Then the JSON response field "data" should be "Please say Hello Ann. to the user."
    And the JSON response field "json" should not exist

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/complete" until status 404

  # PT56: The policy is attached to one operation, /resolved, and not to /plain. The same body is
  # sent to both: /resolved must reach the backend with the reference replaced, and /plain exactly
  # as it was sent.
  Scenario: Resolve references only on the operation the policy is attached to
    Given I generate a unique value from "pt-one-operation" and store it as "apiName"
    And I generate a unique API version from "pt-one-operation" and store it as "apiVersion"
    And I generate a unique API context from "/pt-one-operation" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}                                                                                                                                                                              |
      | name                   | ${CTX:apiName}                                                                                                                                                                                         |
      | spec.displayName       | ${CTX:apiName}                                                                                                                                                                                         |
      | spec.version           | ${CTX:apiVersion}                                                                                                                                                                                      |
      | spec.context           | ${CTX:apiContext}/$version                                                                                                                                                                             |
      | spec.upstream.main.url | http://testbench:3002                                                                                                                                                                                  |
      | spec.operations        | [{"method":"POST","path":"/resolved","policies":[{"name":"prompt-template","version":"v1","params":{"templates":[{"name":"greet","template":"Hello [[name]]."}]}}]},{"method":"POST","path":"/plain"}] |
    Then the resource creation response should indicate successful deployment

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/resolved" until status 200 with body:
      """
      {"prompt":"template://greet?name=Ann"}
      """
    Then the JSON response field "data" should be:
      """
      {"prompt":"Hello Ann."}
      """

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/plain" until status 200 with body:
      """
      {"prompt":"template://greet?name=Ann"}
      """
    Then the JSON response field "data" should be:
      """
      {"prompt":"template://greet?name=Ann"}
      """

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/plain" until status 404

  # PT56: The policy is attached at API level (spec.policies) and the operations have none, so it
  # applies to both. The same body sent to each must reach the backend with the reference
  # replaced.
  Scenario: Resolve references on every operation when the policy is attached to the API
    Given I generate a unique value from "pt-api-level" and store it as "apiName"
    And I generate a unique API version from "pt-api-level" and store it as "apiVersion"
    And I generate a unique API context from "/pt-api-level" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}                                                                                          |
      | name                   | ${CTX:apiName}                                                                                                     |
      | spec.displayName       | ${CTX:apiName}                                                                                                     |
      | spec.version           | ${CTX:apiVersion}                                                                                                  |
      | spec.context           | ${CTX:apiContext}/$version                                                                                         |
      | spec.upstream.main.url | http://testbench:3002                                                                                              |
      | spec.policies          | [{"name":"prompt-template","version":"v1","params":{"templates":[{"name":"greet","template":"Hello [[name]]."}]}}] |
      | spec.operations        | [{"method":"POST","path":"/chat"},{"method":"POST","path":"/completions"}]                                         |
    Then the resource creation response should indicate successful deployment

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" until status 200 with body:
      """
      {"prompt":"template://greet?name=Ann"}
      """
    Then the JSON response field "data" should be:
      """
      {"prompt":"Hello Ann."}
      """

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/completions" until status 200 with body:
      """
      {"prompt":"template://greet?name=Ann"}
      """
    Then the JSON response field "data" should be:
      """
      {"prompt":"Hello Ann."}
      """

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" until status 404

  # PT58: The policy processes request bodies only. The request's user message is a reference, and
  # the backend replies with the text it received, so a reply of "Hello Ann." shows the reference
  # was resolved. The rest of the reply never changes, and it must reach the client exactly as the
  # backend sent it.
  Scenario: Return the backend's response unchanged
    Given I generate a unique value from "pt-response" and store it as "apiName"
    And I generate a unique API version from "pt-response" and store it as "apiVersion"
    And I generate a unique API context from "/pt-response" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}                                                                                                                                             |
      | name                   | ${CTX:apiName}                                                                                                                                                        |
      | spec.displayName       | ${CTX:apiName}                                                                                                                                                        |
      | spec.version           | ${CTX:apiVersion}                                                                                                                                                     |
      | spec.context           | ${CTX:apiContext}/$version                                                                                                                                            |
      | spec.upstream.main.url | http://testbench:3008/openai/v1                                                                                                                                       |
      | spec.operations        | [{"method":"POST","path":"/chat-echo","policies":[{"name":"prompt-template","version":"v1","params":{"templates":[{"name":"greet","template":"Hello [[name]]."}]}}]}] |
    Then the resource creation response should indicate successful deployment

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat-echo" until status 200 with body:
      """
      {"model":"gpt-4o","messages":[{"role":"user","content":"template://greet?name=Ann"}]}
      """
    Then the response header "Content-Type" should contain "application/json"
    And the response body should be:
      """
      {"choices":[{"finish_reason":"stop","index":0,"logprobs":null,"message":{"annotations":[],"content":"Hello Ann.","refusal":null,"role":"assistant"}}],"created":1741569952,"id":"chatcmpl-echo","model":"gpt-4o","object":"chat.completion","service_tier":"default","usage":{"completion_tokens":6,"completion_tokens_details":{"accepted_prediction_tokens":0,"audio_tokens":0,"reasoning_tokens":0,"rejected_prediction_tokens":0},"prompt_tokens":10,"prompt_tokens_details":{"audio_tokens":0,"cached_tokens":0},"total_tokens":16}}
      """

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat-echo" until status 404

  # PT59: The same request with "stream": true. The reference is resolved while the request is
  # processed, and the backend streams its reply in pieces (SSE), split after each space:
  # "Hello ", "Ann.". Those pieces show the reference was resolved. The JSON of every event must
  # reach the client intact, and the stream must end with [DONE]. The checks do not cover the
  # order of the events or the SSE framing around them.
  Scenario: Resolve a reference in a streaming request and return every streamed event intact
    Given I generate a unique value from "pt-stream" and store it as "apiName"
    And I generate a unique API version from "pt-stream" and store it as "apiVersion"
    And I generate a unique API context from "/pt-stream" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}                                                                                                                                             |
      | name                   | ${CTX:apiName}                                                                                                                                                        |
      | spec.displayName       | ${CTX:apiName}                                                                                                                                                        |
      | spec.version           | ${CTX:apiVersion}                                                                                                                                                     |
      | spec.context           | ${CTX:apiContext}/$version                                                                                                                                            |
      | spec.upstream.main.url | http://testbench:3008/openai/v1                                                                                                                                       |
      | spec.operations        | [{"method":"POST","path":"/chat-echo","policies":[{"name":"prompt-template","version":"v1","params":{"templates":[{"name":"greet","template":"Hello [[name]]."}]}}]}] |
    Then the resource creation response should indicate successful deployment

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat-echo" until status 200 with body:
      """
      {"model":"gpt-4o","stream":true,"messages":[{"role":"user","content":"template://greet?name=Ann"}]}
      """
    Then the response header "Content-Type" should contain "text/event-stream"
    And the response body should contain template literal:
      """
      {"choices":[{"delta":{"content":"","role":"assistant"},"finish_reason":null,"index":0}],"created":1741569952,"id":"chatcmpl-echo","model":"gpt-4o","object":"chat.completion.chunk"}
      """
    And the response body should contain template literal:
      """
      {"choices":[{"delta":{"content":"Hello "},"finish_reason":null,"index":0}],"created":1741569952,"id":"chatcmpl-echo","model":"gpt-4o","object":"chat.completion.chunk"}
      """
    And the response body should contain template literal:
      """
      {"choices":[{"delta":{"content":"Ann."},"finish_reason":null,"index":0}],"created":1741569952,"id":"chatcmpl-echo","model":"gpt-4o","object":"chat.completion.chunk"}
      """
    And the response body should contain template literal:
      """
      {"choices":[{"delta":{},"finish_reason":"stop","index":0}],"created":1741569952,"id":"chatcmpl-echo","model":"gpt-4o","object":"chat.completion.chunk"}
      """
    And the response body should contain "data: [DONE]"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat-echo" until status 404
