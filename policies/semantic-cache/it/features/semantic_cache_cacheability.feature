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

@semantic-cache-cacheability
Feature: Semantic cache response eligibility
  As an API developer
  I want only complete, shareable responses cached
  So that errors and private responses are never replayed

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"

  # SC8: set-headers comes after the cache in the chain, so in the response it runs first and the
  # cache sees the Cache-Control it adds.
  Scenario Outline: A response marked <cacheControl> is delivered and not cached
    Given I generate a unique value from "sc-cache-control" and store it as "apiName"
    And I generate a unique API version from "sc-cache-control" and store it as "apiVersion"
    And I generate a unique API context from "/sc-cache-control" and store it as "apiContext"
    And I resolve the "fault-injection" service URL at "/${CTX:apiName}" and store it as "upstreamURL"
    When I send a "PUT" request to the "fault-injection" service at "/test/scripts/${CTX:apiName}" with body:
      """
      {"forwardPort":3002,"steps":[]}
      """
    Then the response status code should be 200
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | ${CTX:upstreamURL}         |
      | spec.operations        | [{"method":"POST","path":"/chat","policies":[{"name":"semantic-cache","version":"v1","params":{"similarityThreshold":0.9,"cacheUnauthenticated":true}},{"name":"set-headers","version":"v1","params":{"response":{"headers":[{"name":"Cache-Control","value":"<cacheControl>"}]}}}]},{"method":"GET","path":"/health"}] |
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200
    When I send a "PUT" request to the "fault-injection" service at "/test/scripts/${CTX:apiName}" with body:
      """
      {"forwardPort":3002,"steps":[]}
      """
    Then the response status code should be 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"prompt":"What is the capital of France?"}
      """
    Then the response status code should be 200
    And the response header "X-Cache-Status" should not exist
    And the response header "Cache-Control" should be "<cacheControl>"
    And the JSON response field "json.prompt" should be "What is the capital of France?"

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"prompt":"What is the capital of France?"}
      """
    Then the response status code should be 200
    And the response header "X-Cache-Status" should not exist
    And the response header "Cache-Control" should be "<cacheControl>"
    And the JSON response field "json.prompt" should be "What is the capital of France?"
    When I send a "GET" request to the "fault-injection" service at "/test/scripts/${CTX:apiName}"
    Then the JSON response field "received" should be 2

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

    Examples:
      | cacheControl                         |
      | no-store                             |
      | private                              |
      | no-cache                             |
      | No-Store                             |
      | max-age=60, PRIVATE                  |
      | max-age=0, No-Cache, must-revalidate |

  # SC9: The capture service answers with a scripted status and body.
  Scenario Outline: A <status> response with <kind> is delivered unchanged and not cached
    Given I generate a unique value from "sc-uncacheable" and store it as "apiName"
    And I generate a unique API version from "sc-uncacheable" and store it as "apiVersion"
    And I generate a unique API context from "/sc-uncacheable" and store it as "apiContext"
    And I resolve the "capture" service URL at "/${CTX:apiName}" and store it as "upstreamURL"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | ${CTX:upstreamURL}         |
      | spec.operations        | [{"method":"POST","path":"/chat","policies":[{"name":"semantic-cache","version":"v1","params":{"similarityThreshold":0.9,"cacheUnauthenticated":true}}]},{"method":"GET","path":"/health"}] |
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200
    When I send a "PUT" request to the "capture" service at "/test/responses?path=/${CTX:apiName}/chat" with body:
      """
      {"status":<status>,"contentType":"<contentType>","body":"<body>"}
      """
    Then the response status code should be 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"prompt":"What is the capital of France?"}
      """
    Then the response status code should be <status>
    And the response header "X-Cache-Status" should not exist
    And the response body should be:
      """
      <body>
      """

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"prompt":"What is the capital of France?"}
      """
    Then the response status code should be <status>
    And the response header "X-Cache-Status" should not exist
    And the response body should be:
      """
      <body>
      """

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

    Examples:
      | status | kind        | contentType      | body                 |
      | 201    | a JSON body | application/json | {}                   |
      | 404    | a JSON body | application/json | {}                   |
      | 503    | a JSON body | application/json | {}                   |
      | 200    | a text body | text/plain       | plain text, not JSON |

  # SC9: An empty body leaves nothing to store.
  Scenario: An empty 200 response is delivered unchanged and not cached
    Given I generate a unique value from "sc-empty-response" and store it as "apiName"
    And I generate a unique API version from "sc-empty-response" and store it as "apiVersion"
    And I generate a unique API context from "/sc-empty-response" and store it as "apiContext"
    And I resolve the "capture" service URL at "/${CTX:apiName}" and store it as "upstreamURL"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | ${CTX:upstreamURL}         |
      | spec.operations        | [{"method":"POST","path":"/chat","policies":[{"name":"semantic-cache","version":"v1","params":{"similarityThreshold":0.9,"cacheUnauthenticated":true}}]},{"method":"GET","path":"/health"}] |
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200
    When I send a "PUT" request to the "capture" service at "/test/responses?path=/${CTX:apiName}/chat" with body:
      """
      {"status":200,"contentType":"application/json","body":""}
      """
    Then the response status code should be 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"prompt":"What is the capital of France?"}
      """
    Then the response status code should be 200
    And the response header "X-Cache-Status" should not exist
    And the response body should be empty

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"prompt":"What is the capital of France?"}
      """
    Then the response status code should be 200
    And the response header "X-Cache-Status" should not exist
    And the response body should be empty

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  # SC10: The stream has an empty delta, a comment and a data line that isn't JSON, which add no text.
  Scenario: A streamed response is delivered as sent and served from the cache as one completion
    Given I generate a unique value from "sc-stream" and store it as "apiName"
    And I generate a unique API version from "sc-stream" and store it as "apiVersion"
    And I generate a unique API context from "/sc-stream" and store it as "apiContext"
    And I resolve the "capture" service URL at "/${CTX:apiName}" and store it as "upstreamURL"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | ${CTX:upstreamURL}         |
      | spec.operations        | [{"method":"POST","path":"/chat","policies":[{"name":"semantic-cache","version":"v1","params":{"similarityThreshold":0.9,"cacheUnauthenticated":true,"jsonPath":"$.prompt"}}]},{"method":"GET","path":"/health"}] |
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200
    When I send a "PUT" request to the "capture" service at "/test/responses?path=/${CTX:apiName}/chat" with body:
      """
      {"contentType":"text/event-stream","body":"data: {\"id\":\"c1\",\"object\":\"chat.completion.chunk\",\"model\":\"m\",\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"content\":\"\"},\"finish_reason\":null}]}\n\ndata: {\"id\":\"c1\",\"object\":\"chat.completion.chunk\",\"model\":\"m\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"Paris is \"},\"finish_reason\":null}]}\n\n: keep-alive\n\ndata: not JSON\n\ndata: {\"id\":\"c1\",\"object\":\"chat.completion.chunk\",\"model\":\"m\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"the capital.\"},\"finish_reason\":null}]}\n\ndata: {\"id\":\"c1\",\"object\":\"chat.completion.chunk\",\"model\":\"m\",\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n"}
      """
    Then the response status code should be 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"stream":true,"prompt":"What is the capital of France?"}
      """
    Then the response status code should be 200
    And the response header "X-Cache-Status" should not exist
    And the response header "Content-Type" should contain "text/event-stream"
    And the response body should contain "data: not JSON"
    And the response body should contain "data: [DONE]"
    And the response body should contain "chat.completion.chunk"

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"stream":true,"prompt":"What is the capital of France?"}
      """
    Then the response status code should be 200
    And the response header "X-Cache-Status" should be "HIT"
    And the JSON response field "object" should be "chat.completion"
    And the JSON response field "choices[0].message.role" should be "assistant"
    And the JSON response field "choices[0].message.content" should be "Paris is the capital."
    And the JSON response field "choices[0].finish_reason" should be "stop"
    And the JSON response field "choices[0].delta" should not exist
    And the response header "Content-Type" should be "application/json"

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"stream":false,"prompt":"What is the capital of France?"}
      """
    Then the response status code should be 200
    And the response header "X-Cache-Status" should be "HIT"
    And the JSON response field "object" should be "chat.completion"
    And the JSON response field "choices[0].message.role" should be "assistant"
    And the JSON response field "choices[0].message.content" should be "Paris is the capital."
    And the JSON response field "choices[0].finish_reason" should be "stop"
    And the JSON response field "choices[0].delta" should not exist
    And the response header "Content-Type" should be "application/json"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  # SC26: The guardrail comes before the cache, so a blocked prompt never reaches it.
  Scenario: A prompt a request guardrail blocks is blocked again when repeated
    Given I generate a unique value from "sc-guard-request" and store it as "apiName"
    And I generate a unique API version from "sc-guard-request" and store it as "apiVersion"
    And I generate a unique API context from "/sc-guard-request" and store it as "apiContext"
    And I resolve the "fault-injection" service URL at "/${CTX:apiName}" and store it as "upstreamURL"
    When I send a "PUT" request to the "fault-injection" service at "/test/scripts/${CTX:apiName}" with body:
      """
      {"forwardPort":3002,"steps":[]}
      """
    Then the response status code should be 200
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | ${CTX:upstreamURL}         |
      | spec.operations        | [{"method":"POST","path":"/chat","policies":[{"name":"regex-guardrail","version":"v1","params":{"request":{"enabled":true,"regex":"forbidden","jsonPath":"","invert":true}}},{"name":"semantic-cache","version":"v1","params":{"similarityThreshold":0.9,"cacheUnauthenticated":true}}]},{"method":"GET","path":"/health"}] |
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200
    When I send a "PUT" request to the "fault-injection" service at "/test/scripts/${CTX:apiName}" with body:
      """
      {"forwardPort":3002,"steps":[]}
      """
    Then the response status code should be 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"prompt":"a forbidden topic"}
      """
    Then the response status code should be 422
    And the response header "X-Cache-Status" should not exist

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"prompt":"a forbidden topic"}
      """
    Then the response status code should be 422
    And the response header "X-Cache-Status" should not exist

    When I send a "GET" request to the "fault-injection" service at "/test/scripts/${CTX:apiName}"
    Then the JSON response field "received" should be 0

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  # SC26: Response policies run last to first, so a guardrail after the cache replaces the response
  # before the cache sees it. The upstream echoes the prompt, which puts the blocked word in it.
  Scenario: A response a guardrail replaces is not cached
    Given I generate a unique value from "sc-guard-response" and store it as "apiName"
    And I generate a unique API version from "sc-guard-response" and store it as "apiVersion"
    And I generate a unique API context from "/sc-guard-response" and store it as "apiContext"
    And I resolve the "fault-injection" service URL at "/${CTX:apiName}" and store it as "upstreamURL"
    When I send a "PUT" request to the "fault-injection" service at "/test/scripts/${CTX:apiName}" with body:
      """
      {"forwardPort":3002,"steps":[]}
      """
    Then the response status code should be 200
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | ${CTX:upstreamURL}         |
      | spec.operations        | [{"method":"POST","path":"/chat","policies":[{"name":"semantic-cache","version":"v1","params":{"similarityThreshold":0.9,"cacheUnauthenticated":true}},{"name":"regex-guardrail","version":"v1","params":{"response":{"enabled":true,"regex":"forbidden","jsonPath":"","invert":true}}}]},{"method":"GET","path":"/health"}] |
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200
    When I send a "PUT" request to the "fault-injection" service at "/test/scripts/${CTX:apiName}" with body:
      """
      {"forwardPort":3002,"steps":[]}
      """
    Then the response status code should be 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"prompt":"a forbidden topic"}
      """
    Then the response status code should be 422
    And the response header "X-Cache-Status" should not exist

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"prompt":"a forbidden topic"}
      """
    Then the response status code should be 422
    And the response header "X-Cache-Status" should not exist

    When I send a "GET" request to the "fault-injection" service at "/test/scripts/${CTX:apiName}"
    Then the JSON response field "received" should be 2

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404
