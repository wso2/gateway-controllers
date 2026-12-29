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

@semantic-cache-request-text
Feature: Semantic cache request text
  As an API developer
  I want the text to compare read from each request reliably
  So that a request without usable text is handled predictably

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"

  # SC14: The upstream is reached through fault-injection, which counts no request.
  Scenario Outline: A request whose text can't be read is rejected with 400 (<case>)
    Given I generate a unique value from "sc-unreadable" and store it as "apiName"
    And I generate a unique API version from "sc-unreadable" and store it as "apiVersion"
    And I generate a unique API context from "/sc-unreadable" and store it as "apiContext"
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
      | spec.operations        | [{"method":"POST","path":"/chat","policies":[{"name":"semantic-cache","version":"v1","params":{"similarityThreshold":0.9,"cacheUnauthenticated":true,"jsonPath":"$.messages[-1].content"}}]},{"method":"GET","path":"/health"}] |
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200
    When I send a "PUT" request to the "fault-injection" service at "/test/scripts/${CTX:apiName}" with body:
      """
      {"forwardPort":3002,"steps":[]}
      """
    Then the response status code should be 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      <body>
      """
    Then the response status code should be 400
    And the JSON response field "type" should be "SEMANTIC_CACHE"
    And the JSON response field "message" should contain "Error extracting value from JSONPath: "
    And the response header "X-Cache-Status" should not exist
    When I send a "GET" request to the "fault-injection" service at "/test/scripts/${CTX:apiName}"
    Then the JSON response field "received" should be 0

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

    Examples:
      | case                   | body                                                   |
      | no messages            | {"model":"m"}                                          |
      | no content             | {"messages":[{"role":"user"}]}                         |
      | an array of parts      | {"messages":[{"role":"user","content":[{"type":"text","text":"Describe this"},{"type":"image_url","image_url":{"url":"https://example.com/a.png"}}]}]} |
      | an object              | {"messages":[{"role":"user","content":{"text":"hi"}}]} |
      | a boolean              | {"messages":[{"role":"user","content":true}]}          |
      | null                   | {"messages":[{"role":"user","content":null}]}          |
      | a body that isn't JSON | plain text, not JSON                                   |

  # SC15: An empty string at jsonPath leaves nothing to embed. fault-injection stands before the upstream and the
  # embeddings service and counts the requests of each.
  Scenario: An empty string at jsonPath goes to the upstream without an embedding call
    Given I generate a unique value from "sc-empty-text" and store it as "apiName"
    And I generate a unique API version from "sc-empty-text" and store it as "apiVersion"
    And I generate a unique API context from "/sc-empty-text" and store it as "apiContext"
    And I resolve the "fault-injection" service URL at "/${CTX:apiName}" and store it as "upstreamURL"
    When I send a "PUT" request to the "fault-injection" service at "/test/scripts/${CTX:apiName}" with body:
      """
      {"forwardPort":3002,"steps":[]}
      """
    Then the response status code should be 200
    And I resolve the "fault-injection" service URL at "/${CTX:apiName}-embed" and store it as "embedderURL"
    When I send a "PUT" request to the "fault-injection" service at "/test/scripts/${CTX:apiName}-embed" with body:
      """
      {"forwardPort":3004,"steps":[]}
      """
    Then the response status code should be 200
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | ${CTX:upstreamURL}         |
      | spec.operations        | [{"method":"POST","path":"/chat","policies":[{"name":"semantic-cache","version":"v1","params":{"similarityThreshold":0.9,"cacheUnauthenticated":true,"jsonPath":"$.prompt","embeddingEndpoint":"${CTX:embedderURL}/v1/embeddings"}}]},{"method":"GET","path":"/health"}] |
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200
    When I send a "PUT" request to the "fault-injection" service at "/test/scripts/${CTX:apiName}" with body:
      """
      {"forwardPort":3002,"steps":[]}
      """
    Then the response status code should be 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"prompt":""}
      """
    Then the response status code should be 200
    And the response header "X-Cache-Status" should not exist

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"prompt":""}
      """
    Then the response status code should be 200
    And the response header "X-Cache-Status" should not exist
    When I send a "GET" request to the "fault-injection" service at "/test/scripts/${CTX:apiName}"
    Then the JSON response field "received" should be 2
    When I send a "GET" request to the "fault-injection" service at "/test/scripts/${CTX:apiName}-embed"
    Then the JSON response field "received" should be 0

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  # SC15: An empty body leaves nothing to embed. fault-injection stands before the upstream and the
  # embeddings service and counts the requests of each.
  Scenario: An empty request body goes to the upstream without an embedding call
    Given I generate a unique value from "sc-no-body" and store it as "apiName"
    And I generate a unique API version from "sc-no-body" and store it as "apiVersion"
    And I generate a unique API context from "/sc-no-body" and store it as "apiContext"
    And I resolve the "fault-injection" service URL at "/${CTX:apiName}" and store it as "upstreamURL"
    When I send a "PUT" request to the "fault-injection" service at "/test/scripts/${CTX:apiName}" with body:
      """
      {"forwardPort":3002,"steps":[]}
      """
    Then the response status code should be 200
    And I resolve the "fault-injection" service URL at "/${CTX:apiName}-embed" and store it as "embedderURL"
    When I send a "PUT" request to the "fault-injection" service at "/test/scripts/${CTX:apiName}-embed" with body:
      """
      {"forwardPort":3004,"steps":[]}
      """
    Then the response status code should be 200
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | ${CTX:upstreamURL}         |
      | spec.operations        | [{"method":"POST","path":"/chat","policies":[{"name":"semantic-cache","version":"v1","params":{"similarityThreshold":0.9,"cacheUnauthenticated":true,"jsonPath":"$.prompt","embeddingEndpoint":"${CTX:embedderURL}/v1/embeddings"}}]},{"method":"GET","path":"/health"}] |
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200
    When I send a "PUT" request to the "fault-injection" service at "/test/scripts/${CTX:apiName}" with body:
      """
      {"forwardPort":3002,"steps":[]}
      """
    Then the response status code should be 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      
      """
    Then the response status code should be 200
    And the response header "X-Cache-Status" should not exist

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      
      """
    Then the response status code should be 200
    And the response header "X-Cache-Status" should not exist
    When I send a "GET" request to the "fault-injection" service at "/test/scripts/${CTX:apiName}"
    Then the JSON response field "received" should be 2
    When I send a "GET" request to the "fault-injection" service at "/test/scripts/${CTX:apiName}-embed"
    Then the JSON response field "received" should be 0

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404
