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

@semantic-cache-providers
Feature: Semantic cache embedding providers and vector store
  As an API developer
  I want each API to use the embedding provider and vector store settings I give it
  So that caching works with my provider and never breaks a request

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"

  # SC16: Only the first embedding call fails. The second request is a miss, which shows the first
  # left nothing in the cache, and the third is a hit.
  Scenario Outline: A <status> from the embedding provider leaves the request uncached
    Given I generate a unique value from "sc-embed-status" and store it as "apiName"
    And I generate a unique API version from "sc-embed-status" and store it as "apiVersion"
    And I generate a unique API context from "/sc-embed-status" and store it as "apiContext"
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
      | spec.upstream.main.url | http://testbench:3002      |
      | spec.operations        | [{"method":"POST","path":"/chat","policies":[{"name":"semantic-cache","version":"v1","params":{"similarityThreshold":0.9,"cacheUnauthenticated":true,"embeddingEndpoint":"${CTX:embedderURL}/v1/embeddings"}}]},{"method":"GET","path":"/health"}] |
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200
    When I send a "PUT" request to the "fault-injection" service at "/test/scripts/${CTX:apiName}-embed" with body:
      """
      {"forwardPort":3004,"steps":[{"status":<status>}]}
      """
    Then the response status code should be 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"prompt":"What is the capital of France?"}
      """
    Then the response status code should be 200
    And the response header "X-Cache-Status" should not exist
    And the JSON response field "json.prompt" should be "What is the capital of France?"

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"prompt":"What is the capital of France?"}
      """
    Then the response status code should be 200
    And the response header "X-Cache-Status" should not exist

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"prompt":"What is the capital of France?"}
      """
    Then the response status code should be 200
    And the response header "X-Cache-Status" should be "HIT"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

    Examples:
      | status |
      | 401    |
      | 429    |
      | 500    |
      | 503    |

  # SC16: Nothing listens on the endpoint's port.
  Scenario: An unreachable embedding provider leaves requests uncached
    Given I generate a unique value from "sc-embed-down" and store it as "apiName"
    And I generate a unique API version from "sc-embed-down" and store it as "apiVersion"
    And I generate a unique API context from "/sc-embed-down" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3002      |
      | spec.operations        | [{"method":"POST","path":"/chat","policies":[{"name":"semantic-cache","version":"v1","params":{"similarityThreshold":0.9,"cacheUnauthenticated":true,"embeddingEndpoint":"http://testbench:3999/v1/embeddings"}}]},{"method":"GET","path":"/health"}] |
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"prompt":"What is the capital of France?"}
      """
    Then the response status code should be 200
    And the response header "X-Cache-Status" should not exist
    And the JSON response field "json.prompt" should be "What is the capital of France?"

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"prompt":"What is the capital of France?"}
      """
    Then the response status code should be 200
    And the response header "X-Cache-Status" should not exist
    And the JSON response field "json.prompt" should be "What is the capital of France?"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  # SC19: The testbench's embeddings have 1536 numbers and the API is set up for 1000.
  Scenario: An embeddingDimension that doesn't match the model leaves requests uncached
    Given I generate a unique value from "sc-dimension" and store it as "apiName"
    And I generate a unique API version from "sc-dimension" and store it as "apiVersion"
    And I generate a unique API context from "/sc-dimension" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3002      |
      | spec.operations        | [{"method":"POST","path":"/chat","policies":[{"name":"semantic-cache","version":"v1","params":{"similarityThreshold":0.9,"cacheUnauthenticated":true,"embeddingDimension":1000}}]},{"method":"GET","path":"/health"}] |
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"prompt":"What is the capital of France?"}
      """
    Then the response status code should be 200
    And the response header "X-Cache-Status" should not exist
    And the JSON response field "json.prompt" should be "What is the capital of France?"

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"prompt":"What is the capital of France?"}
      """
    Then the response status code should be 200
    And the response header "X-Cache-Status" should not exist
    And the JSON response field "json.prompt" should be "What is the capital of France?"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  # SC21: The capture service stands in for the provider, so what it was sent can be read back.
  Scenario Outline: The miss and hit flow works with <provider>, which gets the key in <header>
    Given I generate a unique value from "sc-provider" and store it as "apiName"
    And I generate a unique API version from "sc-provider" and store it as "apiVersion"
    And I generate a unique API context from "/sc-provider" and store it as "apiContext"
    And I resolve the "capture" service URL at "/${CTX:apiName}/embeddings" and store it as "embeddingURL"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3002      |
      | spec.operations        | [{"method":"POST","path":"/chat","policies":[{"name":"semantic-cache","version":"v1","params":{"similarityThreshold":0.9,"cacheUnauthenticated":true,"embeddingProvider":"<provider>","embeddingEndpoint":"${CTX:embeddingURL}","embeddingDimension":2,"embeddingModel":"<model>","apiKey":"provider-key"}}]},{"method":"GET","path":"/health"}] |
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200
    When I send a "PUT" request to the "capture" service at "/test/responses?path=/${CTX:apiName}/embeddings" with body:
      """
      {"body":"{\"data\":[{\"embedding\":[1,0]}]}","contentType":"application/json"}
      """
    Then the response status code should be 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"prompt":"What is the capital of France?"}
      """
    Then the response status code should be 200
    And the response header "X-Cache-Status" should not exist

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"prompt":"What is the capital of France?"}
      """
    Then the response status code should be 200
    And the response header "X-Cache-Status" should be "HIT"
    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:apiName}/embeddings"
    Then the response status code should be 200
    And the JSON response field "headers.<header>[0]" should be "<value>"
    And the JSON response field "body" should contain "<sent>"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

    Examples:
      | provider     | model                  | header        | value               | sent                   |
      | OPENAI       | text-embedding-3-small | Authorization | Bearer provider-key | text-embedding-3-small |
      | MISTRAL      | mistral-embed          | Authorization | Bearer provider-key | mistral-embed          |
      | AZURE_OPENAI |                        | Api-Key       | provider-key        | capital of France      |

  # SC23: The first API sets nothing and uses the gateway's config.toml. The second has its own
  # embedding endpoint, key, dimension and TTL: its entry expires while the first API's is still served.
  Scenario: An API's own embedding and vector store settings apply to that API only
    Given I generate a unique value from "sc-defaults" and store it as "apiName"
    And I generate a unique API version from "sc-defaults" and store it as "apiVersion"
    And I generate a unique API context from "/sc-defaults" and store it as "apiContext"
    And I generate a unique value from "sc-overrides" and store it as "otherName"
    And I generate a unique API version from "sc-overrides" and store it as "otherVersion"
    And I generate a unique API context from "/sc-overrides" and store it as "otherContext"
    And I resolve the "capture" service URL at "/${CTX:otherName}/embeddings" and store it as "embeddingURL"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3002      |
      | spec.operations        | [{"method":"POST","path":"/chat","policies":[{"name":"semantic-cache","version":"v1","params":{"similarityThreshold":0.9,"cacheUnauthenticated":true}}]},{"method":"GET","path":"/health"}] |
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}    |
      | name                   | ${CTX:otherName}             |
      | spec.displayName       | ${CTX:otherName}             |
      | spec.version           | ${CTX:otherVersion}          |
      | spec.context           | ${CTX:otherContext}/$version |
      | spec.upstream.main.url | http://testbench:3002        |
      | spec.operations        | [{"method":"POST","path":"/chat","policies":[{"name":"semantic-cache","version":"v1","params":{"similarityThreshold":0.9,"cacheUnauthenticated":true,"embeddingEndpoint":"${CTX:embeddingURL}","embeddingDimension":2,"apiKey":"own-key","ttl":10}}]},{"method":"GET","path":"/health"}] |
    Then the response should be successful
    And I send a "GET" request to "${CTX:otherContext}/${CTX:otherVersion}/health" until status 200
    When I send a "PUT" request to the "capture" service at "/test/responses?path=/${CTX:otherName}/embeddings" with body:
      """
      {"body":"{\"data\":[{\"embedding\":[1,0]}]}","contentType":"application/json"}
      """
    Then the response status code should be 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"prompt":"What is the capital of France?"}
      """
    Then the response status code should be 200
    And the response header "X-Cache-Status" should not exist

    When I send a "POST" request to "${CTX:otherContext}/${CTX:otherVersion}/chat" with body:
      """
      {"prompt":"What is the capital of France?"}
      """
    Then the response status code should be 200
    And the response header "X-Cache-Status" should not exist

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"prompt":"What is the capital of France?"}
      """
    Then the response status code should be 200
    And the response header "X-Cache-Status" should be "HIT"

    When I send a "POST" request to "${CTX:otherContext}/${CTX:otherVersion}/chat" with body:
      """
      {"prompt":"What is the capital of France?"}
      """
    Then the response status code should be 200
    And the response header "X-Cache-Status" should be "HIT"
    And I send a "POST" request to "${CTX:otherContext}/${CTX:otherVersion}/chat" until header "X-Cache-Status" is "" with body:
      """
      {"prompt":"What is the capital of France?"}
      """

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"prompt":"What is the capital of France?"}
      """
    Then the response status code should be 200
    And the response header "X-Cache-Status" should be "HIT"
    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:otherName}/embeddings"
    Then the response status code should be 200
    And the JSON response field "headers.Authorization[0]" should be "Bearer own-key"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

    When I delete the API "${CTX:otherName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:otherContext}/${CTX:otherVersion}/health" until status 404

  # SC20: A response with no X-Cache-Status is a miss, and that miss stores the entry again.
  Scenario: An entry is served until its ttl passes and is then stored again
    Given I generate a unique value from "sc-ttl" and store it as "apiName"
    And I generate a unique API version from "sc-ttl" and store it as "apiVersion"
    And I generate a unique API context from "/sc-ttl" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3002      |
      | spec.operations        | [{"method":"POST","path":"/chat","policies":[{"name":"semantic-cache","version":"v1","params":{"similarityThreshold":0.9,"cacheUnauthenticated":true,"ttl":10}}]},{"method":"GET","path":"/health"}] |
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"prompt":"What is the capital of France?"}
      """
    Then the response status code should be 200
    And the response header "X-Cache-Status" should not exist

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"prompt":"What is the capital of France?"}
      """
    Then the response status code should be 200
    And the response header "X-Cache-Status" should be "HIT"
    And I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" until header "X-Cache-Status" is "" with body:
      """
      {"prompt":"What is the capital of France?"}
      """
    Then the response status code should be 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"prompt":"What is the capital of France?"}
      """
    Then the response status code should be 200
    And the response header "X-Cache-Status" should be "HIT"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  # SC20: Redis reports that the entry has no expiry.
  Scenario: A ttl of 0 stores entries that don't expire
    Given I generate a unique value from "sc-ttl-zero" and store it as "apiName"
    And I generate a unique API version from "sc-ttl-zero" and store it as "apiVersion"
    And I generate a unique API context from "/sc-ttl-zero" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3002      |
      | spec.operations        | [{"method":"POST","path":"/chat","policies":[{"name":"semantic-cache","version":"v1","params":{"similarityThreshold":0.9,"cacheUnauthenticated":true,"ttl":0}}]},{"method":"GET","path":"/health"}] |
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"prompt":"What is the capital of France?"}
      """
    Then the response status code should be 200
    And the response header "X-Cache-Status" should not exist

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"prompt":"What is the capital of France?"}
      """
    Then the response status code should be 200
    And the response header "X-Cache-Status" should be "HIT"
    And the cached entries of API "${CTX:apiName}" should never expire

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404
