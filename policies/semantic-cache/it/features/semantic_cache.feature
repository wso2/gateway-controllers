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

@semantic-cache
Feature: Semantic cache policy
  As an API developer
  I want to cache LLM responses based on semantic similarity
  So that I can reduce latency and costs for similar requests
  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"

  Scenario: First request is a cache miss
    Given I generate a unique value from "sc-miss" and store it as "apiName"
    And I generate a unique API version from "sc-miss" and store it as "apiVersion"
    And I generate a unique API context from "/sc-miss" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName}                    |
      | spec.displayName       | ${CTX:apiName}                    |
      | spec.version           | ${CTX:apiVersion}                 |
      | spec.context           | ${CTX:apiContext}/$version        |
      | spec.upstream.main.url | http://testbench:3002              |
      | spec.operations        | [{"method":"POST","path":"/chat","policies":[{"name":"semantic-cache","version":"v1","params":{"similarityThreshold":0.9,"cacheUnauthenticated":true}}]},{"method":"GET","path":"/health"}] |
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"prompt":"unique first-contact prompt about lighthouse keepers"}
      """
    Then the response status code should be 200
    And the response header "X-Cache-Status" should not exist

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  Scenario: An identical repeated request is a cache hit
    Given I generate a unique value from "sc-hit" and store it as "apiName"
    And I generate a unique API version from "sc-hit" and store it as "apiVersion"
    And I generate a unique API context from "/sc-hit" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName}                    |
      | spec.displayName       | ${CTX:apiName}                    |
      | spec.version           | ${CTX:apiVersion}                 |
      | spec.context           | ${CTX:apiContext}/$version        |
      | spec.upstream.main.url | http://testbench:3002              |
      | spec.operations        | [{"method":"POST","path":"/chat","policies":[{"name":"semantic-cache","version":"v1","params":{"similarityThreshold":0.9,"cacheUnauthenticated":true}}]},{"method":"GET","path":"/health"}] |
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" until status 200 with body:
      """
      {"prompt":"What is the capital of Germany?"}
      """

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" until header "X-Cache-Status" is "HIT" with body:
      """
      {"prompt":"What is the capital of Germany?"}
      """

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  # The embedding mock normalizes case before comparing vectors, so this case exercises
  # semantic matching rather than exact-string matching.
  Scenario: A semantically similar request (case variant) returns the cached response
    Given I generate a unique value from "sc-similar" and store it as "apiName"
    And I generate a unique API version from "sc-similar" and store it as "apiVersion"
    And I generate a unique API context from "/sc-similar" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName}                    |
      | spec.displayName       | ${CTX:apiName}                    |
      | spec.version           | ${CTX:apiVersion}                 |
      | spec.context           | ${CTX:apiContext}/$version        |
      | spec.upstream.main.url | http://testbench:3002              |
      | spec.operations        | [{"method":"POST","path":"/chat","policies":[{"name":"semantic-cache","version":"v1","params":{"similarityThreshold":0.9,"cacheUnauthenticated":true}}]},{"method":"GET","path":"/health"}] |
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" until status 200 with body:
      """
      {"prompt":"capital of italy"}
      """

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"prompt":"Capital of Italy"}
      """
    Then the response status code should be 200
    And the response header "X-Cache-Status" should be "HIT"
    And the JSON response field "json.prompt" should be "capital of italy"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  # With no jsonPath the policy embeds the whole request body. The testbench's embeddings give
  # these two bodies a similarity of about 0.80. The policy compares it with 0.6 + 0.4 x the
  # threshold, so 0.99 needs 0.996 and the related request misses.
  Scenario: A high similarity threshold rejects a related but distinct request
    Given I generate a unique value from "sc-high-threshold" and store it as "apiName"
    And I generate a unique API version from "sc-high-threshold" and store it as "apiVersion"
    And I generate a unique API context from "/sc-high-threshold" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName}                    |
      | spec.displayName       | ${CTX:apiName}                    |
      | spec.version           | ${CTX:apiVersion}                 |
      | spec.context           | ${CTX:apiContext}/$version        |
      | spec.upstream.main.url | http://testbench:3002              |
      | spec.operations        | [{"method":"POST","path":"/chat","policies":[{"name":"semantic-cache","version":"v1","params":{"similarityThreshold":0.99,"cacheUnauthenticated":true}}]},{"method":"GET","path":"/health"}] |
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" until status 200 with body:
      """
      {"prompt":"What is the capital of France?"}
      """

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"prompt":"What is the capital of Germany?"}
      """
    Then the response status code should be 200
    And the response header "X-Cache-Status" should not exist

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  # The same pair of bodies as the high-threshold scenario above, about 0.80 similar. A 0.4
  # threshold needs only 0.76, so the Germany request is served France's cached response. It is
  # sent once: a repeated request would hit the entry its own first try had cached.
  Scenario: A low similarity threshold matches a broader range of requests
    Given I generate a unique value from "sc-low-threshold" and store it as "apiName"
    And I generate a unique API version from "sc-low-threshold" and store it as "apiVersion"
    And I generate a unique API context from "/sc-low-threshold" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName}                    |
      | spec.displayName       | ${CTX:apiName}                    |
      | spec.version           | ${CTX:apiVersion}                 |
      | spec.context           | ${CTX:apiContext}/$version        |
      | spec.upstream.main.url | http://testbench:3002              |
      | spec.operations        | [{"method":"POST","path":"/chat","policies":[{"name":"semantic-cache","version":"v1","params":{"similarityThreshold":0.4,"cacheUnauthenticated":true}}]},{"method":"GET","path":"/health"}] |
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" until status 200 with body:
      """
      {"prompt":"What is the capital of France?"}
      """

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"prompt":"What is the capital of Germany?"}
      """
    Then the response status code should be 200
    And the response header "X-Cache-Status" should be "HIT"
    And the JSON response field "json.prompt" should be "What is the capital of France?"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  Scenario: JSONPath extraction embeds only the targeted field
    Given I generate a unique value from "sc-jsonpath" and store it as "apiName"
    And I generate a unique API version from "sc-jsonpath" and store it as "apiVersion"
    And I generate a unique API context from "/sc-jsonpath" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName}                    |
      | spec.displayName       | ${CTX:apiName}                    |
      | spec.version           | ${CTX:apiVersion}                 |
      | spec.context           | ${CTX:apiContext}/$version        |
      | spec.upstream.main.url | http://testbench:3002              |
      | spec.operations        | [{"method":"POST","path":"/chat","policies":[{"name":"semantic-cache","version":"v1","params":{"similarityThreshold":0.9,"jsonPath":"$.messages[0].content","cacheUnauthenticated":true}}]},{"method":"GET","path":"/health"}] |
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I set header "Content-Type" to "application/json"
    And I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" until status 200 with body:
      """
      {"messages":[{"role":"user","content":"Hello AI assistant"}],"metadata":"request-1"}
      """

    # Same content field, different metadata - should still hit since only the content field is embedded
    When I set header "Content-Type" to "application/json"
    And I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"messages":[{"role":"user","content":"Hello AI assistant"}],"metadata":"request-2-different"}
      """
    Then the response status code should be 200
    And the response header "X-Cache-Status" should be "HIT"
    And the JSON response field "json.metadata" should be "request-1"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  Scenario: A JSONPath that does not resolve is rejected as a policy error
    Given I generate a unique value from "sc-invalid-jsonpath" and store it as "apiName"
    And I generate a unique API version from "sc-invalid-jsonpath" and store it as "apiVersion"
    And I generate a unique API context from "/sc-invalid-jsonpath" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName}                    |
      | spec.displayName       | ${CTX:apiName}                    |
      | spec.version           | ${CTX:apiVersion}                 |
      | spec.context           | ${CTX:apiContext}/$version        |
      | spec.upstream.main.url | http://testbench:3002              |
      | spec.operations        | [{"method":"POST","path":"/chat","policies":[{"name":"semantic-cache","version":"v1","params":{"similarityThreshold":0.9,"jsonPath":"$.nonexistent.field"}}]},{"method":"GET","path":"/health"}] |
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"message":"This field exists but not the expected path"}
      """
    Then the response status code should be 400
    And the response should be valid JSON
    And the response body should contain "SEMANTIC_CACHE"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  Scenario: An empty request body is handled gracefully
    Given I generate a unique value from "sc-empty-body" and store it as "apiName"
    And I generate a unique API version from "sc-empty-body" and store it as "apiVersion"
    And I generate a unique API context from "/sc-empty-body" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName}                    |
      | spec.displayName       | ${CTX:apiName}                    |
      | spec.version           | ${CTX:apiVersion}                 |
      | spec.context           | ${CTX:apiContext}/$version        |
      | spec.upstream.main.url | http://testbench:3002              |
      | spec.operations        | [{"method":"POST","path":"/chat","policies":[{"name":"semantic-cache","version":"v1","params":{"similarityThreshold":0.9,"cacheUnauthenticated":true}}]},{"method":"GET","path":"/health"}] |
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" until status 200 with body:
      """
      """

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  Scenario: A non-200 upstream response is not cached
    Given I generate a unique value from "sc-non-200" and store it as "apiName"
    And I generate a unique API version from "sc-non-200" and store it as "apiVersion"
    And I generate a unique API context from "/sc-non-200" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName}                    |
      | spec.displayName       | ${CTX:apiName}                    |
      | spec.version           | ${CTX:apiVersion}                 |
      | spec.context           | ${CTX:apiContext}/$version        |
      | spec.upstream.main.url | http://testbench:3002              |
      | spec.operations        | [{"method":"POST","path":"/status/500","policies":[{"name":"semantic-cache","version":"v1","params":{"similarityThreshold":0.9,"cacheUnauthenticated":true}}]},{"method":"GET","path":"/health"}] |
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/status/500" with body:
      """
      {"prompt":"unique-non-200-test-prompt"}
      """
    Then the response status code should be 500

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/status/500" with body:
      """
      {"prompt":"unique-non-200-test-prompt"}
      """
    Then the response status code should be 500
    And the response header "X-Cache-Status" should not exist

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  Scenario: An embedding provider failure allows the request to proceed uncached
    Given I generate a unique value from "sc-embed-error" and store it as "apiName"
    And I generate a unique API version from "sc-embed-error" and store it as "apiVersion"
    And I generate a unique API context from "/sc-embed-error" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName}                    |
      | spec.displayName       | ${CTX:apiName}                    |
      | spec.version           | ${CTX:apiVersion}                 |
      | spec.context           | ${CTX:apiContext}/$version        |
      | spec.upstream.main.url | http://testbench:3002              |
      | spec.operations        | [{"method":"POST","path":"/chat","policies":[{"name":"semantic-cache","version":"v1","params":{"similarityThreshold":0.9,"cacheUnauthenticated":true}}]},{"method":"GET","path":"/health"}] |
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    # The embeddings mock returns 500 for any input containing both "error" and "simulate"
    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"prompt":"error simulate embedding failure"}
      """
    Then the response status code should be 200

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  # SC1: The upstream is reached through fault-injection, which counts its requests, and echoes the
  # X-Attempt header, so the repeated request's body shows whose response it is.
  Scenario: An authenticated caller's repeated prompt is answered from the cache without calling the upstream
    Given I generate a unique value from "sc-auth-hit" and store it as "apiName"
    And I generate a unique API version from "sc-auth-hit" and store it as "apiVersion"
    And I generate a unique API context from "/sc-auth-hit" and store it as "apiContext"
    And I get a JWT token from the mock JWKS server with issuer "http://testbench:3001/token" and claims "sub=alice" and store it as "callerToken"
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
      | spec.operations        | [{"method":"POST","path":"/chat","policies":[{"name":"jwt-auth","version":"v1","params":{"issuers":["mock-jwks"]}},{"name":"semantic-cache","version":"v1","params":{"similarityThreshold":0.9}}]},{"method":"GET","path":"/health"}] |
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200
    When I send a "PUT" request to the "fault-injection" service at "/test/scripts/${CTX:apiName}" with body:
      """
      {"forwardPort":3002,"steps":[]}
      """
    Then the response status code should be 200

    When I set header "Authorization" to "Bearer ${CTX:callerToken}"
    And I set header "X-Attempt" to "first"
    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"prompt":"What is the capital of France?"}
      """
    Then the response status code should be 200
    And the response header "X-Cache-Status" should not exist
    And the JSON response field "headers.X-Attempt" should be "first"

    When I set header "X-Attempt" to "second"
    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"prompt":"What is the capital of France?"}
      """
    Then the response status code should be 200
    And the response header "X-Cache-Status" should be "HIT"
    And the response header "Content-Type" should be "application/json"
    And the JSON response field "headers.X-Attempt" should be "first"
    When I send a "GET" request to the "fault-injection" service at "/test/scripts/${CTX:apiName}"
    Then the JSON response field "received" should be 1

    When I clear all headers
    And I authenticate using basic auth as "admin"
    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  # SC2: The testbench's embeddings give the reworded prompt a similarity of about 0.82 and the
  # unrelated one about 0. A 0.4 threshold needs 0.76.
  Scenario: A reworded prompt is served from the cache and an unrelated one is not
    Given I generate a unique value from "sc-paraphrase" and store it as "apiName"
    And I generate a unique API version from "sc-paraphrase" and store it as "apiVersion"
    And I generate a unique API context from "/sc-paraphrase" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3002      |
      | spec.operations        | [{"method":"POST","path":"/chat","policies":[{"name":"semantic-cache","version":"v1","params":{"similarityThreshold":0.4,"cacheUnauthenticated":true,"jsonPath":"$.prompt"}}]},{"method":"GET","path":"/health"}] |
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"prompt":"What is the capital city of France today"}
      """
    Then the response status code should be 200
    And the response header "X-Cache-Status" should not exist

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"prompt":"Tell me what is the capital city of France"}
      """
    Then the response status code should be 200
    And the response header "X-Cache-Status" should be "HIT"
    And the JSON response field "json.prompt" should be "What is the capital city of France today"

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"prompt":"Write a short poem about volcanoes in Iceland"}
      """
    Then the response status code should be 200
    And the response header "X-Cache-Status" should not exist

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  # SC3: The capture service answers the embedding calls with a scripted vector, so each prompt's
  # cosine similarity to the cached one is known: the policy needs 0.6 + 0.4 x the threshold.
  Scenario Outline: The hit boundary is 0.6 + 0.4 x similarityThreshold (<threshold>)
    Given I generate a unique value from "sc-boundary" and store it as "apiName"
    And I generate a unique API version from "sc-boundary" and store it as "apiVersion"
    And I generate a unique API context from "/sc-boundary" and store it as "apiContext"
    And I resolve the "capture" service URL at "/${CTX:apiName}/embeddings" and store it as "embeddingURL"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3002      |
      | spec.operations        | [{"method":"POST","path":"/chat","policies":[{"name":"semantic-cache","version":"v1","params":{"similarityThreshold":<threshold>,"cacheUnauthenticated":true,"embeddingEndpoint":"${CTX:embeddingURL}","embeddingDimension":2}}]},{"method":"GET","path":"/health"}] |
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I send a "PUT" request to the "capture" service at "/test/responses?path=/${CTX:apiName}/embeddings" with body:
      """
      {"body":"{\"data\":[{\"embedding\":[1,0]}]}","contentType":"application/json"}
      """
    Then the response status code should be 200
    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"prompt":"cached"}
      """
    Then the response status code should be 200
    And the response header "X-Cache-Status" should not exist

    When I send a "PUT" request to the "capture" service at "/test/responses?path=/${CTX:apiName}/embeddings" with body:
      """
      {"body":"{\"data\":[{\"embedding\":[<above>]}]}","contentType":"application/json"}
      """
    Then the response status code should be 200
    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"prompt":"just above the boundary"}
      """
    Then the response status code should be 200
    And the response header "X-Cache-Status" should be "HIT"
    And the JSON response field "json.prompt" should be "cached"

    When I send a "PUT" request to the "capture" service at "/test/responses?path=/${CTX:apiName}/embeddings" with body:
      """
      {"body":"{\"data\":[{\"embedding\":[<below>]}]}","contentType":"application/json"}
      """
    Then the response status code should be 200
    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"prompt":"just below the boundary"}
      """
    Then the response status code should be 200
    And the response header "X-Cache-Status" should not exist

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

    Examples:
      | threshold | above         | below         |
      | 0.0       | 0.62,0.784602 | 0.58,0.814616 |
      | 0.5       | 0.82,0.572364 | 0.78,0.625780 |

  # SC3: A threshold of 1.0 needs a similarity of 1, so a near-duplicate at 0.995 is a miss.
  Scenario: A similarityThreshold of 1.0 does not match a near-duplicate
    Given I generate a unique value from "sc-boundary-one" and store it as "apiName"
    And I generate a unique API version from "sc-boundary-one" and store it as "apiVersion"
    And I generate a unique API context from "/sc-boundary-one" and store it as "apiContext"
    And I resolve the "capture" service URL at "/${CTX:apiName}/embeddings" and store it as "embeddingURL"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3002      |
      | spec.operations        | [{"method":"POST","path":"/chat","policies":[{"name":"semantic-cache","version":"v1","params":{"similarityThreshold":1.0,"cacheUnauthenticated":true,"embeddingEndpoint":"${CTX:embeddingURL}","embeddingDimension":2}}]},{"method":"GET","path":"/health"}] |
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I send a "PUT" request to the "capture" service at "/test/responses?path=/${CTX:apiName}/embeddings" with body:
      """
      {"body":"{\"data\":[{\"embedding\":[1,0]}]}","contentType":"application/json"}
      """
    Then the response status code should be 200
    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"prompt":"cached"}
      """
    Then the response status code should be 200
    And the response header "X-Cache-Status" should not exist

    When I send a "PUT" request to the "capture" service at "/test/responses?path=/${CTX:apiName}/embeddings" with body:
      """
      {"body":"{\"data\":[{\"embedding\":[0.995,0.099875]}]}","contentType":"application/json"}
      """
    Then the response status code should be 200
    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"prompt":"near-duplicate"}
      """
    Then the response status code should be 200
    And the response header "X-Cache-Status" should not exist

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  # SC12: Only the text at jsonPath is embedded, so everything else in the body may differ.
  Scenario Outline: Requests with the same text at jsonPath hit whatever else differs (<jsonPath>)
    Given I generate a unique value from "sc-same-text" and store it as "apiName"
    And I generate a unique API version from "sc-same-text" and store it as "apiVersion"
    And I generate a unique API context from "/sc-same-text" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3002      |
      | spec.operations        | [{"method":"POST","path":"/chat","policies":[{"name":"semantic-cache","version":"v1","params":{"similarityThreshold":0.9,"cacheUnauthenticated":true,"jsonPath":"<jsonPath>"}}]},{"method":"GET","path":"/health"}] |
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      <first>
      """
    Then the response status code should be 200
    And the response header "X-Cache-Status" should not exist

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      <second>
      """
    Then the response status code should be 200
    And the response header "X-Cache-Status" should be "HIT"
    And the JSON response field "json.model" should be "model-a"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

    Examples:
      | jsonPath               | first                                                                                                                                 | second |
      | $.messages[-1].content | {"model":"model-a","temperature":0,"messages":[{"role":"system","content":"Be brief"},{"role":"user","content":"Name three rivers"}]} | {"model":"model-b","temperature":1,"messages":[{"role":"system","content":"Answer in French"},{"role":"user","content":"Hi"},{"role":"assistant","content":"Hello"},{"role":"user","content":"Name three rivers"}]} |
      | $.prompt               | {"model":"model-a","prompt":"Name three rivers"}                                                                                      | {"model":"model-b","max_tokens":5,"prompt":"Name three rivers"} |

  # SC13: An empty jsonPath embeds the whole body, so a different model makes a different text: at
  # 0.99 it is a miss, while the identical body is a hit.
  Scenario: An empty jsonPath compares the whole request body
    Given I generate a unique value from "sc-whole-body" and store it as "apiName"
    And I generate a unique API version from "sc-whole-body" and store it as "apiVersion"
    And I generate a unique API context from "/sc-whole-body" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3002      |
      | spec.operations        | [{"method":"POST","path":"/chat","policies":[{"name":"semantic-cache","version":"v1","params":{"similarityThreshold":0.99,"cacheUnauthenticated":true,"jsonPath":""}}]},{"method":"GET","path":"/health"}] |
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"model":"model-a","prompt":"Name three rivers"}
      """
    Then the response status code should be 200
    And the response header "X-Cache-Status" should not exist

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"model":"model-b","prompt":"Name three rivers"}
      """
    Then the response status code should be 200
    And the response header "X-Cache-Status" should not exist

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"model":"model-a","prompt":"Name three rivers"}
      """
    Then the response status code should be 200
    And the response header "X-Cache-Status" should be "HIT"
    And the JSON response field "json.model" should be "model-a"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404
