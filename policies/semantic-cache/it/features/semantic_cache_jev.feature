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

@semantic-cache-jev
Feature: Semantic cache admission with TypeSafe Jev
  As an API developer
  I want Jev to decide which responses are worth caching
  So that answers that go stale or depend on context are not reused

  # The testbench's Jev answers low unless a "jev:<question>=<value>" marker in the prompt sets an
  # answer. A scenario points jevBaseURL at its own partition, so it can count its own requests.
  # The gateway logs at debug level, where the policy reports its decision (overlays/jev.toml).

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"

  # SC27: Jev answers 0.05 to every question, below the default threshold of 0.7.
  Scenario: A response Jev clears is stored
    Given I generate a unique value from "sc-jev-store" and store it as "apiName"
    And I generate a unique API version from "sc-jev-store" and store it as "apiVersion"
    And I generate a unique API context from "/sc-jev-store" and store it as "apiContext"
    And I generate a unique resource name from "sc-jev" and store it as "jevPartition"
    And I resolve the "jev" service URL at "/${CTX:jevPartition}/ok" and store it as "jevURL"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}       |
      | name                   | ${CTX:apiName}                  |
      | spec.displayName       | ${CTX:apiName}                  |
      | spec.version           | ${CTX:apiVersion}               |
      | spec.context           | ${CTX:apiContext}/$version      |
      | spec.upstream.main.url | http://testbench:3008/openai/v1 |
      | spec.operations        | [{"method":"POST","path":"/chat/completions","policies":[{"name":"semantic-cache","version":"v1","params":{"similarityThreshold":0.9,"cacheUnauthenticated":true,"jsonPath":"$.messages[-1].content","jevCacheCheck":{"enabled":true},"jevBaseURL":"${CTX:jevURL}"}}]},{"method":"GET","path":"/health"}] |
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat/completions" with body:
      """
      {"messages":[{"role":"user","content":"Name three rivers"}]}
      """
    Then the response status code should be 200
    And the response header "X-Cache-Status" should not exist
    And the JSON response field "choices[0].message.content" should be "Hello! How can I assist you today?"
    And the "gateway-runtime" service logs should have exactly 1 line containing:
      | ${CTX:apiName}                              |
      | SemanticCache: Response cached successfully |

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat/completions" with body:
      """
      {"messages":[{"role":"user","content":"Name three rivers"}]}
      """
    Then the response status code should be 200
    And the response header "X-Cache-Status" should be "HIT"
    And the JSON response field "choices[0].message.content" should be "Hello! How can I assist you today?"

    When I send a "GET" request to the "jev" service at "/${CTX:jevPartition}/test/requests"
    Then the JSON response field "count" should be 1
    And the JSON response field "requests[0].state.request" should be "Name three rivers"
    And the JSON response field "requests[0].state.response" should be "Hello! How can I assist you today?"
    And the JSON response field "requests[0].model" should be "jev-it-model"
    And the JSON response field "requests[0].authorization" should be "Bearer test-jev-key"
    And the JSON response array field "requests[0].questionKeys" should have 4 items
    And the JSON response field "requests[0].questions.time_sensitive.type" should be "noul"
    And the JSON response field "requests[0].questions.needs_context.type" should be "noul"
    And the JSON response field "requests[0].questions.unhelpful_response.type" should be "noul"
    And the JSON response field "requests[0].questions.sensitive_data.type" should be "noul"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  # SC28: Thresholds are inclusive. A marker in the prompt sets Jev's answer.
  Scenario: An answer at its threshold keeps the response out of the cache
    Given I generate a unique value from "sc-jev-skip" and store it as "apiName"
    And I generate a unique API version from "sc-jev-skip" and store it as "apiVersion"
    And I generate a unique API context from "/sc-jev-skip" and store it as "apiContext"
    And I generate a unique resource name from "sc-jev" and store it as "jevPartition"
    And I resolve the "jev" service URL at "/${CTX:jevPartition}/ok" and store it as "jevURL"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}       |
      | name                   | ${CTX:apiName}                  |
      | spec.displayName       | ${CTX:apiName}                  |
      | spec.version           | ${CTX:apiVersion}               |
      | spec.context           | ${CTX:apiContext}/$version      |
      | spec.upstream.main.url | http://testbench:3008/openai/v1 |
      | spec.operations        | [{"method":"POST","path":"/chat/completions","policies":[{"name":"semantic-cache","version":"v1","params":{"similarityThreshold":0.9,"cacheUnauthenticated":true,"jsonPath":"$.messages[-1].content","jevCacheCheck":{"enabled":true},"jevBaseURL":"${CTX:jevURL}"}}]},{"method":"GET","path":"/health"}] |
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat/completions" with body:
      """
      {"messages":[{"role":"user","content":"jev:time_sensitive=0.7 What is the weather"}]}
      """
    Then the response status code should be 200
    And the response header "X-Cache-Status" should not exist
    And the JSON response field "choices[0].message.content" should be "Hello! How can I assist you today?"
    And the "gateway-runtime" service logs should have exactly 1 line containing:
      | ${CTX:apiName}                    |
      | Jev cache check rejected response |
      | time_sensitive                    |

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat/completions" with body:
      """
      {"messages":[{"role":"user","content":"jev:time_sensitive=0.7 What is the weather"}]}
      """
    Then the response status code should be 200
    And the response header "X-Cache-Status" should not exist

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat/completions" with body:
      """
      {"messages":[{"role":"user","content":"jev:time_sensitive=0.69 Name three rivers"}]}
      """
    Then the response status code should be 200
    And the response header "X-Cache-Status" should not exist

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat/completions" with body:
      """
      {"messages":[{"role":"user","content":"jev:time_sensitive=0.69 Name three rivers"}]}
      """
    Then the response status code should be 200
    And the response header "X-Cache-Status" should be "HIT"
    When I send a "GET" request to the "jev" service at "/${CTX:jevPartition}/test/requests"
    Then the JSON response field "count" should be 3

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  # SC31: Only the partition's first request is refused, so two calls mean one retry.
  Scenario Outline: A Jev that is briefly unavailable is asked once more (<mode>)
    Given I generate a unique value from "sc-jev-retry" and store it as "apiName"
    And I generate a unique API version from "sc-jev-retry" and store it as "apiVersion"
    And I generate a unique API context from "/sc-jev-retry" and store it as "apiContext"
    And I generate a unique resource name from "sc-jev" and store it as "jevPartition"
    And I resolve the "jev" service URL at "/${CTX:jevPartition}/<mode>" and store it as "jevURL"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}       |
      | name                   | ${CTX:apiName}                  |
      | spec.displayName       | ${CTX:apiName}                  |
      | spec.version           | ${CTX:apiVersion}               |
      | spec.context           | ${CTX:apiContext}/$version      |
      | spec.upstream.main.url | http://testbench:3008/openai/v1 |
      | spec.operations        | [{"method":"POST","path":"/chat/completions","policies":[{"name":"semantic-cache","version":"v1","params":{"similarityThreshold":0.9,"cacheUnauthenticated":true,"jsonPath":"$.messages[-1].content","jevCacheCheck":{"enabled":true},"jevBaseURL":"${CTX:jevURL}"}}]},{"method":"GET","path":"/health"}] |
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat/completions" with body:
      """
      {"messages":[{"role":"user","content":"Name three rivers"}]}
      """
    Then the response status code should be 200
    And the response header "X-Cache-Status" should not exist
    When I send a "GET" request to the "jev" service at "/${CTX:jevPartition}/test/requests"
    Then the JSON response field "count" should be 2

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat/completions" with body:
      """
      {"messages":[{"role":"user","content":"Name three rivers"}]}
      """
    Then the response status code should be 200
    And the response header "X-Cache-Status" should be "HIT"
    When I send a "GET" request to the "jev" service at "/${CTX:jevPartition}/test/requests"
    Then the JSON response field "count" should be 2

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

    Examples:
      | mode            |
      | ratelimit-once  |
      | overloaded-once |

  # SC32: The echo upstream's response has no choices.
  Scenario: A response without choices[0].message.content is not cached and Jev is not called
    Given I generate a unique value from "sc-jev-shape" and store it as "apiName"
    And I generate a unique API version from "sc-jev-shape" and store it as "apiVersion"
    And I generate a unique API context from "/sc-jev-shape" and store it as "apiContext"
    And I generate a unique resource name from "sc-jev" and store it as "jevPartition"
    And I resolve the "jev" service URL at "/${CTX:jevPartition}/ok" and store it as "jevURL"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3002      |
      | spec.operations        | [{"method":"POST","path":"/chat","policies":[{"name":"semantic-cache","version":"v1","params":{"similarityThreshold":0.9,"cacheUnauthenticated":true,"jsonPath":"$.messages[-1].content","jevCacheCheck":{"enabled":true},"jevBaseURL":"${CTX:jevURL}"}}]},{"method":"GET","path":"/health"}] |
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"messages":[{"role":"user","content":"Name three rivers"}]}
      """
    Then the response status code should be 200
    And the response header "X-Cache-Status" should not exist
    And the JSON response field "json.messages[0].content" should be "Name three rivers"

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"messages":[{"role":"user","content":"Name three rivers"}]}
      """
    Then the response status code should be 200
    And the response header "X-Cache-Status" should not exist
    And the JSON response field "json.messages[0].content" should be "Name three rivers"

    When I send a "GET" request to the "jev" service at "/${CTX:jevPartition}/test/requests"
    Then the JSON response field "count" should be 0

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  # SC34: The API sets no Jev key, URL or model, so the check uses the gateway's: the block's own
  # partition of the testbench's Jev, shared by the runner's scenarios, so its requests are found by
  # their unique prompt.
  Scenario: Enabling the check on an API with entries leaves them in use and checks new writes only
    Given I generate a unique value from "sc-jev-enable" and store it as "apiName"
    And I generate a unique API version from "sc-jev-enable" and store it as "apiVersion"
    And I generate a unique API context from "/sc-jev-enable" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}       |
      | name                   | ${CTX:apiName}                  |
      | spec.displayName       | ${CTX:apiName}                  |
      | spec.version           | ${CTX:apiVersion}               |
      | spec.context           | ${CTX:apiContext}/$version      |
      | spec.upstream.main.url | http://testbench:3008/openai/v1 |
      | spec.operations        | [{"method":"POST","path":"/chat/completions","policies":[{"name":"semantic-cache","version":"v1","params":{"similarityThreshold":0.9,"cacheUnauthenticated":true,"jsonPath":"$.messages[-1].content"}}]},{"method":"GET","path":"/health"}] |
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat/completions" with body:
      """
      {"messages":[{"role":"user","content":"Existing ${CTX:apiName}"}]}
      """
    Then the response status code should be 200
    And the response header "X-Cache-Status" should not exist

    When I update API "${CTX:apiName}" from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}       |
      | name                   | ${CTX:apiName}                  |
      | spec.displayName       | ${CTX:apiName}                  |
      | spec.version           | ${CTX:apiVersion}               |
      | spec.context           | ${CTX:apiContext}/$version      |
      | spec.upstream.main.url | http://testbench:3008/openai/v1 |
      | spec.operations        | [{"method":"POST","path":"/chat/completions","policies":[{"name":"semantic-cache","version":"v1","params":{"similarityThreshold":0.9,"cacheUnauthenticated":true,"jsonPath":"$.messages[-1].content","jevCacheCheck":{"enabled":true}}}]},{"method":"GET","path":"/health"},{"method":"GET","path":"/updated"}] |
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/updated" until status 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat/completions" with body:
      """
      {"messages":[{"role":"user","content":"Existing ${CTX:apiName}"}]}
      """
    Then the response status code should be 200
    And the response header "X-Cache-Status" should be "HIT"

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat/completions" with body:
      """
      {"messages":[{"role":"user","content":"Unrelated words entirely, about volcanoes ${CTX:apiName}"}]}
      """
    Then the response status code should be 200
    And the response header "X-Cache-Status" should not exist

    When I send a "GET" request to the "jev" service at "/${CTX:testbenchPartition}/test/requests"
    Then the JSON response array "requests" should not contain an item with "state.request" equal to "Existing ${CTX:apiName}"
    And the JSON response array "requests" item with "state.request" equal to "Unrelated words entirely, about volcanoes ${CTX:apiName}" should have "authorization" equal to "Bearer test-jev-key"
    And the JSON response array "requests" item with "state.request" equal to "Unrelated words entirely, about volcanoes ${CTX:apiName}" should have "model" equal to "jev-it-model"
    And the JSON response array "requests" item with "state.request" equal to "Unrelated words entirely, about volcanoes ${CTX:apiName}" should have "mode" equal to "ok"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404
