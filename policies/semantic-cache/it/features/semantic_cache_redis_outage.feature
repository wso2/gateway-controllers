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

@semantic-cache-redis-outage
Feature: Semantic cache without its vector store
  As an API operator
  I want requests served while the vector store is down
  So that an outage of the cache is not an outage of the API

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"

  # SC17: The API is deployed once and never changed. Redis keeps its data across the stop.
  Scenario: Requests succeed while Redis is down and caching resumes when it returns
    Given I generate a unique value from "sc-redis-down" and store it as "apiName"
    And I generate a unique API version from "sc-redis-down" and store it as "apiVersion"
    And I generate a unique API context from "/sc-redis-down" and store it as "apiContext"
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

    When I stop the Redis component keeping its data
    And I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"prompt":"What is the capital of France?"}
      """
    Then the response status code should be 200
    And the response header "X-Cache-Status" should not exist
    And the JSON response field "json.prompt" should be "What is the capital of France?"

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"prompt":"What is the capital of Germany?"}
      """
    Then the response status code should be 200
    And the response header "X-Cache-Status" should not exist

    When I start the Redis component
    And I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" until header "X-Cache-Status" is "HIT" with body:
      """
      {"prompt":"Name a prompt sent only after recovery"}
      """

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  # SC18: A gateway newer than 1.2.0 answers 500 on a route whose policy can't be built. Creating the
  # index is part of building it.
  Scenario: An API deployed while Redis is down works once it is redeployed with Redis back
    Given the gateway version satisfies ">1.2.0"
    And I generate a unique value from "sc-redis-late" and store it as "apiName"
    And I generate a unique API version from "sc-redis-late" and store it as "apiVersion"
    And I generate a unique API context from "/sc-redis-late" and store it as "apiContext"
    When I stop the Redis component keeping its data
    And I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3002      |
      | spec.operations        | [{"method":"POST","path":"/chat","policies":[{"name":"semantic-cache","version":"v1","params":{"similarityThreshold":0.9,"cacheUnauthenticated":true}}]},{"method":"GET","path":"/health"}] |
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200
    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" until status 500 with body:
      """
      {"prompt":"What is the capital of France?"}
      """
    Then the "gateway-runtime" service logs should contain "failed to create vector store index"

    When I start the Redis component
    And I update API "${CTX:apiName}" from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3002      |
      | spec.operations        | [{"method":"POST","path":"/chat","policies":[{"name":"semantic-cache","version":"v1","params":{"similarityThreshold":0.95,"cacheUnauthenticated":true}}]},{"method":"GET","path":"/health"}] |
    Then the response should be successful
    And I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" until status 200 with body:
      """
      {"prompt":"What is the capital of France?"}
      """
    And I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" until header "X-Cache-Status" is "HIT" with body:
      """
      {"prompt":"What is the capital of France?"}
      """

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404
