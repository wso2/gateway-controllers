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

# Runs on a gateway with a key that allows only workload identity and the testbench's resource. An
# API the lists refuse can't build its policy, so the gateway answers its route with 500.
@semantic-cache-allowlist
Feature: The gateway's lists of allowed authentication types and endpoints for embeddings
  As a gateway operator
  I want to limit how APIs authenticate to the embedding provider
  So that no API sends the API key, uses an identity I haven't allowed, or sends either elsewhere

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"

  Scenario: An API that chooses an allowed authentication type is served from the cache
    Given I generate a unique value from "sc-allow-wi" and store it as "apiName"
    And I generate a unique API version from "sc-allow-wi" and store it as "apiVersion"
    And I generate a unique API context from "/sc-allow-wi" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3002      |
      | spec.operations        | [{"method":"POST","path":"/chat","policies":[{"name":"semantic-cache","version":"v1","params":{"azureAuth":{"authenticationType":"workload-identity"},"similarityThreshold":0.9,"cacheUnauthenticated":true}}]},{"method":"GET","path":"/health"}] |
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

  # The endpoint list names resources, so an API may use another deployment, or another API
  # version, on a listed resource.
  Scenario: An API's own deployment on a listed resource is allowed
    Given I generate a unique value from "sc-allow-own" and store it as "apiName"
    And I generate a unique API version from "sc-allow-own" and store it as "apiVersion"
    And I generate a unique API context from "/sc-allow-own" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3002      |
      | spec.operations        | [{"method":"POST","path":"/chat","policies":[{"name":"semantic-cache","version":"v1","params":{"embeddingEndpoint":"http://testbench:3004/openai/deployments/other/embeddings?api-version=2025-01-01","azureAuth":{"authenticationType":"workload-identity"},"similarityThreshold":0.9,"cacheUnauthenticated":true}}]},{"method":"GET","path":"/health"}] |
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

  # Gateways up to 1.2.0 handle an unbuildable policy differently. The endpoint list matches on
  # scheme, host and port, so the same host on another port isn't on it.
  Scenario Outline: An API whose authentication type or endpoint the gateway doesn't allow fails closed (<case>)
    Given the gateway version satisfies ">1.2.0"
    And I generate a unique value from "sc-refused" and store it as "apiName"
    And I generate a unique API version from "sc-refused" and store it as "apiVersion"
    And I generate a unique API context from "/sc-refused" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3002      |
      | spec.operations        | [{"method":"POST","path":"/chat","policies":[{"name":"semantic-cache","version":"v1","params":{<params>"similarityThreshold":0.9,"cacheUnauthenticated":true}}]},{"method":"GET","path":"/health"}] |
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" until status 500 with body:
      """
      {"prompt":"What is the capital of Germany?"}
      """
    Then the JSON response field "error" should be "Internal Server Error"
    And the response body should not contain "test-api-key"
    And the response body should not contain "embeddingAllowedAuthTypes"
    And the response body should not contain "embeddingAllowedEndpoints"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

    Examples:
      | case                                                          | params                                                                                                                                         |
      | no azureAuth, so api-key                                      |                                                                                                                                                |
      | an identity that isn't on the list                            | "azureAuth":{"authenticationType":"container-apps"},                                                                                           |
      | an allowed identity sent to a resource that isn't on the list | "embeddingEndpoint":"http://testbench:3002/openai/deployments/d/embeddings?api-version=2024-10-21","azureAuth":{"authenticationType":"workload-identity"}, |

  # The policy embeds nothing at build, so the log, not the 500, shows the allowlist refused each
  # endpoint. Gateways up to 1.2.0 handle this differently, so these run on newer ones.
  Scenario Outline: An endpoint the allowlist doesn't list fails closed, and the log names the allowlist (<case>)
    Given the gateway version satisfies ">1.2.0"
    And I generate a unique value from "sc-endpoint-refused" and store it as "apiName"
    And I generate a unique API version from "sc-endpoint-refused" and store it as "apiVersion"
    And I generate a unique API context from "/sc-endpoint-refused" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3002      |
      | spec.operations        | [{"method":"POST","path":"/chat","policies":[{"name":"semantic-cache","version":"v1","params":{"embeddingEndpoint":"<base>/openai/deployments/<deployment>/embeddings?api-version=2024-10-21","azureAuth":{"authenticationType":"workload-identity"},"similarityThreshold":0.9,"cacheUnauthenticated":true}}]},{"method":"GET","path":"/health"}] |
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" until status 500 with body:
      """
      {"prompt":"What is the capital of Germany?"}
      """
    Then the JSON response field "error" should be "Internal Server Error"
    And the response body should not contain "test-api-key"
    And the response body should not contain "embeddingAllowedAuthTypes"
    And the response body should not contain "embeddingAllowedEndpoints"
    And the "gateway-runtime" service log event containing "<deployment>" should contain "is not allowed on this gateway"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

    Examples:
      | case                                    | base                  | deployment                 |
      | an endpoint that isn't http or https    | ftp://testbench:3004  | refused-ftp-scheme         |
      | an endpoint whose host isn't ASCII      | http://tëstbench:3004 | refused-non-ascii-host     |
      | the listed host on http's default port  | http://testbench      | refused-http-default-port  |
      | the listed host on https's default port | https://testbench     | refused-https-default-port |
