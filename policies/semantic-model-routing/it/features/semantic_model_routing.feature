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

@semantic-model-routing
Feature: Semantic model routing policy
  As an API developer
  I want prompts sent to the model whose example utterances they resemble
  So that each kind of request reaches the model best suited to it

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"

  # The testbench embeddings service gives the same text the same vector, so a prompt equal to an
  # utterance scores 1.0, and the echo upstream shows the model the policy chose.
  Scenario: A prompt like a route's utterance goes to that route's model
    Given I generate a unique value from "smr-match" and store it as "apiName"
    And I generate a unique API version from "smr-match" and store it as "apiVersion"
    And I generate a unique API context from "/smr-match" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3002      |
      | spec.operations        | [{"method":"POST","path":"/chat","policies":[{"name":"semantic-model-routing","version":"v0","params":{"routes":[{"model":"coding-model","utterances":["write a python function"],"scorethreshold":0.9}],"defaultModel":"default-model","requestModel":{"location":"payload","identifier":"$.model"}}}]},{"method":"GET","path":"/health"}] |
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" until status 200 with body:
      """
      {"model":"original-model","messages":[{"role":"user","content":"write a python function"}]}
      """
    Then the response body should contain "coding-model"
    And the response body should not contain "default-model"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  Scenario: A prompt like no utterance goes to the default model
    Given I generate a unique value from "smr-default" and store it as "apiName"
    And I generate a unique API version from "smr-default" and store it as "apiVersion"
    And I generate a unique API context from "/smr-default" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3002      |
      | spec.operations        | [{"method":"POST","path":"/chat","policies":[{"name":"semantic-model-routing","version":"v0","params":{"routes":[{"model":"coding-model","utterances":["write a python function"],"scorethreshold":0.9}],"defaultModel":"default-model","requestModel":{"location":"payload","identifier":"$.model"}}}]},{"method":"GET","path":"/health"}] |
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" until status 200 with body:
      """
      {"model":"original-model","messages":[{"role":"user","content":"what is the capital of France"}]}
      """
    Then the response body should contain "default-model"
    And the response body should not contain "coding-model"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  # The testbench embeddings service answers 500 to a text asking it to simulate an error.
  Scenario: When the embedding provider fails, the request goes to the default model
    Given I generate a unique value from "smr-embed-error" and store it as "apiName"
    And I generate a unique API version from "smr-embed-error" and store it as "apiVersion"
    And I generate a unique API context from "/smr-embed-error" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3002      |
      | spec.operations        | [{"method":"POST","path":"/chat","policies":[{"name":"semantic-model-routing","version":"v0","params":{"routes":[{"model":"coding-model","utterances":["write a python function"],"scorethreshold":0.9}],"defaultModel":"default-model","requestModel":{"location":"payload","identifier":"$.model"}}}]},{"method":"GET","path":"/health"}] |
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" until status 200 with body:
      """
      {"model":"original-model","messages":[{"role":"user","content":"please simulate error"}]}
      """
    Then the response body should contain "default-model"
    And the response body should not contain "coding-model"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  # The echo upstream returns the body as "data", and as "json" only when it parses. A request
  # without a prompt goes to the default model; one the policy can't parse passes unchanged.
  Scenario: A request whose prompt the policy can't read goes to the default model or passes unchanged
    Given I generate a unique value from "smr-unread" and store it as "apiName"
    And I generate a unique API version from "smr-unread" and store it as "apiVersion"
    And I generate a unique API context from "/smr-unread" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3002      |
      | spec.operations        | [{"method":"POST","path":"/chat","policies":[{"name":"semantic-model-routing","version":"v0","params":{"routes":[{"model":"coding-model","utterances":["write a python function"],"scorethreshold":0.9}],"defaultModel":"default-model","requestModel":{"location":"payload","identifier":"$.model"}}}]},{"method":"GET","path":"/health"}] |
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" until status 200 with body:
      """
      {"model":"original-model","messages":[{"role":"user","content":""}]}
      """
    Then the JSON response field "json.model" should be "default-model"
    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" until status 200 with body:
      """
      write a python function
      """
    Then the JSON response field "data" should be "write a python function"
    And the JSON response field "json" should not exist
    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" until status 200
    Then the JSON response field "data" should be ""
    And the JSON response field "json" should not exist

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  # A model field whose parent the body doesn't have can't be set, so the request passes unchanged.
  Scenario: A request without the configured model field passes unchanged
    Given I generate a unique value from "smr-options-model" and store it as "apiName"
    And I generate a unique API version from "smr-options-model" and store it as "apiVersion"
    And I generate a unique API context from "/smr-options-model" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3002      |
      | spec.operations        | [{"method":"POST","path":"/chat","policies":[{"name":"semantic-model-routing","version":"v0","params":{"routes":[{"model":"coding-model","utterances":["write a python function"],"scorethreshold":0.9}],"defaultModel":"default-model","requestModel":{"location":"payload","identifier":"$.options.model"}}}]},{"method":"GET","path":"/health"}] |
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" until status 200 with body:
      """
      {"options":{"model":"original-model"},"messages":[{"role":"user","content":"write a python function"}]}
      """
    Then the JSON response field "json.options.model" should be "coding-model"
    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" until status 200 with body:
      """
      {"model":"original-model","messages":[{"role":"user","content":"write a python function"}]}
      """
    Then the JSON response field "json.model" should be "original-model"
    And the JSON response field "json.options" should not exist

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  # LLM proxies take additionalProviders from gateway 1.2.0. The matched route names the proxy's
  # "large" provider, and a prompt that matches no route stays on the primary.
  Scenario: A route that names an additional provider sends its requests there
    Given the gateway version satisfies ">=1.2.0"
    And I generate a unique resource name from "smr-provider-p" and store it as "primaryProviderName"
    And I generate a unique value from "smr-provider-p" and store it as "primaryProviderDisplayName"
    And I generate a unique API version from "smr-provider-p" and store it as "primaryProviderVersion"
    And I generate a unique API context from "/smr-provider-p" and store it as "primaryProviderContext"
    And I generate a unique resource name from "smr-provider-l" and store it as "largeProviderName"
    And I generate a unique value from "smr-provider-l" and store it as "largeProviderDisplayName"
    And I generate a unique API version from "smr-provider-l" and store it as "largeProviderVersion"
    And I generate a unique API context from "/smr-provider-l" and store it as "largeProviderContext"
    And I generate a unique resource name from "smr-provider-x" and store it as "proxyName"
    And I generate a unique value from "smr-provider-x" and store it as "proxyDisplayName"
    And I generate a unique API version from "smr-provider-x" and store it as "proxyVersion"
    And I generate a unique API context from "/smr-provider-x" and store it as "proxyContext"
    When I create LLM provider from "resources/templates/llm-provider.yaml" with values:
      | apiVersion         | ${CTX:gatewaySpecVersion}              |
      | name               | ${CTX:primaryProviderName}             |
      | displayName        | ${CTX:primaryProviderDisplayName}      |
      | version            | ${CTX:primaryProviderVersion}          |
      | template           | openai                                 |
      | spec.context       | ${CTX:primaryProviderContext}          |
      | spec.upstream.url  | http://testbench:3002/primary-upstream |
      | accessControl.mode | allow_all                              |
    Then the response status code should be 201
    And I send a "GET" request to "${CTX:primaryProviderContext}/models" until status 200
    When I create LLM provider from "resources/templates/llm-provider.yaml" with values:
      | apiVersion         | ${CTX:gatewaySpecVersion}            |
      | name               | ${CTX:largeProviderName}             |
      | displayName        | ${CTX:largeProviderDisplayName}      |
      | version            | ${CTX:largeProviderVersion}          |
      | template           | openai                               |
      | spec.context       | ${CTX:largeProviderContext}          |
      | spec.upstream.url  | http://testbench:3002/large-upstream |
      | accessControl.mode | allow_all                            |
    Then the response status code should be 201
    And I send a "GET" request to "${CTX:largeProviderContext}/models" until status 200
    When I create LLM proxy from "resources/templates/llm-proxy.yaml" with values:
      | apiVersion               | ${CTX:gatewaySpecVersion}  |
      | name                     | ${CTX:proxyName}           |
      | displayName              | ${CTX:proxyDisplayName}    |
      | version                  | ${CTX:proxyVersion}        |
      | context                  | ${CTX:proxyContext}        |
      | provider.id              | ${CTX:primaryProviderName} |
      | spec.additionalProviders | [{"id":"${CTX:largeProviderName}","as":"large"}] |
      | spec.operationPolicies   | [{"name":"semantic-model-routing","version":"v0","paths":[{"path":"/chat/completions","methods":["POST"],"params":{"routes":[{"model":"coding-model","utterances":["write a python function"],"scorethreshold":0.9,"provider":"large"}],"defaultModel":"default-model","requestModel":{"location":"payload","identifier":"$.model"}}}]}] |
    Then the response status code should be 201
    And I send a "GET" request to "${CTX:proxyContext}/models" until status 200

    When I send a "POST" request to "${CTX:proxyContext}/chat/completions" with body:
      """
      {"model":"client-model","messages":[{"role":"user","content":"write a python function"}]}
      """
    Then the response status code should be 200
    And the JSON response field "json.model" should be "coding-model"
    And the JSON response field "path" should contain "/large-upstream"
    And the response body should not contain "/primary-upstream"
    When I send a "POST" request to "${CTX:proxyContext}/chat/completions" with body:
      """
      {"model":"client-model","messages":[{"role":"user","content":"what is the capital of France"}]}
      """
    Then the response status code should be 200
    And the JSON response field "json.model" should be "default-model"
    And the JSON response field "path" should contain "/primary-upstream"

    When I delete the LLM proxy "${CTX:proxyName}"
    Then the response should be successful
    When I delete the LLM provider "${CTX:largeProviderName}"
    Then the response should be successful
    When I delete the LLM provider "${CTX:primaryProviderName}"
    Then the response should be successful

  # The controller doesn't check the settings an API overrides, so the route deploys and answers 500.
  # Gateways up to 1.2.0 handle an unbuildable policy differently, so these run on newer ones.
  Scenario Outline: An API whose settings the policy can't use fails closed (<case>)
    Given the gateway version satisfies ">1.2.0"
    And I generate a unique value from "smr-unusable" and store it as "apiName"
    And I generate a unique API version from "smr-unusable" and store it as "apiVersion"
    And I generate a unique API context from "/smr-unusable" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3002      |
      | spec.operations        | [{"method":"POST","path":"/chat","policies":[{"name":"semantic-model-routing","version":"v0","params":{"routes":[{"model":"coding-model","utterances":["write a python function"],"scorethreshold":0.9}],"defaultModel":"default-model"<params>}}]},{"method":"GET","path":"/health"}] |
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" until status 500 with body:
      """
      {"model":"original-model","messages":[{"role":"user","content":"write a python function"}]}
      """
    Then the JSON response field "error" should be "Internal Server Error"
    And the response body should not contain "test-api-key"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

    Examples:
      | case                                                | params                                                                                                               |
      | no requestModel                                     |                                                                                                                      |
      | a requestModel that isn't an object                 | ,"requestModel":"payload"                                                                                            |
      | a requestModel without a location                   | ,"requestModel":{"identifier":"$.model"}                                                                             |
      | a requestModel location other than the payload      | ,"requestModel":{"location":"header","identifier":"x-model"}                                                         |
      | a requestModel without an identifier                | ,"requestModel":{"location":"payload"}                                                                               |
      | an empty embedding provider                         | ,"embeddingProvider":"","requestModel":{"location":"payload","identifier":"$.model"}                                 |
      | an unknown embedding provider                       | ,"embeddingProvider":"COHERE","requestModel":{"location":"payload","identifier":"$.model"}                           |
      | an empty embedding endpoint                         | ,"embeddingEndpoint":"","requestModel":{"location":"payload","identifier":"$.model"}                                 |
      | an empty embedding model                            | ,"embeddingModel":"","requestModel":{"location":"payload","identifier":"$.model"}                                    |
      | an Azure identity without the Azure OpenAI provider | ,"azureAuth":{"authenticationType":"workload-identity"},"requestModel":{"location":"payload","identifier":"$.model"} |
