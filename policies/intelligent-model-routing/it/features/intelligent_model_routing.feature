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

@intelligent-model-routing
Feature: Intelligent model routing policy
  As an API developer
  I want each request sent to the model of the routing rule an LLM says it matches
  So that each kind of request reaches the model best suited to it

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"

  # The testbench classifier answers with its deployment's name, "coding", and the echo upstream
  # shows the model the policy chose.
  Scenario: A request goes to the model of the rule the classifier names
    Given I generate a unique value from "imr-match" and store it as "apiName"
    And I generate a unique API version from "imr-match" and store it as "apiVersion"
    And I generate a unique API context from "/imr-match" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3002      |
      | spec.operations        | [{"method":"POST","path":"/chat","policies":[{"name":"intelligent-model-routing","version":"v0","params":{"routingRules":[{"name":"coding","context":"Programming questions","model":"coding-model"}],"defaultModel":"default-model","requestModel":{"location":"payload","identifier":"$.model"}}}]},{"method":"GET","path":"/health"}] |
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

  # The testbench classifier answers with its deployment's name, so a NONE deployment answers NONE.
  Scenario Outline: A classifier answer that names no rule goes to the default model (<case>)
    Given I generate a unique value from "imr-norule" and store it as "apiName"
    And I generate a unique API version from "imr-norule" and store it as "apiVersion"
    And I generate a unique API context from "/imr-norule" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3002      |
      | spec.operations        | [{"method":"POST","path":"/chat","policies":[{"name":"intelligent-model-routing","version":"v0","params":{<params>"routingRules":[{"name":"billing","context":"Billing questions","model":"coding-model"}],"defaultModel":"default-model","requestModel":{"location":"payload","identifier":"$.model"}}}]},{"method":"GET","path":"/health"}] |
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" until status 200 with body:
      """
      {"model":"original-model","messages":[{"role":"user","content":"write a python function"}]}
      """
    Then the response body should contain "default-model"
    And the response body should not contain "coding-model"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

    Examples:
      | case             | params                                                                                                              |
      | another category |                                                                                                                     |
      | NONE             | "llmEndpoint":"http://testbench:3008/openai-azure/openai/deployments/NONE/chat/completions?api-version=2024-10-21", |

  # The testbench classifier refuses a wrong key with 401.
  Scenario: When the classifier call fails, the request goes to the default model
    Given I generate a unique value from "imr-llm-error" and store it as "apiName"
    And I generate a unique API version from "imr-llm-error" and store it as "apiVersion"
    And I generate a unique API context from "/imr-llm-error" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3002      |
      | spec.operations        | [{"method":"POST","path":"/chat","policies":[{"name":"intelligent-model-routing","version":"v0","params":{"routingRules":[{"name":"coding","context":"Programming questions","model":"coding-model"}],"defaultModel":"default-model","requestModel":{"location":"payload","identifier":"$.model"},"llmApiKey":"wrong-key"}}]},{"method":"GET","path":"/health"}] |
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" until status 200 with body:
      """
      {"model":"original-model","messages":[{"role":"user","content":"write a python function"}]}
      """
    Then the response body should contain "default-model"
    And the response body should not contain "coding-model"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  # The API classifies $.prompt. A request without text there goes to the default model; a body
  # that isn't JSON, or no body, passes unchanged.
  Scenario: The text at contentPath is classified, and a request without it is not routed
    Given I generate a unique value from "imr-content" and store it as "apiName"
    And I generate a unique API version from "imr-content" and store it as "apiVersion"
    And I generate a unique API context from "/imr-content" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3002      |
      | spec.operations        | [{"method":"POST","path":"/chat","policies":[{"name":"intelligent-model-routing","version":"v0","params":{"contentPath":"$.prompt","routingRules":[{"name":"coding","context":"Programming questions","model":"coding-model"}],"defaultModel":"default-model","requestModel":{"location":"payload","identifier":"$.model"}}}]},{"method":"GET","path":"/health"}] |
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" until status 200 with body:
      """
      {"model":"original-model","prompt":"write a python function"}
      """
    Then the JSON response field "json.model" should be "coding-model"

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"model":"original-model","messages":[{"role":"user","content":"write a python function"}]}
      """
    Then the response status code should be 200
    And the JSON response field "json.model" should be "default-model"

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"model":"original-model","prompt":"   "}
      """
    Then the response status code should be 200
    And the JSON response field "json.model" should be "default-model"

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      write a python function
      """
    Then the response status code should be 200
    And the JSON response field "data" should be "write a python function"
    And the JSON response field "json" should not exist

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat"
    Then the response status code should be 200
    And the JSON response field "data" should be ""
    And the JSON response field "json" should not exist

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  # LLM proxies take additionalProviders from gateway 1.2.0. The classifier answers "coding",
  # whose rule names the proxy's "large" provider.
  Scenario: A rule that names an additional provider routes the request to it
    Given the gateway version satisfies ">=1.2.0"
    And I generate a unique resource name from "imr-provider-p" and store it as "primaryProviderName"
    And I generate a unique value from "imr-provider-p" and store it as "primaryProviderDisplayName"
    And I generate a unique API version from "imr-provider-p" and store it as "primaryProviderVersion"
    And I generate a unique API context from "/imr-provider-p" and store it as "primaryProviderContext"
    And I generate a unique resource name from "imr-provider-l" and store it as "largeProviderName"
    And I generate a unique value from "imr-provider-l" and store it as "largeProviderDisplayName"
    And I generate a unique API version from "imr-provider-l" and store it as "largeProviderVersion"
    And I generate a unique API context from "/imr-provider-l" and store it as "largeProviderContext"
    And I generate a unique resource name from "imr-provider-x" and store it as "proxyName"
    And I generate a unique value from "imr-provider-x" and store it as "proxyDisplayName"
    And I generate a unique API version from "imr-provider-x" and store it as "proxyVersion"
    And I generate a unique API context from "/imr-provider-x" and store it as "proxyContext"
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
      | spec.operationPolicies   | [{"name":"intelligent-model-routing","version":"v0","paths":[{"path":"/chat/completions","methods":["POST"],"params":{"routingRules":[{"name":"billing","context":"Billing questions","model":"billing-model"},{"name":"coding","context":"Programming questions","model":"coding-model","provider":"large"}],"defaultModel":"default-model","requestModel":{"location":"payload","identifier":"$.model"}}}]}] |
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

    When I delete the LLM proxy "${CTX:proxyName}"
    Then the response should be successful
    When I delete the LLM provider "${CTX:largeProviderName}"
    Then the response should be successful
    When I delete the LLM provider "${CTX:primaryProviderName}"
    Then the response should be successful
