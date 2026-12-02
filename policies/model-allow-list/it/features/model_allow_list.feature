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

@model-allow-list
Feature: Model allow list
  As an API developer
  I want each LLM proxy limited to its own models, while proxies share one provider
  So that a model that is not allowed is rejected or replaced before any provider call

  Every provider here forwards to the capture service, which answers with the request it received
  and remembers it per path. Reading it back proves what the provider was sent, and a 204 from the
  read-back proves the provider was not called on that path.

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"
    And I resolve the "capture" service URL at "" and store it as "captureUpstream"

  Scenario: A listed model passes unchanged, and any other model is rejected before the provider
    Given I generate a unique resource name from "mal-reject-provider" and store it as "providerName"
    And I generate a unique value from "mal-reject-provider" and store it as "providerDisplayName"
    And I generate a unique API version from "mal-reject-provider" and store it as "providerVersion"
    And I generate a unique API context from "/mal-reject-provider" and store it as "providerContext"
    And I generate a unique resource name from "mal-reject-proxy" and store it as "proxyName"
    And I generate a unique value from "mal-reject-proxy" and store it as "proxyDisplayName"
    And I generate a unique API version from "mal-reject-proxy" and store it as "proxyVersion"
    And I generate a unique API context from "/mal-reject-proxy" and store it as "proxyContext"
    When I create LLM provider from "resources/templates/llm-provider.yaml" with values:
      | apiVersion         | ${CTX:gatewaySpecVersion}                  |
      | name               | ${CTX:providerName}                        |
      | displayName        | ${CTX:providerDisplayName}                 |
      | version            | ${CTX:providerVersion}                     |
      | template           | openai                                     |
      | spec.context       | ${CTX:providerContext}                     |
      | spec.upstream.url  | ${CTX:captureUpstream}/${CTX:providerName} |
      | accessControl.mode | allow_all                                  |
    Then the response status code should be 201
    When I create LLM proxy from "resources/templates/llm-proxy.yaml" with values:
      | apiVersion          | ${CTX:gatewaySpecVersion} |
      | name                | ${CTX:proxyName}          |
      | displayName         | ${CTX:proxyDisplayName}   |
      | version             | ${CTX:proxyVersion}       |
      | context             | ${CTX:proxyContext}       |
      | provider.id         | ${CTX:providerName}       |
      | spec.globalPolicies | [{"name":"model-allow-list","version":"v0","params":{"allowedModels":["gpt-4o","gpt-4o-mini"]}}] |
    Then the response status code should be 201

    # A request without a body passes unchanged. This also waits for the deployment.
    When I send a "GET" request to "${CTX:proxyContext}/models" until status 200
    Then the response body should contain "/models"

    # Not listed: 404 in the OpenAI shape, the reply names no model, and the provider is not called.
    When I send a "POST" request to "${CTX:proxyContext}/chat/completions" with body:
      """
      {"model":"gpt-4","messages":[{"role":"user","content":"blocked"}]}
      """
    Then the response should match the expected error response "model-allow-list-model-not-found"
    And the response body should not contain "gpt"
    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:providerName}/chat/completions"
    Then the response status code should be 204

    # Listed: forwarded byte for byte, including the spaces and the number's trailing zero.
    When I send a "POST" request to "${CTX:proxyContext}/chat/completions" with body:
      """
      {"model":"gpt-4o","messages":[{"role":"user","content":"keep  these   bytes"}],"temperature":0.70}
      """
    Then the response status code should be 200
    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:providerName}/chat/completions"
    Then the response status code should be 200
    And the JSON response field "body" should be:
      """
      {"model":"gpt-4o","messages":[{"role":"user","content":"keep  these   bytes"}],"temperature":0.70}
      """

    # Matching is exact: another letter case is a different model.
    When I send a "POST" request to "${CTX:proxyContext}/chat/completions" with body:
      """
      {"model":"GPT-4o","messages":[{"role":"user","content":"Hello"}]}
      """
    Then the response should match the expected error response "model-allow-list-model-not-found"

    # No model and no fallback model: 400.
    When I send a "POST" request to "${CTX:proxyContext}/chat/completions" with body:
      """
      {"messages":[{"role":"user","content":"Hello"}]}
      """
    Then the response should match the expected error response "model-allow-list-invalid-model"

    # A body another parser could read differently is rejected.
    When I send a "POST" request to "${CTX:proxyContext}/chat/completions" with body:
      """
      {"model":"gpt-4o","Model":"gpt-4","messages":[{"role":"user","content":"Hello"}]}
      """
    Then the response should match the expected error response "model-allow-list-invalid-model"
    When I send a "POST" request to "${CTX:proxyContext}/chat/completions" with body:
      """
      {"model":"gpt-4o","model":"gpt-4","messages":[{"role":"user","content":"Hello"}]}
      """
    Then the response should match the expected error response "model-allow-list-invalid-model"
    When I send a "POST" request to "${CTX:proxyContext}/chat/completions" with body:
      """
      model=gpt-4
      """
    Then the response should match the expected error response "model-allow-list-invalid-model"

    # Not a JSON object, broken JSON, and data after the object: 400.
    When I send a "POST" request to "${CTX:proxyContext}/chat/completions" with body:
      """
      [{"model":"gpt-4o"}]
      """
    Then the response should match the expected error response "model-allow-list-invalid-model"
    When I send a "POST" request to "${CTX:proxyContext}/chat/completions" with body:
      """
      {1:"gpt-4o"}
      """
    Then the response should match the expected error response "model-allow-list-invalid-model"
    When I send a "POST" request to "${CTX:proxyContext}/chat/completions" with body:
      """
      {"model" "gpt-4o"}
      """
    Then the response should match the expected error response "model-allow-list-invalid-model"
    When I send a "POST" request to "${CTX:proxyContext}/chat/completions" with body:
      """
      {"model":"gpt-4o"
      """
    Then the response should match the expected error response "model-allow-list-invalid-model"
    When I send a "POST" request to "${CTX:proxyContext}/chat/completions" with body:
      """
      {"model":"gpt-4o"} {"model":"gpt-4"}
      """
    Then the response should match the expected error response "model-allow-list-invalid-model"

    # Bytes that are not UTF-8 ({"model":"gpt-4o<0xFF>"}): 400.
    When I send a "POST" request to "${CTX:proxyContext}/chat/completions" with the base64 body "eyJtb2RlbCI6ImdwdC00b/8ifQ=="
    Then the response should match the expected error response "model-allow-list-invalid-model"

    # A null model means no model, so with no fallback model it is 400.
    When I send a "POST" request to "${CTX:proxyContext}/chat/completions" with body:
      """
      {"model":null,"messages":[{"role":"user","content":"Hello"}]}
      """
    Then the response should match the expected error response "model-allow-list-invalid-model"

    # A long model name that is not listed is rejected like any other, and the reply does not echo it.
    When I send a "POST" request to "${CTX:proxyContext}/chat/completions" with body:
      """
      {"model":"gpt-4o-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","messages":[]}
      """
    Then the response should match the expected error response "model-allow-list-model-not-found"
    And the response body should not contain "aaaa"

    When I delete the LLM proxy "${CTX:proxyName}"
    Then the response should be successful
    When I delete the LLM provider "${CTX:providerName}"
    Then the response should be successful

  Scenario: With onNotAllowed fallback, a model that is not listed and a request with no model get the fallback model
    Given I generate a unique resource name from "mal-fallback-provider" and store it as "providerName"
    And I generate a unique value from "mal-fallback-provider" and store it as "providerDisplayName"
    And I generate a unique API version from "mal-fallback-provider" and store it as "providerVersion"
    And I generate a unique API context from "/mal-fallback-provider" and store it as "providerContext"
    And I generate a unique resource name from "mal-fallback-proxy" and store it as "proxyName"
    And I generate a unique value from "mal-fallback-proxy" and store it as "proxyDisplayName"
    And I generate a unique API version from "mal-fallback-proxy" and store it as "proxyVersion"
    And I generate a unique API context from "/mal-fallback-proxy" and store it as "proxyContext"
    When I create LLM provider from "resources/templates/llm-provider.yaml" with values:
      | apiVersion         | ${CTX:gatewaySpecVersion}                  |
      | name               | ${CTX:providerName}                        |
      | displayName        | ${CTX:providerDisplayName}                 |
      | version            | ${CTX:providerVersion}                     |
      | template           | openai                                     |
      | spec.context       | ${CTX:providerContext}                     |
      | spec.upstream.url  | ${CTX:captureUpstream}/${CTX:providerName} |
      | accessControl.mode | allow_all                                  |
    Then the response status code should be 201
    When I create LLM proxy from "resources/templates/llm-proxy.yaml" with values:
      | apiVersion          | ${CTX:gatewaySpecVersion} |
      | name                | ${CTX:proxyName}          |
      | displayName         | ${CTX:proxyDisplayName}   |
      | version             | ${CTX:proxyVersion}       |
      | context             | ${CTX:proxyContext}       |
      | provider.id         | ${CTX:providerName}       |
      | spec.globalPolicies | [{"name":"model-allow-list","version":"v0","params":{"allowedModels":["gpt-4o"],"fallbackModel":"gpt-4o-mini","onNotAllowed":"fallback"}}] |
    Then the response status code should be 201
    When I send a "GET" request to "${CTX:proxyContext}/models" until status 200

    # Not listed: only the model changes; every other byte reaches the provider as sent.
    When I send a "POST" request to "${CTX:proxyContext}/chat/completions" with body:
      """
      {"messages":[{"role":"user","content":"keep  these   bytes"}],"model":"gpt-4","temperature":0.70}
      """
    Then the response status code should be 200
    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:providerName}/chat/completions"
    Then the response status code should be 200
    And the JSON response field "body" should be:
      """
      {"messages":[{"role":"user","content":"keep  these   bytes"}],"model":"gpt-4o-mini","temperature":0.70}
      """

    # No model: the fallback model is added.
    When I send a "POST" request to "${CTX:proxyContext}/chat/completions" with body:
      """
      {"messages":[{"role":"user","content":"no model"}]}
      """
    Then the response status code should be 200
    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:providerName}/chat/completions"
    Then the JSON response field "body" should be:
      """
      {"model":"gpt-4o-mini","messages":[{"role":"user","content":"no model"}]}
      """

    # The fallback model itself is allowed, without being listed.
    When I send a "POST" request to "${CTX:proxyContext}/chat/completions" with body:
      """
      {"model":"gpt-4o-mini","messages":[{"role":"user","content":"asked for the fallback"}]}
      """
    Then the response status code should be 200
    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:providerName}/chat/completions"
    Then the JSON response field "body" should be:
      """
      {"model":"gpt-4o-mini","messages":[{"role":"user","content":"asked for the fallback"}]}
      """

    # The fallback never repairs a body it cannot read.
    When I send a "POST" request to "${CTX:proxyContext}/chat/completions" with body:
      """
      {"model":42,"messages":[{"role":"user","content":"Hello"}]}
      """
    Then the response should match the expected error response "model-allow-list-invalid-model"

    When I delete the LLM proxy "${CTX:proxyName}"
    Then the response should be successful
    When I delete the LLM provider "${CTX:providerName}"
    Then the response should be successful

  Scenario: Two proxies share one provider, each limited to its own models before openai-to-bedrock-transformer
    Given I generate a unique resource name from "mal-shared-provider" and store it as "providerName"
    And I generate a unique value from "mal-shared-provider" and store it as "providerDisplayName"
    And I generate a unique API version from "mal-shared-provider" and store it as "providerVersion"
    And I generate a unique API context from "/mal-shared-provider" and store it as "providerContext"
    And I generate a unique resource name from "mal-proxy-a" and store it as "proxyAName"
    And I generate a unique value from "mal-proxy-a" and store it as "proxyADisplayName"
    And I generate a unique API version from "mal-proxy-a" and store it as "proxyAVersion"
    And I generate a unique API context from "/mal-proxy-a" and store it as "proxyAContext"
    And I generate a unique resource name from "mal-proxy-b" and store it as "proxyBName"
    And I generate a unique value from "mal-proxy-b" and store it as "proxyBDisplayName"
    And I generate a unique API version from "mal-proxy-b" and store it as "proxyBVersion"
    And I generate a unique API context from "/mal-proxy-b" and store it as "proxyBContext"
    When I create LLM provider from "resources/templates/llm-provider.yaml" with values:
      | apiVersion         | ${CTX:gatewaySpecVersion}                  |
      | name               | ${CTX:providerName}                        |
      | displayName        | ${CTX:providerDisplayName}                 |
      | version            | ${CTX:providerVersion}                     |
      | template           | openai                                     |
      | spec.context       | ${CTX:providerContext}                     |
      | spec.upstream.url  | ${CTX:captureUpstream}/${CTX:providerName} |
      | accessControl.mode | allow_all                                  |
    Then the response status code should be 201
    # Proxy A: two models, and a model that is not listed goes to the fallback.
    When I create LLM proxy from "resources/templates/llm-proxy.yaml" with values:
      | apiVersion          | ${CTX:gatewaySpecVersion} |
      | name                | ${CTX:proxyAName}         |
      | displayName         | ${CTX:proxyADisplayName}  |
      | version             | ${CTX:proxyAVersion}      |
      | context             | ${CTX:proxyAContext}      |
      | provider.id         | ${CTX:providerName}       |
      | spec.globalPolicies | [{"name":"model-allow-list","version":"v0","params":{"allowedModels":["anthropic.claude-3-5-sonnet-20240620-v1:0","amazon.nova-lite-v1:0"],"fallbackModel":"amazon.nova-lite-v1:0","onNotAllowed":"fallback"}},{"name":"openai-to-bedrock-transformer","version":"v0","params":{}}] |
    Then the response status code should be 201
    # Proxy B: one model, and anything else is rejected.
    When I create LLM proxy from "resources/templates/llm-proxy.yaml" with values:
      | apiVersion          | ${CTX:gatewaySpecVersion} |
      | name                | ${CTX:proxyBName}         |
      | displayName         | ${CTX:proxyBDisplayName}  |
      | version             | ${CTX:proxyBVersion}      |
      | context             | ${CTX:proxyBContext}      |
      | provider.id         | ${CTX:providerName}       |
      | spec.globalPolicies | [{"name":"model-allow-list","version":"v0","params":{"allowedModels":["meta.llama3-70b-instruct-v1:0"]}},{"name":"openai-to-bedrock-transformer","version":"v0","params":{}}] |
    Then the response status code should be 201

    # Proxy A, listed model: the Bedrock path carries it.
    When I send a "POST" request to "${CTX:proxyAContext}/chat/completions" until status 200 with body:
      """
      {"model":"anthropic.claude-3-5-sonnet-20240620-v1:0","messages":[{"role":"user","content":"a-claude"}]}
      """
    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:providerName}/model/anthropic.claude-3-5-sonnet-20240620-v1:0/converse"
    Then the response status code should be 200
    And the JSON response field "body" should contain "a-claude"

    # Proxy A, a model only proxy B may use: sent to proxy A's fallback model instead.
    When I send a "POST" request to "${CTX:proxyAContext}/chat/completions" with body:
      """
      {"model":"meta.llama3-70b-instruct-v1:0","messages":[{"role":"user","content":"a-llama"}]}
      """
    Then the response status code should be 200
    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:providerName}/model/amazon.nova-lite-v1:0/converse"
    Then the response status code should be 200
    And the JSON response field "body" should contain "a-llama"
    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:providerName}/model/meta.llama3-70b-instruct-v1:0/converse"
    Then the response status code should be 204

    # Proxy A, no model: the fallback model.
    When I send a "POST" request to "${CTX:proxyAContext}/chat/completions" with body:
      """
      {"messages":[{"role":"user","content":"a-none"}]}
      """
    Then the response status code should be 200
    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:providerName}/model/amazon.nova-lite-v1:0/converse"
    Then the JSON response field "body" should contain "a-none"

    # Proxy A, streamed and not listed: the ConverseStream path of the fallback model.
    When I send a "POST" request to "${CTX:proxyAContext}/chat/completions" with body:
      """
      {"stream":true,"model":"meta.llama3-70b-instruct-v1:0","messages":[{"role":"user","content":"a-stream"}]}
      """
    And I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:providerName}/model/amazon.nova-lite-v1:0/converse-stream"
    Then the response status code should be 200
    And the JSON response field "body" should contain "a-stream"

    # Proxy A, a native Bedrock path naming another model: the body names no model, so the policy
    # adds the fallback, and the transformer rebuilds the path from it. The named model is never called.
    When I send a "POST" request to "${CTX:proxyAContext}/model/meta.llama3-70b-instruct-v1:0/converse" with body:
      """
      {"messages":[{"role":"user","content":"a-native"}]}
      """
    Then the response status code should be 200
    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:providerName}/model/amazon.nova-lite-v1:0/converse"
    Then the JSON response field "body" should contain "a-native"
    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:providerName}/model/meta.llama3-70b-instruct-v1:0/converse"
    Then the response status code should be 204

    # Proxy B, its listed model: allowed on proxy B.
    When I send a "POST" request to "${CTX:proxyBContext}/chat/completions" until status 200 with body:
      """
      {"model":"meta.llama3-70b-instruct-v1:0","messages":[{"role":"user","content":"b-llama"}]}
      """
    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:providerName}/model/meta.llama3-70b-instruct-v1:0/converse"
    Then the response status code should be 200
    And the JSON response field "body" should contain "b-llama"

    # Proxy B, a model only proxy A may use: rejected, and the provider still holds proxy A's request.
    When I send a "POST" request to "${CTX:proxyBContext}/chat/completions" with body:
      """
      {"model":"anthropic.claude-3-5-sonnet-20240620-v1:0","messages":[{"role":"user","content":"b-claude"}]}
      """
    Then the response should match the expected error response "model-allow-list-model-not-found"
    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:providerName}/model/anthropic.claude-3-5-sonnet-20240620-v1:0/converse"
    Then the JSON response field "body" should contain "a-claude"
    And the response body should not contain "b-claude"

    # Proxy B, no model and no fallback: 400.
    When I send a "POST" request to "${CTX:proxyBContext}/chat/completions" with body:
      """
      {"messages":[{"role":"user","content":"b-none"}]}
      """
    Then the response should match the expected error response "model-allow-list-invalid-model"

    When I delete the LLM proxy "${CTX:proxyAName}"
    Then the response should be successful
    When I delete the LLM proxy "${CTX:proxyBName}"
    Then the response should be successful
    When I delete the LLM provider "${CTX:providerName}"
    Then the response should be successful

  Scenario: Listed after a transformer, the policy fails closed instead of checking the provider's format
    Given I generate a unique resource name from "mal-order-provider" and store it as "providerName"
    And I generate a unique value from "mal-order-provider" and store it as "providerDisplayName"
    And I generate a unique API version from "mal-order-provider" and store it as "providerVersion"
    And I generate a unique API context from "/mal-order-provider" and store it as "providerContext"
    And I generate a unique resource name from "mal-order-proxy" and store it as "proxyName"
    And I generate a unique value from "mal-order-proxy" and store it as "proxyDisplayName"
    And I generate a unique API version from "mal-order-proxy" and store it as "proxyVersion"
    And I generate a unique API context from "/mal-order-proxy" and store it as "proxyContext"
    When I create LLM provider from "resources/templates/llm-provider.yaml" with values:
      | apiVersion         | ${CTX:gatewaySpecVersion}                  |
      | name               | ${CTX:providerName}                        |
      | displayName        | ${CTX:providerDisplayName}                 |
      | version            | ${CTX:providerVersion}                     |
      | template           | openai                                     |
      | spec.context       | ${CTX:providerContext}                     |
      | spec.upstream.url  | ${CTX:captureUpstream}/${CTX:providerName} |
      | accessControl.mode | allow_all                                  |
    Then the response status code should be 201
    # The transformer is proxy-wide and the policy is per operation, so the transformer runs first.
    When I create LLM proxy from "resources/templates/llm-proxy.yaml" with values:
      | apiVersion          | ${CTX:gatewaySpecVersion} |
      | name                | ${CTX:proxyName}          |
      | displayName         | ${CTX:proxyDisplayName}   |
      | version             | ${CTX:proxyVersion}       |
      | context             | ${CTX:proxyContext}       |
      | provider.id         | ${CTX:providerName}       |
      | spec.globalPolicies | [{"name":"openai-to-bedrock-transformer","version":"v0","params":{}}] |
      | spec.operationPolicies | [{"name":"model-allow-list","version":"v0","paths":[{"path":"/chat/completions","methods":["POST"],"params":{"allowedModels":["amazon.nova-lite-v1:0"],"fallbackModel":"amazon.nova-lite-v1:0","onNotAllowed":"fallback"}}]}] |
    Then the response status code should be 201
    When I send a "POST" request to "${CTX:proxyContext}/chat/completions" until status 500 with body:
      """
      {"model":"meta.llama3-70b-instruct-v1:0","messages":[{"role":"user","content":"misordered"}]}
      """
    Then the response should match the expected error response "model-allow-list-configuration-error"
    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:providerName}/model/meta.llama3-70b-instruct-v1:0/converse"
    Then the response status code should be 204
    When I delete the LLM proxy "${CTX:proxyName}"
    Then the response should be successful
    When I delete the LLM provider "${CTX:providerName}"
    Then the response should be successful

  Scenario Outline: A configuration the policy cannot use is refused at deploy time
    Given I generate a unique resource name from "mal-config-provider" and store it as "providerName"
    And I generate a unique value from "mal-config-provider" and store it as "providerDisplayName"
    And I generate a unique API version from "mal-config-provider" and store it as "providerVersion"
    And I generate a unique API context from "/mal-config-provider" and store it as "providerContext"
    And I generate a unique resource name from "mal-config-proxy" and store it as "proxyName"
    And I generate a unique value from "mal-config-proxy" and store it as "proxyDisplayName"
    And I generate a unique API version from "mal-config-proxy" and store it as "proxyVersion"
    And I generate a unique API context from "/mal-config-proxy" and store it as "proxyContext"
    When I create LLM provider from "resources/templates/llm-provider.yaml" with values:
      | apiVersion         | ${CTX:gatewaySpecVersion}                  |
      | name               | ${CTX:providerName}                        |
      | displayName        | ${CTX:providerDisplayName}                 |
      | version            | ${CTX:providerVersion}                     |
      | template           | openai                                     |
      | spec.context       | ${CTX:providerContext}                     |
      | spec.upstream.url  | ${CTX:captureUpstream}/${CTX:providerName} |
      | accessControl.mode | allow_all                                  |
    Then the response status code should be 201
    When I create LLM proxy from "resources/templates/llm-proxy.yaml" with values:
      | apiVersion          | ${CTX:gatewaySpecVersion} |
      | name                | ${CTX:proxyName}          |
      | displayName         | ${CTX:proxyDisplayName}   |
      | version             | ${CTX:proxyVersion}       |
      | context             | ${CTX:proxyContext}       |
      | provider.id         | ${CTX:providerName}       |
      | spec.globalPolicies | [{"name":"model-allow-list","version":"v0","params":<params>}] |
    Then the response status code should be 400
    And the response body should contain "proxy configuration invalid"
    And the response body should contain "spec.globalPolicies[0]"
    When I delete the LLM provider "${CTX:providerName}"
    Then the response should be successful

    Examples:
      | case                              | params                                                        |
      | no allowedModels                  | {}                                                            |
      | empty allowedModels               | {"allowedModels":[]}                                          |
      | fallback without fallbackModel    | {"allowedModels":["gpt-4o"],"onNotAllowed":"fallback"}        |
      | unknown onNotAllowed              | {"allowedModels":["gpt-4o"],"onNotAllowed":"allow"}           |
      | a model with a trailing space     | {"allowedModels":["gpt-4o "]}                                 |
      | the same model twice              | {"allowedModels":["gpt-4o","gpt-4o"]}                         |
