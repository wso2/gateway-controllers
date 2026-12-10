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

@model-access-control
Feature: Model access control after openai-to-bedrock-transformer
  As an API developer with OpenAI-format clients on an AWS Bedrock provider
  I want each proxy limited to its own Bedrock models
  So that a model outside a proxy's list is never called

  The provider uses the awsbedrock template, so the policy reads the model from the path that the
  transformer builds (/model/<id>/converse). The policy is listed after the transformer.

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"
    And I resolve the "capture" service URL at "" and store it as "captureUpstream"
    And I generate a unique resource name from "mac-br-provider" and store it as "providerName"
    And I generate a unique value from "mac-br-provider" and store it as "providerDisplayName"
    And I generate a unique API version from "mac-br-provider" and store it as "providerVersion"
    And I generate a unique API context from "/mac-br-provider" and store it as "providerContext"
    And I generate a unique resource name from "mac-br-proxy-a" and store it as "proxyAName"
    And I generate a unique value from "mac-br-proxy-a" and store it as "proxyADisplayName"
    And I generate a unique API version from "mac-br-proxy-a" and store it as "proxyAVersion"
    And I generate a unique API context from "/mac-br-proxy-a" and store it as "proxyAContext"
    And I generate a unique resource name from "mac-br-proxy-b" and store it as "proxyBName"
    And I generate a unique value from "mac-br-proxy-b" and store it as "proxyBDisplayName"
    And I generate a unique API version from "mac-br-proxy-b" and store it as "proxyBVersion"
    And I generate a unique API context from "/mac-br-proxy-b" and store it as "proxyBContext"

  Scenario: Two proxies share one Bedrock provider, each limited to its own models
    When I create LLM provider from "resources/templates/llm-provider.yaml" with values:
      | apiVersion         | ${CTX:gatewaySpecVersion}                  |
      | name               | ${CTX:providerName}                        |
      | displayName        | ${CTX:providerDisplayName}                 |
      | version            | ${CTX:providerVersion}                     |
      | template           | awsbedrock                                 |
      | spec.context       | ${CTX:providerContext}                     |
      | spec.upstream.url  | ${CTX:captureUpstream}/${CTX:providerName} |
      | accessControl.mode | allow_all                                  |
    Then the response status code should be 201
    # Proxy A: two models; a denied model goes to the fallback, and the transformer's own model
    # (used when the body names none) is the fallback too.
    When I create LLM proxy from "resources/templates/llm-proxy.yaml" with values:
      | apiVersion          | ${CTX:gatewaySpecVersion} |
      | name                | ${CTX:proxyAName}         |
      | displayName         | ${CTX:proxyADisplayName}  |
      | version             | ${CTX:proxyAVersion}      |
      | context             | ${CTX:proxyAContext}      |
      | provider.id         | ${CTX:providerName}       |
      | spec.globalPolicies | [{"name":"openai-to-bedrock-transformer","version":"v0","params":{"model":"amazon.nova-lite-v1:0"}},{"name":"model-access-control","version":"v0","params":{"models":["anthropic.claude-3-5-sonnet-20240620-v1:0","amazon.nova-lite-v1:0"],"fallback":{"model":"amazon.nova-lite-v1:0"}}}] |
    Then the response status code should be 201
    # Proxy B: one model, and anything else is rejected.
    When I create LLM proxy from "resources/templates/llm-proxy.yaml" with values:
      | apiVersion          | ${CTX:gatewaySpecVersion} |
      | name                | ${CTX:proxyBName}         |
      | displayName         | ${CTX:proxyBDisplayName}  |
      | version             | ${CTX:proxyBVersion}      |
      | context             | ${CTX:proxyBContext}      |
      | provider.id         | ${CTX:providerName}       |
      | spec.globalPolicies | [{"name":"openai-to-bedrock-transformer","version":"v0","params":{}},{"name":"model-access-control","version":"v0","params":{"models":["meta.llama3-70b-instruct-v1:0"]}}] |
    Then the response status code should be 201

    # Proxy A, a listed model: the Bedrock path carries it.
    When I send a "POST" request to "${CTX:proxyAContext}/chat/completions" until status 200 with body:
      """
      {"model":"anthropic.claude-3-5-sonnet-20240620-v1:0","messages":[{"role":"user","content":"a-claude"}]}
      """
    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:providerName}/model/anthropic.claude-3-5-sonnet-20240620-v1:0/converse"
    Then the response status code should be 200
    And the JSON response field "body" should contain "a-claude"

    # Proxy A, a model only proxy B may use: the fallback model's path, and the named model is never called.
    When I send a "POST" request to "${CTX:proxyAContext}/chat/completions" with body:
      """
      {"model":"meta.llama3-70b-instruct-v1:0","messages":[{"role":"user","content":"a-llama"}]}
      """
    Then the response status code should be 200
    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:providerName}/model/amazon.nova-lite-v1:0/converse"
    Then the JSON response field "body" should contain "a-llama"
    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:providerName}/model/meta.llama3-70b-instruct-v1:0/converse"
    Then the response status code should be 204

    # Proxy A, streamed and denied: the ConverseStream path of the fallback model.
    When I send a "POST" request to "${CTX:proxyAContext}/chat/completions" with body:
      """
      {"stream":true,"model":"meta.llama3-70b-instruct-v1:0","messages":[{"role":"user","content":"a-stream"}]}
      """
    And I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:providerName}/model/amazon.nova-lite-v1:0/converse-stream"
    Then the response status code should be 200
    And the JSON response field "body" should contain "a-stream"

    # Proxy A, no model: the transformer's own model, which the policy checks.
    When I send a "POST" request to "${CTX:proxyAContext}/chat/completions" with body:
      """
      {"messages":[{"role":"user","content":"a-none"}]}
      """
    Then the response status code should be 200
    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:providerName}/model/amazon.nova-lite-v1:0/converse"
    Then the JSON response field "body" should contain "a-none"

    # Proxy A, a native Bedrock path naming a denied model with an OpenAI body: the transformer
    # rebuilds the path from the body, and the policy checks that path. The named model is never called.
    When I send a "POST" request to "${CTX:proxyAContext}/model/meta.llama3-70b-instruct-v1:0/converse" with body:
      """
      {"model":"meta.llama3-70b-instruct-v1:0","messages":[{"role":"user","content":"a-native"}]}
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
    Then the response should match the expected error response "model-access-control-denied"
    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:providerName}/model/anthropic.claude-3-5-sonnet-20240620-v1:0/converse"
    Then the JSON response field "body" should contain "a-claude"
    And the response body should not contain "b-claude"

    When I delete the LLM proxy "${CTX:proxyAName}"
    Then the response should be successful
    When I delete the LLM proxy "${CTX:proxyBName}"
    Then the response should be successful
    When I delete the LLM provider "${CTX:providerName}"
    Then the response should be successful

  Scenario: On a provider, the transformer and the policy after it, with OpenAI clients calling the provider
    When I create LLM provider from "resources/templates/llm-provider.yaml" with values:
      | apiVersion          | ${CTX:gatewaySpecVersion}                  |
      | name                | ${CTX:providerName}                        |
      | displayName         | ${CTX:providerDisplayName}                 |
      | version             | ${CTX:providerVersion}                     |
      | template            | awsbedrock                                 |
      | spec.context        | ${CTX:providerContext}                     |
      | spec.upstream.url   | ${CTX:captureUpstream}/${CTX:providerName} |
      | accessControl.mode  | allow_all                                  |
      | spec.globalPolicies | [{"name":"openai-to-bedrock-transformer","version":"v0","params":{"model":"amazon.nova-micro-v1:0"}},{"name":"model-access-control","version":"v0","params":{"models":["amazon.nova-lite-v1:0","amazon.nova-micro-v1:0"]}}] |
    Then the response status code should be 201

    # Listed: the Bedrock path carries it.
    When I send a "POST" request to "${CTX:providerContext}/chat/completions" until status 200 with body:
      """
      {"model":"amazon.nova-lite-v1:0","messages":[{"role":"user","content":"p-listed"}]}
      """
    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:providerName}/model/amazon.nova-lite-v1:0/converse"
    Then the JSON response field "body" should contain "p-listed"

    # Not listed, plain and streamed: rejected, and the model is never called.
    When I send a "POST" request to "${CTX:providerContext}/chat/completions" with body:
      """
      {"model":"anthropic.claude-v2","messages":[{"role":"user","content":"p-denied"}]}
      """
    Then the response should match the expected error response "model-access-control-denied"
    When I send a "POST" request to "${CTX:providerContext}/chat/completions" with body:
      """
      {"stream":true,"model":"anthropic.claude-v2","messages":[{"role":"user","content":"p-stream"}]}
      """
    Then the response should match the expected error response "model-access-control-denied"
    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:providerName}/model/anthropic.claude-v2/converse"
    Then the response status code should be 204
    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:providerName}/model/anthropic.claude-v2/converse-stream"
    Then the response status code should be 204

    # No model: the transformer's own model, which the policy checks.
    When I send a "POST" request to "${CTX:providerContext}/chat/completions" with body:
      """
      {"messages":[{"role":"user","content":"p-none"}]}
      """
    Then the response status code should be 200
    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:providerName}/model/amazon.nova-micro-v1:0/converse"
    Then the JSON response field "body" should contain "p-none"

    # A native path naming a listed model, with an OpenAI body naming a denied one: the transformer
    # builds the path from the body, so the request is rejected and the listed model is not called.
    When I send a "POST" request to "${CTX:providerContext}/model/amazon.nova-lite-v1:0/converse" with body:
      """
      {"model":"anthropic.claude-v2","messages":[{"role":"user","content":"p-native"}]}
      """
    Then the response should match the expected error response "model-access-control-denied"
    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:providerName}/model/amazon.nova-lite-v1:0/converse"
    Then the JSON response field "body" should contain "p-listed"
    And the response body should not contain "p-native"

    # With a fallback model, a denied model is replaced by it.
    When I update LLM provider "${CTX:providerName}" from "resources/templates/llm-provider.yaml" with values:
      | apiVersion          | ${CTX:gatewaySpecVersion}                  |
      | name                | ${CTX:providerName}                        |
      | displayName         | ${CTX:providerDisplayName}                 |
      | version             | ${CTX:providerVersion}                     |
      | template            | awsbedrock                                 |
      | spec.context        | ${CTX:providerContext}                     |
      | spec.upstream.url   | ${CTX:captureUpstream}/${CTX:providerName} |
      | accessControl.mode  | allow_all                                  |
      | spec.globalPolicies | [{"name":"openai-to-bedrock-transformer","version":"v0","params":{"model":"amazon.nova-micro-v1:0"}},{"name":"model-access-control","version":"v0","params":{"models":["amazon.nova-lite-v1:0","amazon.nova-micro-v1:0"],"fallback":{"model":"amazon.nova-micro-v1:0"}}}] |
    Then the response should be successful
    When I send a "POST" request to "${CTX:providerContext}/chat/completions" until status 200 with body:
      """
      {"model":"anthropic.claude-v2","messages":[{"role":"user","content":"p-fallback"}]}
      """
    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:providerName}/model/amazon.nova-micro-v1:0/converse"
    Then the JSON response field "body" should contain "p-fallback"
    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:providerName}/model/anthropic.claude-v2/converse"
    Then the response status code should be 204

    When I delete the LLM provider "${CTX:providerName}"
    Then the response should be successful

  Scenario: A native Converse call is checked from its path, and a body naming another model is rejected
    When I create LLM provider from "resources/templates/llm-provider.yaml" with values:
      | apiVersion          | ${CTX:gatewaySpecVersion}                  |
      | name                | ${CTX:providerName}                        |
      | displayName         | ${CTX:providerDisplayName}                 |
      | version             | ${CTX:providerVersion}                     |
      | template            | awsbedrock                                 |
      | spec.context        | ${CTX:providerContext}                     |
      | spec.upstream.url   | ${CTX:captureUpstream}/${CTX:providerName} |
      | accessControl.mode  | allow_all                                  |
      | spec.globalPolicies | [{"name":"model-access-control","version":"v0","params":{"models":["amazon.nova-lite-v1:0","amazon.nova-micro-v1:0"],"fallback":{"model":"amazon.nova-micro-v1:0"}}}] |
    Then the response status code should be 201

    # Listed: forwarded unchanged.
    When I send a "POST" request to "${CTX:providerContext}/model/amazon.nova-lite-v1:0/converse" until status 200 with body:
      """
      {"messages":[{"role":"user","content":[{"text":"native-listed"}]}]}
      """
    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:providerName}/model/amazon.nova-lite-v1:0/converse"
    Then the JSON response field "body" should contain "native-listed"

    # Denied: the path segment is rewritten to the fallback model.
    When I send a "POST" request to "${CTX:providerContext}/model/anthropic.claude-v2/invoke" with body:
      """
      {"messages":[{"role":"user","content":[{"text":"native-denied"}]}]}
      """
    Then the response status code should be 200
    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:providerName}/model/amazon.nova-micro-v1:0/invoke"
    Then the JSON response field "body" should contain "native-denied"
    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:providerName}/model/anthropic.claude-v2/invoke"
    Then the response status code should be 204

    # The path names a listed model, but the body names another: a transformer would call the body's
    # model, so the request is rejected.
    When I send a "POST" request to "${CTX:providerContext}/model/amazon.nova-lite-v1:0/converse" with body:
      """
      {"model":"anthropic.claude-v2","messages":[{"role":"user","content":"mismatch"}]}
      """
    Then the response should match the expected error response "model-access-control-invalid-model"

    When I delete the LLM provider "${CTX:providerName}"
    Then the response should be successful

  Scenario: Per operation, the transformer and the policy on every path, with the policy after it
    When I create LLM provider from "resources/templates/llm-provider.yaml" with values:
      | apiVersion         | ${CTX:gatewaySpecVersion}                  |
      | name               | ${CTX:providerName}                        |
      | displayName        | ${CTX:providerDisplayName}                 |
      | version            | ${CTX:providerVersion}                     |
      | template           | awsbedrock                                 |
      | spec.context       | ${CTX:providerContext}                     |
      | spec.upstream.url  | ${CTX:captureUpstream}/${CTX:providerName} |
      | accessControl.mode | allow_all                                  |
    Then the response status code should be 201
    When I create LLM proxy from "resources/templates/llm-proxy.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:proxyAName}         |
      | displayName            | ${CTX:proxyADisplayName}  |
      | version                | ${CTX:proxyAVersion}      |
      | context                | ${CTX:proxyAContext}      |
      | provider.id            | ${CTX:providerName}       |
      | spec.operationPolicies | [{"name":"openai-to-bedrock-transformer","version":"v0","paths":[{"path":"/*","methods":["POST"],"params":{}}]},{"name":"model-access-control","version":"v0","paths":[{"path":"/*","methods":["POST"],"params":{"models":["amazon.nova-lite-v1:0"]}}]}] |
    Then the response status code should be 201

    When I send a "POST" request to "${CTX:proxyAContext}/chat/completions" until status 200 with body:
      """
      {"model":"amazon.nova-lite-v1:0","messages":[{"role":"user","content":"per-op-listed"}]}
      """
    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:providerName}/model/amazon.nova-lite-v1:0/converse"
    Then the JSON response field "body" should contain "per-op-listed"
    When I send a "POST" request to "${CTX:proxyAContext}/chat/completions" with body:
      """
      {"model":"anthropic.claude-v2","messages":[{"role":"user","content":"per-op-denied"}]}
      """
    Then the response should match the expected error response "model-access-control-denied"
    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:providerName}/model/anthropic.claude-v2/converse"
    Then the response status code should be 204

    When I delete the LLM proxy "${CTX:proxyAName}"
    Then the response should be successful
    When I delete the LLM provider "${CTX:providerName}"
    Then the response should be successful

  Scenario: Listed before the transformer, or with the transformer only on the provider, the policy fails closed
    When I create LLM provider from "resources/templates/llm-provider.yaml" with values:
      | apiVersion          | ${CTX:gatewaySpecVersion}                  |
      | name                | ${CTX:providerName}                        |
      | displayName         | ${CTX:providerDisplayName}                 |
      | version             | ${CTX:providerVersion}                     |
      | template            | awsbedrock                                 |
      | spec.context        | ${CTX:providerContext}                     |
      | spec.upstream.url   | ${CTX:captureUpstream}/${CTX:providerName} |
      | accessControl.mode  | allow_all                                  |
      | spec.globalPolicies | [{"name":"openai-to-bedrock-transformer","version":"v0","params":{}}] |
    Then the response status code should be 201
    # Proxy A: the policy before the transformer.
    When I create LLM proxy from "resources/templates/llm-proxy.yaml" with values:
      | apiVersion          | ${CTX:gatewaySpecVersion} |
      | name                | ${CTX:proxyAName}         |
      | displayName         | ${CTX:proxyADisplayName}  |
      | version             | ${CTX:proxyAVersion}      |
      | context             | ${CTX:proxyAContext}      |
      | provider.id         | ${CTX:providerName}       |
      | spec.globalPolicies | [{"name":"model-access-control","version":"v0","params":{"models":["amazon.nova-lite-v1:0"]}},{"name":"openai-to-bedrock-transformer","version":"v0","params":{}}] |
    Then the response status code should be 201
    # Proxy B: the policy, and the transformer only on the provider.
    When I create LLM proxy from "resources/templates/llm-proxy.yaml" with values:
      | apiVersion          | ${CTX:gatewaySpecVersion} |
      | name                | ${CTX:proxyBName}         |
      | displayName         | ${CTX:proxyBDisplayName}  |
      | version             | ${CTX:proxyBVersion}      |
      | context             | ${CTX:proxyBContext}      |
      | provider.id         | ${CTX:providerName}       |
      | spec.globalPolicies | [{"name":"model-access-control","version":"v0","params":{"models":["amazon.nova-lite-v1:0"]}}] |
    Then the response status code should be 201

    # The wait also needs the policy's own text: until the policy engine holds the new route's policy
    # chain it answers 500 {"error":"Internal Server Error"} itself, which ends a wait on the status alone.
    When I send a "POST" request to "${CTX:proxyAContext}/chat/completions" until status 500 and the response body contains "The request could not be processed." with body:
      """
      {"model":"amazon.nova-lite-v1:0","messages":[{"role":"user","content":"order-a-listed"}]}
      """
    Then the response should match the expected error response "model-access-control-configuration-error"
    When I send a "POST" request to "${CTX:proxyAContext}/chat/completions" with body:
      """
      {"model":"anthropic.claude-v2","messages":[{"role":"user","content":"order-a-denied"}]}
      """
    Then the response should match the expected error response "model-access-control-configuration-error"
    When I send a "POST" request to "${CTX:proxyBContext}/chat/completions" until status 500 and the response body contains "The request could not be processed." with body:
      """
      {"model":"anthropic.claude-v2","messages":[{"role":"user","content":"order-b-denied"}]}
      """
    Then the response should match the expected error response "model-access-control-configuration-error"
    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:providerName}/model/anthropic.claude-v2/converse"
    Then the response status code should be 204
    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:providerName}/model/amazon.nova-lite-v1:0/converse"
    Then the response status code should be 204

    When I delete the LLM proxy "${CTX:proxyAName}"
    Then the response should be successful
    When I delete the LLM proxy "${CTX:proxyBName}"
    Then the response should be successful
    When I delete the LLM provider "${CTX:providerName}"
    Then the response should be successful

  Scenario: The policy on a proxy and on its provider, with different lists
    When I create LLM provider from "resources/templates/llm-provider.yaml" with values:
      | apiVersion          | ${CTX:gatewaySpecVersion}                  |
      | name                | ${CTX:providerName}                        |
      | displayName         | ${CTX:providerDisplayName}                 |
      | version             | ${CTX:providerVersion}                     |
      | template            | awsbedrock                                 |
      | spec.context        | ${CTX:providerContext}                     |
      | spec.upstream.url   | ${CTX:captureUpstream}/${CTX:providerName} |
      | accessControl.mode  | allow_all                                  |
      | spec.globalPolicies | [{"name":"model-access-control","version":"v0","params":{"models":["amazon.nova-micro-v1:0"]}}] |
    Then the response status code should be 201
    When I create LLM proxy from "resources/templates/llm-proxy.yaml" with values:
      | apiVersion          | ${CTX:gatewaySpecVersion} |
      | name                | ${CTX:proxyAName}         |
      | displayName         | ${CTX:proxyADisplayName}  |
      | version             | ${CTX:proxyAVersion}      |
      | context             | ${CTX:proxyAContext}      |
      | provider.id         | ${CTX:providerName}       |
      | spec.globalPolicies | [{"name":"openai-to-bedrock-transformer","version":"v0","params":{}},{"name":"model-access-control","version":"v0","params":{"models":["amazon.nova-micro-v1:0","amazon.nova-lite-v1:0"],"fallback":{"model":"amazon.nova-micro-v1:0"}}}] |
    Then the response status code should be 201

    # Allowed by both.
    When I send a "POST" request to "${CTX:proxyAContext}/chat/completions" until status 200 with body:
      """
      {"model":"amazon.nova-micro-v1:0","messages":[{"role":"user","content":"both"}]}
      """
    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:providerName}/model/amazon.nova-micro-v1:0/converse"
    Then the JSON response field "body" should contain "both"
    # Allowed by the proxy, denied by the provider on the loopback hop.
    When I send a "POST" request to "${CTX:proxyAContext}/chat/completions" with body:
      """
      {"model":"amazon.nova-lite-v1:0","messages":[{"role":"user","content":"proxy-only"}]}
      """
    # The proxy's transformer wraps the provider's error in its own error format.
    Then the response status code should be 404
    And the response should match the expected error response "model-access-control-bedrock-proxy-denied-by-provider"
    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:providerName}/model/amazon.nova-lite-v1:0/converse"
    Then the response status code should be 204
    # Denied by the proxy: its fallback, which the provider allows.
    When I send a "POST" request to "${CTX:proxyAContext}/chat/completions" with body:
      """
      {"model":"anthropic.claude-v2","messages":[{"role":"user","content":"proxy-fallback"}]}
      """
    Then the response status code should be 200
    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:providerName}/model/amazon.nova-micro-v1:0/converse"
    Then the JSON response field "body" should contain "proxy-fallback"

    When I delete the LLM proxy "${CTX:proxyAName}"
    Then the response should be successful
    When I delete the LLM provider "${CTX:providerName}"
    Then the response should be successful
