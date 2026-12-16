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
Feature: Model access control on Gemini and Anthropic providers
  As an API developer
  I want the policy to read the model where each provider's template says
  So that one policy works for native calls and after any transformer

  The capture service answers with the request it received, which is not a provider reply, so a
  transformed call is checked through what the capture service recorded.

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"
    And I resolve the "capture" service URL at "" and store it as "captureUpstream"
    And I generate a unique resource name from "mac-pv-provider" and store it as "providerName"
    And I generate a unique value from "mac-pv-provider" and store it as "providerDisplayName"
    And I generate a unique API version from "mac-pv-provider" and store it as "providerVersion"
    And I generate a unique API context from "/mac-pv-provider" and store it as "providerContext"
    And I generate a unique resource name from "mac-pv-proxy-a" and store it as "proxyAName"
    And I generate a unique value from "mac-pv-proxy-a" and store it as "proxyADisplayName"
    And I generate a unique API version from "mac-pv-proxy-a" and store it as "proxyAVersion"
    And I generate a unique API context from "/mac-pv-proxy-a" and store it as "proxyAContext"
    And I generate a unique resource name from "mac-pv-proxy-b" and store it as "proxyBName"
    And I generate a unique value from "mac-pv-proxy-b" and store it as "proxyBDisplayName"
    And I generate a unique API version from "mac-pv-proxy-b" and store it as "proxyBVersion"
    And I generate a unique API context from "/mac-pv-proxy-b" and store it as "proxyBContext"

  Scenario: Gemini reads the whole model name from the path, natively and after the transformer
    When I create LLM provider from "resources/templates/llm-provider.yaml" with values:
      | apiVersion          | ${CTX:gatewaySpecVersion}                  |
      | name                | ${CTX:providerName}                        |
      | displayName         | ${CTX:providerDisplayName}                 |
      | version             | ${CTX:providerVersion}                     |
      | template            | gemini                                     |
      | spec.context        | ${CTX:providerContext}                     |
      | spec.upstream.url   | ${CTX:captureUpstream}/${CTX:providerName} |
      | accessControl.mode  | allow_all                                  |
      | spec.globalPolicies | [{"name":"model-access-control","version":"v0","params":{"models":["gemini-2.5-flash"],"fallback":{"model":"gemini-2.5-flash"}}}] |
    Then the response status code should be 201
    # Proxy A: the transformer, then the policy. Proxy B: the wrong order.
    When I create LLM proxy from "resources/templates/llm-proxy.yaml" with values:
      | apiVersion          | ${CTX:gatewaySpecVersion} |
      | name                | ${CTX:proxyAName}         |
      | displayName         | ${CTX:proxyADisplayName}  |
      | version             | ${CTX:proxyAVersion}      |
      | context             | ${CTX:proxyAContext}      |
      | provider.id         | ${CTX:providerName}       |
      | spec.globalPolicies | [{"name":"openai-to-gemini-transformer","version":"v0","params":{}},{"name":"model-access-control","version":"v0","params":{"models":["gemini-2.5-flash","gemini-2.5-pro"]}}] |
    Then the response status code should be 201
    When I create LLM proxy from "resources/templates/llm-proxy.yaml" with values:
      | apiVersion          | ${CTX:gatewaySpecVersion} |
      | name                | ${CTX:proxyBName}         |
      | displayName         | ${CTX:proxyBDisplayName}  |
      | version             | ${CTX:proxyBVersion}      |
      | context             | ${CTX:proxyBContext}      |
      | provider.id         | ${CTX:providerName}       |
      | spec.globalPolicies | [{"name":"model-access-control","version":"v0","params":{"models":["gemini-2.5-flash"]}},{"name":"openai-to-gemini-transformer","version":"v0","params":{}}] |
    Then the response status code should be 201

    # Native, listed: forwarded unchanged.
    When I send a "POST" request to "${CTX:providerContext}/v1beta/models/gemini-2.5-flash:generateContent" until status 200 with body:
      """
      {"contents":[{"parts":[{"text":"native-listed"}]}]}
      """
    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:providerName}/v1beta/models/gemini-2.5-flash:generateContent"
    Then the JSON response field "body" should contain "native-listed"
    # Native, denied: the path gets the fallback model, and the method suffix is kept.
    When I send a "POST" request to "${CTX:providerContext}/v1beta/models/gemini-2.5-pro:streamGenerateContent" with body:
      """
      {"contents":[{"parts":[{"text":"native-denied"}]}]}
      """
    Then the response status code should be 200
    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:providerName}/v1beta/models/gemini-2.5-flash:streamGenerateContent"
    Then the JSON response field "body" should contain "native-denied"
    # A listed name with more after it is not the whole name: rejected.
    When I send a "POST" request to "${CTX:providerContext}/v1beta/models/gemini-2.5-flash_x:generateContent" with body:
      """
      {"contents":[]}
      """
    Then the response should match the expected error response "model-access-control-invalid-model-uri"

    # Proxy A: a model outside its list is denied before the provider; a model the proxy allows
    # but the provider does not reaches the provider's own check, which sends the fallback.
    # Wait for the route: before it is deployed the gateway answers 404, and only the
    # deployed route answers 400 for a request without a model.
    When I send a "POST" request to "${CTX:proxyAContext}/chat/completions" until status 400 with body:
      """
      {"messages":[]}
      """
    When I send a "POST" request to "${CTX:proxyAContext}/chat/completions" with body:
      """
      {"model":"gemini-1.5-pro","messages":[{"role":"user","content":"proxy-denied"}]}
      """
    Then the response should match the expected error response "model-access-control-denied"
    When I send a "POST" request to "${CTX:proxyAContext}/chat/completions" with body:
      """
      {"model":"gemini-2.5-pro","messages":[{"role":"user","content":"proxy-allowed"}]}
      """
    And I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:providerName}/v1beta/models/gemini-2.5-flash:generateContent"
    Then the JSON response field "body" should contain "proxy-allowed"
    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:providerName}/v1beta/models/gemini-2.5-pro:generateContent"
    Then the response status code should be 204

    # Proxy B, the policy before the transformer: 500, and nothing reaches the provider.
    # The wait also needs the policy's own text: until the policy engine holds the new route's policy
    # chain it answers 500 {"error":"Internal Server Error"} itself, which ends a wait on the status alone.
    When I send a "POST" request to "${CTX:proxyBContext}/chat/completions" until status 500 and the response body contains "The request could not be processed." with body:
      """
      {"model":"gemini-2.5-flash","messages":[{"role":"user","content":"wrong-order"}]}
      """
    Then the response should match the expected error response "model-access-control-configuration-error"
    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:providerName}/v1beta/models/gemini-2.5-flash:generateContent"
    Then the response body should not contain "wrong-order"

    When I delete the LLM proxy "${CTX:proxyAName}"
    Then the response should be successful
    When I delete the LLM proxy "${CTX:proxyBName}"
    Then the response should be successful
    When I delete the LLM provider "${CTX:providerName}"
    Then the response should be successful

  Scenario: Anthropic reads the model from the body, after the transformer and before it
    When I create LLM provider from "resources/templates/llm-provider.yaml" with values:
      | apiVersion         | ${CTX:gatewaySpecVersion}                  |
      | name               | ${CTX:providerName}                        |
      | displayName        | ${CTX:providerDisplayName}                 |
      | version            | ${CTX:providerVersion}                     |
      | template           | anthropic                                  |
      | spec.context       | ${CTX:providerContext}                     |
      | spec.upstream.url  | ${CTX:captureUpstream}/${CTX:providerName} |
      | accessControl.mode | allow_all                                  |
    Then the response status code should be 201
    # Proxy A: the transformer, then the policy. Proxy B: the policy first, which also works here,
    # because the OpenAI body already carries the model where the anthropic template reads it.
    When I create LLM proxy from "resources/templates/llm-proxy.yaml" with values:
      | apiVersion          | ${CTX:gatewaySpecVersion} |
      | name                | ${CTX:proxyAName}         |
      | displayName         | ${CTX:proxyADisplayName}  |
      | version             | ${CTX:proxyAVersion}      |
      | context             | ${CTX:proxyAContext}      |
      | provider.id         | ${CTX:providerName}       |
      | spec.globalPolicies | [{"name":"openai-to-anthropic-transformer","version":"v0","params":{}},{"name":"model-access-control","version":"v0","params":{"models":["claude-sonnet-4-5","claude-haiku-4-5"],"fallback":{"model":"claude-haiku-4-5"}}}] |
    Then the response status code should be 201
    When I create LLM proxy from "resources/templates/llm-proxy.yaml" with values:
      | apiVersion          | ${CTX:gatewaySpecVersion} |
      | name                | ${CTX:proxyBName}         |
      | displayName         | ${CTX:proxyBDisplayName}  |
      | version             | ${CTX:proxyBVersion}      |
      | context             | ${CTX:proxyBContext}      |
      | provider.id         | ${CTX:providerName}       |
      | spec.globalPolicies | [{"name":"model-access-control","version":"v0","params":{"models":["claude-sonnet-4-5"]}},{"name":"openai-to-anthropic-transformer","version":"v0","params":{}}] |
    Then the response status code should be 201

    # Proxy B: a denied model is rejected; a listed one reaches /v1/messages.
    # Wait for the route: before it is deployed the gateway answers 404, and only the
    # deployed route answers 400 for a request without a model.
    When I send a "POST" request to "${CTX:proxyBContext}/chat/completions" until status 400 with body:
      """
      {"messages":[]}
      """
    When I send a "POST" request to "${CTX:proxyBContext}/chat/completions" with body:
      """
      {"model":"claude-opus-4","messages":[{"role":"user","content":"b-denied"}]}
      """
    Then the response should match the expected error response "model-access-control-denied"
    When I send a "POST" request to "${CTX:proxyBContext}/chat/completions" with body:
      """
      {"model":"claude-sonnet-4-5","max_tokens":5,"messages":[{"role":"user","content":"b-listed"}]}
      """
    And I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:providerName}/v1/messages"
    Then the JSON response field "body" should contain "b-listed"
    And the JSON response field "body" should contain "claude-sonnet-4-5"

    # Proxy A: a denied model goes to the fallback in the translated body.
    When I send a "POST" request to "${CTX:proxyAContext}/chat/completions" with body:
      """
      {"model":"claude-opus-4","max_tokens":5,"messages":[{"role":"user","content":"a-fallback"}]}
      """
    And I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:providerName}/v1/messages"
    Then the JSON response field "body" should contain "a-fallback"
    And the JSON response field "body" should contain "claude-haiku-4-5"
    And the response body should not contain "claude-opus-4"

    When I delete the LLM proxy "${CTX:proxyAName}"
    Then the response should be successful
    When I delete the LLM proxy "${CTX:proxyBName}"
    Then the response should be successful
    When I delete the LLM provider "${CTX:providerName}"
    Then the response should be successful
