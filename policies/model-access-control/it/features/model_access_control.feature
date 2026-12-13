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
Feature: Model access control
  As an API developer
  I want requests for models outside the access rule rejected or sent to an approved fallback
  So that clients reach only the models I permit, before any provider call

  Every provider here uses the openai template, so the policy reads the model from the body, and
  forwards to the capture service, which answers with the request it received and remembers it per
  path. Reading it back proves what the provider was sent, and a 204 from the read-back proves the
  provider was not called at all.

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"
    And I resolve the "capture" service URL at "" and store it as "captureUpstream"
    And I generate a unique resource name from "mac-provider" and store it as "providerName"
    And I generate a unique value from "mac-provider" and store it as "providerDisplayName"
    And I generate a unique API version from "mac-provider" and store it as "providerVersion"
    And I generate a unique API context from "/mac-provider" and store it as "providerContext"
    And I generate a unique resource name from "mac-proxy" and store it as "proxyName"
    And I generate a unique value from "mac-proxy" and store it as "proxyDisplayName"
    And I generate a unique API version from "mac-proxy" and store it as "proxyVersion"
    And I generate a unique API context from "/mac-proxy" and store it as "proxyContext"

  Scenario: On a provider, a listed model passes unchanged and any other model never reaches the upstream
    When I create LLM provider from "resources/templates/llm-provider.yaml" with values:
      | apiVersion          | ${CTX:gatewaySpecVersion}                  |
      | name                | ${CTX:providerName}                        |
      | displayName         | ${CTX:providerDisplayName}                 |
      | version             | ${CTX:providerVersion}                     |
      | template            | openai                                     |
      | spec.context        | ${CTX:providerContext}                     |
      | spec.upstream.url   | ${CTX:captureUpstream}/${CTX:providerName} |
      | accessControl.mode  | allow_all                                  |
      | spec.globalPolicies | [{"name":"model-access-control","version":"v0","params":{"models":["gpt-4o"]}}] |
    Then the response status code should be 201

    # Not listed: the generic error, which names no model, and the provider never sees the request.
    # Wait for the route: before it is deployed the gateway answers 404, and only the
    # deployed route answers 400 for a request without a model.
    When I send a "POST" request to "${CTX:providerContext}/chat/completions" until status 400 with body:
      """
      {"messages":[]}
      """
    When I send a "POST" request to "${CTX:providerContext}/chat/completions" with body:
      """
      {"model":"gpt-4o-mini","messages":[{"role":"user","content":"Hello"}]}
      """
    Then the response should match the expected error response "model-access-control-denied"
    And the response body should not contain "gpt-4o"
    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:providerName}/chat/completions"
    Then the response status code should be 204

    # Listed (mode left out acts as allow; case and outer spaces are ignored): forwarded byte for
    # byte, including the number's trailing zero.
    When I send a "POST" request to "${CTX:providerContext}/chat/completions" with body:
      """
      {"model":" GPT-4o ","messages":[{"role":"user","content":"keep  these   bytes"}],"temperature":0.70}
      """
    Then the response status code should be 200
    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:providerName}/chat/completions"
    Then the response status code should be 200
    And the JSON response field "body" should be:
      """
      {"model":" GPT-4o ","messages":[{"role":"user","content":"keep  these   bytes"}],"temperature":0.70}
      """

    # No model, an empty model and a null model: 400, and nothing new reaches the provider.
    When I send a "POST" request to "${CTX:providerContext}/chat/completions" with body:
      """
      {"messages":[{"role":"user","content":"no-model"}]}
      """
    Then the response should match the expected error response "model-access-control-invalid-model"
    When I send a "POST" request to "${CTX:providerContext}/chat/completions" with body:
      """
      {"model":"","messages":[{"role":"user","content":"empty-model"}]}
      """
    Then the response should match the expected error response "model-access-control-invalid-model"
    When I send a "POST" request to "${CTX:providerContext}/chat/completions" with body:
      """
      {"model":null,"messages":[{"role":"user","content":"null-model"}]}
      """
    Then the response should match the expected error response "model-access-control-invalid-model"
    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:providerName}/chat/completions"
    Then the JSON response field "body" should contain "keep  these   bytes"

    # A GET without a body has no model: 400 with the default onMissingModel.
    When I send a "GET" request to "${CTX:providerContext}/models"
    Then the response should match the expected error response "model-access-control-invalid-model"

    When I delete the LLM provider "${CTX:providerName}"
    Then the response should be successful

  Scenario: On a proxy, mappings and the fallback model replace a denied model, and only the model bytes change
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
      | spec.globalPolicies | [{"name":"model-access-control","version":"v0","params":{"mode":"allow","models":["gpt-4o","gpt-4o-mini","model-fb"],"modelPatterns":["claude-.*"],"fallback":{"model":"model-fb","mappings":[{"fromPattern":"gpt-4-(?P<size>.*)","to":"gpt-4o-${size}"},{"fromPattern":"legacy-.*","to":"fixed-target"},{"fromPattern":"gpt-4o","to":"never-used"}]}}}] |
    Then the response status code should be 201

    # A pattern match passes unchanged.
    When I send a "POST" request to "${CTX:proxyContext}/chat/completions" until status 200 with body:
      """
      {"model":"CLAUDE-3-haiku","messages":[{"role":"user","content":"pattern"}]}
      """
    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:providerName}/chat/completions"
    Then the JSON response field "body" should contain "CLAUDE-3-haiku"

    # A capture-group mapping whose target is listed: sent there. Only the model value's bytes change:
    # key order, spacing, a \u escape elsewhere, a large number and a nested "model" key are kept.
    When I send a "POST" request to "${CTX:proxyContext}/chat/completions" with body:
      """
      { "n" : 12345678901234567890,  "model" :  "gpt-4-mini" , "tools":[{"model":"inner"}], "s":"\u0041" }
      """
    Then the response status code should be 200
    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:providerName}/chat/completions"
    Then the JSON response field "body" should be:
      """
      { "n" : 12345678901234567890,  "model" :  "gpt-4o-mini" , "tools":[{"model":"inner"}], "s":"\u0041" }
      """

    # A capture-group target that is not listed: denied.
    When I send a "POST" request to "${CTX:proxyContext}/chat/completions" with body:
      """
      {"model":"gpt-4-turbo","messages":[{"role":"user","content":"built-not-listed"}]}
      """
    Then the response should match the expected error response "model-access-control-denied"

    # A fixed target is the administrator's choice: sent even though it is not listed.
    When I send a "POST" request to "${CTX:proxyContext}/chat/completions" with body:
      """
      {"model":"legacy-1","messages":[{"role":"user","content":"fixed"}]}
      """
    Then the response status code should be 200
    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:providerName}/chat/completions"
    Then the JSON response field "body" should contain "fixed-target"
    And the response body should not contain "legacy-1"

    # No mapping matches: fallback.model.
    When I send a "POST" request to "${CTX:proxyContext}/chat/completions" with body:
      """
      {"model":"o1","messages":[{"role":"user","content":"to-fallback"}]}
      """
    Then the response status code should be 200
    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:providerName}/chat/completions"
    Then the JSON response field "body" should contain "model-fb"
    And the JSON response field "body" should contain "to-fallback"

    # A listed model is never redirected, even when a mapping matches it.
    When I send a "POST" request to "${CTX:proxyContext}/chat/completions" with body:
      """
      {"model":"gpt-4o","messages":[{"role":"user","content":"listed"}]}
      """
    Then the response status code should be 200
    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:providerName}/chat/completions"
    Then the JSON response field "body" should contain "listed"
    And the response body should not contain "never-used"

    # A fallback does not replace a missing model.
    When I send a "POST" request to "${CTX:proxyContext}/chat/completions" with body:
      """
      {"messages":[{"role":"user","content":"no-model"}]}
      """
    Then the response should match the expected error response "model-access-control-invalid-model"

    When I delete the LLM proxy "${CTX:proxyName}"
    Then the response should be successful
    When I delete the LLM provider "${CTX:providerName}"
    Then the response should be successful

  Scenario: Deny mode per operation on every path, with onMissingModel skip
    When I create LLM provider from "resources/templates/llm-provider.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}                  |
      | name                   | ${CTX:providerName}                        |
      | displayName            | ${CTX:providerDisplayName}                 |
      | version                | ${CTX:providerVersion}                     |
      | template               | openai                                     |
      | spec.context           | ${CTX:providerContext}                     |
      | spec.upstream.url      | ${CTX:captureUpstream}/${CTX:providerName} |
      | accessControl.mode     | allow_all                                  |
      | spec.operationPolicies | [{"name":"model-access-control","version":"v0","paths":[{"path":"/*","methods":["GET","POST"],"params":{"mode":"deny","models":["gpt-4"],"modelPatterns":["o1-.*"],"onMissingModel":"skip"}}]}] |
    Then the response status code should be 201

    # Wait for the route: before it is deployed the gateway answers 404, and only the
    # deployed route answers 400 for a request without a model.
    When I send a "POST" request to "${CTX:providerContext}/chat/completions" until status 400 with body:
      """
      {"messages":[]}
      """
    When I send a "POST" request to "${CTX:providerContext}/chat/completions" with body:
      """
      {"model":"GPT-4","messages":[]}
      """
    Then the response should match the expected error response "model-access-control-denied"
    When I send a "POST" request to "${CTX:providerContext}/embeddings" with body:
      """
      {"model":"o1-preview","input":"x"}
      """
    Then the response should match the expected error response "model-access-control-denied"
    When I send a "POST" request to "${CTX:providerContext}/chat/completions" with body:
      """
      {"model":"gpt-4o","messages":[{"role":"user","content":"not-denied"}]}
      """
    Then the response status code should be 200
    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:providerName}/chat/completions"
    Then the JSON response field "body" should contain "not-denied"

    # skip forwards a request that cannot carry a model, but never a JSON body without one.
    When I send a "GET" request to "${CTX:providerContext}/models"
    Then the response status code should be 200
    When I send a "POST" request to "${CTX:providerContext}/chat/completions" with body:
      """
      {"messages":[{"role":"user","content":"json-no-model"}]}
      """
    Then the response should match the expected error response "model-access-control-invalid-model"

    When I delete the LLM provider "${CTX:providerName}"
    Then the response should be successful

  Scenario: deniedStatusCode changes the status of a denied model
    When I create LLM provider from "resources/templates/llm-provider.yaml" with values:
      | apiVersion          | ${CTX:gatewaySpecVersion}                  |
      | name                | ${CTX:providerName}                        |
      | displayName         | ${CTX:providerDisplayName}                 |
      | version             | ${CTX:providerVersion}                     |
      | template            | openai                                     |
      | spec.context        | ${CTX:providerContext}                     |
      | spec.upstream.url   | ${CTX:captureUpstream}/${CTX:providerName} |
      | accessControl.mode  | allow_all                                  |
      | spec.globalPolicies | [{"name":"model-access-control","version":"v0","params":{"models":["gpt-4o"],"deniedStatusCode":403}}] |
    Then the response status code should be 201

    # Wait for the route: before it is deployed the gateway answers 404, and only the
    # deployed route answers 400 for a request without a model.
    When I send a "POST" request to "${CTX:providerContext}/chat/completions" until status 400 with body:
      """
      {"messages":[]}
      """

    # Denied: 403 with the same body as the default 404, and the provider is not called.
    When I send a "POST" request to "${CTX:providerContext}/chat/completions" with body:
      """
      {"model":"o1","messages":[{"role":"user","content":"denied"}]}
      """
    Then the response should match the expected error response "model-access-control-denied-403"
    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:providerName}/chat/completions"
    Then the response status code should be 204

    # A listed model passes.
    When I send a "POST" request to "${CTX:providerContext}/chat/completions" with body:
      """
      {"model":"gpt-4o","messages":[{"role":"user","content":"listed"}]}
      """
    Then the response status code should be 200

    When I delete the LLM provider "${CTX:providerName}"
    Then the response should be successful

  Scenario Outline: A configuration the policy cannot use is refused at deploy time
    When I create LLM provider from "resources/templates/llm-provider.yaml" with values:
      | apiVersion          | ${CTX:gatewaySpecVersion}                  |
      | name                | ${CTX:providerName}                        |
      | displayName         | ${CTX:providerDisplayName}                 |
      | version             | ${CTX:providerVersion}                     |
      | template            | openai                                     |
      | spec.context        | ${CTX:providerContext}                     |
      | spec.upstream.url   | ${CTX:captureUpstream}/${CTX:providerName} |
      | accessControl.mode  | allow_all                                  |
      | spec.globalPolicies | [{"name":"model-access-control","version":"v0","params":<params>}] |
    Then the response status code should be 400
    And the response body should contain "spec.globalPolicies[0]"

    Examples:
      | case                     | params                                                               |
      | no models                | {}                                                                   |
      | empty models             | {"models":[]}                                                        |
      | unknown mode             | {"mode":"block","models":["gpt-4o"]}                                 |
      | unknown onMissingModel   | {"models":["gpt-4o"],"onMissingModel":"allow"}                       |
      | empty fallback           | {"models":["gpt-4o"],"fallback":{}}                                  |
      | mapping without a target | {"models":["gpt-4o"],"fallback":{"mappings":[{"fromPattern":"x"}]}}  |
      | provider routing setting | {"models":["gpt-4o"],"fallback":{"model":"a","provider":"other"}}    |
      | denied status below 400  | {"models":["gpt-4o"],"deniedStatusCode":399}                         |
      | denied status 5xx        | {"models":["gpt-4o"],"deniedStatusCode":500}                         |
