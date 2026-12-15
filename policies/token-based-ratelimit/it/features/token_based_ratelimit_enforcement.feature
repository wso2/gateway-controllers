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

@token-based-ratelimit-enforcement
Feature: Consistent enforcement of token-based rate limits
  As an API developer
  I want the token count to come from the model's response alone and to hold under load
  So that a client cannot change what it is charged or reach the model past its quota

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"
    And I generate a unique resource name from "tbrl-enforce-template" and store it as "templateName"
    And I generate a unique value from "tbrl-enforce-template" and store it as "templateDisplayName"
    And I generate a unique resource name from "tbrl-enforce-provider" and store it as "providerName"
    And I generate a unique value from "tbrl-enforce-provider" and store it as "providerDisplayName"
    And I generate a unique API version from "tbrl-enforce" and store it as "providerVersion"
    And I generate a unique API context from "/tbrl-enforce" and store it as "providerContext"

  # TBR27: Many requests sent at once are all counted, none lost, and once their recorded usage
  # passes the quota the traffic that follows is throttled.
  Scenario: Concurrent requests near the quota are all counted and later traffic is throttled
    When I create LLM provider template from "resources/templates/llm-provider-template.yaml" with values:
      | apiVersion       | ${CTX:gatewaySpecVersion}                                       |
      | name             | ${CTX:templateName}                                             |
      | displayName      | ${CTX:templateDisplayName}                                      |
      | spec.totalTokens | {"location":"payload","identifier":"$.json.usage.total_tokens"} |
    Then the response status code should be 201
    When I create LLM provider from "resources/templates/llm-provider.yaml" with values:
      | apiVersion         | ${CTX:gatewaySpecVersion}  |
      | name               | ${CTX:providerName}        |
      | displayName        | ${CTX:providerDisplayName} |
      | version            | ${CTX:providerVersion}     |
      | template           | ${CTX:templateName}        |
      | spec.context       | ${CTX:providerContext}     |
      | spec.upstream.url  | http://testbench:3002      |
      | accessControl.mode | allow_all                  |
      | spec.policies      | [{"name":"token-based-ratelimit","version":"v1","paths":[{"path":"/chat/completions","methods":["POST"],"params":{"totalTokenLimits":[{"count":50,"duration":"1h"}]}}]}] |
    Then the response status code should be 201
    # A request that reports no usage waits for the configured rate limit without spending quota.
    And I send a "POST" request to "${CTX:providerContext}/chat/completions" until header "X-RateLimit-Limit" is "50" with body:
      """
      {"usage":{"total_tokens":0}}
      """

    # Eight requests of 5 tokens at once: all 40 tokens are counted, leaving exactly 10.
    When I send 8 concurrent "POST" requests to "${CTX:providerContext}/chat/completions" with per-request body:
      """
      {"usage":{"total_tokens":5},"request":{i}}
      """
    And I send a "POST" request to "${CTX:providerContext}/chat/completions" until header "X-RateLimit-Remaining" is "10" with body:
      """
      {"usage":{"total_tokens":0}}
      """
    Then the response status code should be 200

    # Five two-token requests at once spend exactly the 10 left. Each is admitted, because at most
    # four of them can be counted before the last one arrives, and all of them are counted.
    When I send 5 concurrent "POST" requests to "${CTX:providerContext}/chat/completions" with per-request body:
      """
      {"usage":{"total_tokens":2},"request":{i}}
      """
    # With the quota spent, the traffic that follows is throttled.
    And I send a "POST" request to "${CTX:providerContext}/chat/completions" until status 429 with body:
      """
      {"usage":{"total_tokens":0}}
      """
    Then the response status code should be 429
    And the response header "X-RateLimit-Remaining" should be "0"

    When I delete the LLM provider "${CTX:providerName}"
    Then the response should be successful

  # TBR28: Token counts, rate limit values or cost headers that a client puts in its request are
  # ignored: the charge is the usage the model reports (29 tokens for the mock's chat completion).
  Scenario: Usage values a client sends in its request do not change what it is charged
    When I create LLM provider template from "resources/templates/llm-provider-template.yaml" with values:
      | apiVersion            | ${CTX:gatewaySpecVersion}                                       |
      | name                  | ${CTX:templateName}                                             |
      | displayName           | ${CTX:templateDisplayName}                                      |
      | spec.promptTokens     | {"location":"payload","identifier":"$.usage.prompt_tokens"}     |
      | spec.completionTokens | {"location":"payload","identifier":"$.usage.completion_tokens"} |
      | spec.totalTokens      | {"location":"payload","identifier":"$.usage.total_tokens"}      |
    Then the response status code should be 201
    When I create LLM provider from "resources/templates/llm-provider.yaml" with values:
      | apiVersion         | ${CTX:gatewaySpecVersion}  |
      | name               | ${CTX:providerName}        |
      | displayName        | ${CTX:providerDisplayName} |
      | version            | ${CTX:providerVersion}     |
      | template           | ${CTX:templateName}        |
      | spec.context       | ${CTX:providerContext}     |
      | spec.upstream.url  | http://testbench:3008      |
      | accessControl.mode | allow_all                  |
      | spec.policies      | [{"name":"token-based-ratelimit","version":"v1","paths":[{"path":"/*","methods":["POST"],"params":{"totalTokenLimits":[{"count":100,"duration":"1h"}]}}]}] |
    Then the response status code should be 201
    # A request that reports no usage waits for the configured rate limit without spending quota.
    And I send a "POST" request to "${CTX:providerContext}/scripted/chat" until header "X-RateLimit-Limit" is "100" with body:
      """
      {"x_testbench_reply":{"body":{"usage":{"prompt_tokens":0,"completion_tokens":0,"total_tokens":0}}}}
      """

    When I set header "X-Token-Cost" to "0"
    And I set header "X-RateLimit-Remaining" to "100000"
    And I set header "X-Usage-Total-Tokens" to "0"
    And I send a "POST" request to "${CTX:providerContext}/openai/v1/chat/completions" with body:
      """
      {"model":"gpt-4.1","messages":[{"role":"user","content":"Hello"}],"usage":{"prompt_tokens":0,"completion_tokens":0,"total_tokens":0}}
      """
    Then the response status code should be 200
    And the JSON response field "usage.total_tokens" should be 29
    And the response header "X-RateLimit-Remaining" should be "71"

    When I send a "POST" request to "${CTX:providerContext}/openai/v1/chat/completions" with body:
      """
      {"model":"gpt-4.1","messages":[{"role":"user","content":"Hello"}],"usage":{"total_tokens":-1000}}
      """
    Then the response status code should be 200
    And the response header "X-RateLimit-Remaining" should be "42"
    And I clear all headers
    And I authenticate using basic auth as "admin"

    When I delete the LLM provider "${CTX:providerName}"
    Then the response should be successful

  # TBR29: Changing the model name, request headers, the resource path, the query string or the shape
  # of the payload does not move a request out of a provider-wide quota: all of it is counted
  # against the one counter.
  Scenario: Varying model, headers, path, query or payload shape still spends the same quota
    # globalPolicies, which attaches the limit to the whole provider or proxy, exists from gateway 1.2.0.
    Given the gateway version satisfies ">=1.2.0"
    When I create LLM provider template from "resources/templates/llm-provider-template.yaml" with values:
      | apiVersion       | ${CTX:gatewaySpecVersion}                                       |
      | name             | ${CTX:templateName}                                             |
      | displayName      | ${CTX:templateDisplayName}                                      |
      | spec.totalTokens | {"location":"payload","identifier":"$.json.usage.total_tokens"} |
    Then the response status code should be 201
    When I create LLM provider from "resources/templates/llm-provider.yaml" with values:
      | apiVersion          | ${CTX:gatewaySpecVersion}  |
      | name                | ${CTX:providerName}        |
      | displayName         | ${CTX:providerDisplayName} |
      | version             | ${CTX:providerVersion}     |
      | template            | ${CTX:templateName}        |
      | spec.context        | ${CTX:providerContext}     |
      | spec.upstream.url   | http://testbench:3002      |
      | accessControl.mode  | allow_all                  |
      | spec.globalPolicies | [{"name":"token-based-ratelimit","version":"v1","params":{"totalTokenLimits":[{"count":10,"duration":"1h"}]}}] |
    Then the response status code should be 201
    # A request that reports no usage waits for the configured rate limit without spending quota.
    And I send a "POST" request to "${CTX:providerContext}/chat/completions" until header "X-RateLimit-Limit" is "10" with body:
      """
      {"usage":{"total_tokens":0}}
      """

    When I send a "POST" request to "${CTX:providerContext}/chat/completions" with body:
      """
      {"model":"gpt-4o","messages":[{"role":"user","content":"Hi"}],"usage":{"total_tokens":3}}
      """
    Then the response status code should be 200
    And the response header "X-RateLimit-Remaining" should be "7"

    # Another model, another resource, and forwarding and correlation headers.
    When I set header "X-Forwarded-For" to "203.0.113.7"
    And I set header "X-Request-ID" to "tbrl-other-client"
    And I send a "POST" request to "${CTX:providerContext}/completions" with body:
      """
      {"model":"gpt-4o-mini","prompt":"Hi","usage":{"total_tokens":3}}
      """
    Then the response status code should be 200
    And the response header "X-RateLimit-Remaining" should be "4"
    And I clear all headers
    And I authenticate using basic auth as "admin"

    # A query string and a differently shaped payload.
    When I send a "POST" request to "${CTX:providerContext}/chat/completions?api-version=2024-06-01" with body:
      """
      {"usage":{"total_tokens":3},"input":[{"type":"text","text":"Hi"}],"model":"o3"}
      """
    Then the response status code should be 200
    And the response header "X-RateLimit-Remaining" should be "1"

    When I send a "POST" request to "${CTX:providerContext}/embeddings" with body:
      """
      {"model":"text-embedding-3-small","input":"Hi","usage":{"total_tokens":1}}
      """
    Then the response status code should be 200
    And the response header "X-RateLimit-Remaining" should be "0"

    # Yet another model and path is refused too.
    When I send a "POST" request to "${CTX:providerContext}/responses" until status 429 with body:
      """
      {"model":"a-model-never-used-before","usage":{"total_tokens":0}}
      """
    Then the response status code should be 429
    And the response header "X-RateLimit-Limit" should be "10"

    When I delete the LLM provider "${CTX:providerName}"
    Then the response should be successful

  # TBR30: A 429 reports the remaining quota and when it resets, and carries neither the prompt of
  # the refused request nor the provider's upstream credential; the gateway logs carry neither.
  Scenario: A throttled response reports quota and reset details without exposing request content
    Given I generate a unique value from "tbrl-upstream-credential" and store it as "upstreamCredential"
    And I generate a unique value from "tbrl-prompt-marker" and store it as "promptMarker"
    When I create LLM provider template from "resources/templates/llm-provider-template.yaml" with values:
      | apiVersion       | ${CTX:gatewaySpecVersion}                                       |
      | name             | ${CTX:templateName}                                             |
      | displayName      | ${CTX:templateDisplayName}                                      |
      | spec.totalTokens | {"location":"payload","identifier":"$.json.usage.total_tokens"} |
    Then the response status code should be 201
    When I create LLM provider from "resources/templates/llm-provider.yaml" with values:
      | apiVersion         | ${CTX:gatewaySpecVersion}  |
      | name               | ${CTX:providerName}        |
      | displayName        | ${CTX:providerDisplayName} |
      | version            | ${CTX:providerVersion}     |
      | template           | ${CTX:templateName}        |
      | spec.context       | ${CTX:providerContext}     |
      | spec.upstream.url  | http://testbench:3002      |
      | spec.upstream.auth | {"type":"api-key","header":"Authorization","value":"Bearer ${CTX:upstreamCredential}"} |
      | accessControl.mode | allow_all                  |
      | spec.policies      | [{"name":"token-based-ratelimit","version":"v1","paths":[{"path":"/chat/completions","methods":["POST"],"params":{"totalTokenLimits":[{"count":5,"duration":"1h"}]}}]}] |
    Then the response status code should be 201
    # A request that reports no usage waits for the configured rate limit without spending quota.
    And I send a "POST" request to "${CTX:providerContext}/chat/completions" until header "X-RateLimit-Limit" is "5" with body:
      """
      {"usage":{"total_tokens":0}}
      """

    When I send a "POST" request to "${CTX:providerContext}/chat/completions" with body:
      """
      {"messages":[{"role":"user","content":"${CTX:promptMarker}"}],"usage":{"total_tokens":5}}
      """
    Then the response status code should be 200
    And the response header "X-RateLimit-Remaining" should be "0"
    And the response header "X-RateLimit-Reset" should exist

    When I send a "POST" request to "${CTX:providerContext}/chat/completions" until status 429 with body:
      """
      {"messages":[{"role":"user","content":"${CTX:promptMarker}"}],"usage":{"total_tokens":1}}
      """
    Then the response status code should be 429
    And the response header "X-RateLimit-Limit" should be "5"
    And the response header "X-RateLimit-Remaining" should be "0"
    And the response header "X-RateLimit-Quota" should be "total_tokens"
    And the response header "X-RateLimit-Reset" should match pattern "^[0-9]{10}$"
    And the response header "RateLimit-Policy" should match pattern "^\x22total_tokens\x22;q=5;w=3600$"
    And the response header "RateLimit" should match pattern "^\x22total_tokens\x22;r=0;t=[0-9]+$"
    And the response body should not contain "${CTX:promptMarker}"
    And the response body should not contain "${CTX:upstreamCredential}"
    And the "gateway-runtime" service logs should not contain "${CTX:upstreamCredential}"
    And the "gateway-runtime" service logs should not contain "${CTX:promptMarker}"
    And the "gateway-controller" service logs should not contain "${CTX:upstreamCredential}"

    When I delete the LLM provider "${CTX:providerName}"
    Then the response should be successful
