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

# The upstream is the testbench echo service, which returns the request body under "json", so a
# request decides the usage the template reads from "$.json.usage".
@token-based-ratelimit-policy-chains
Feature: Token-based rate limiting together with other policies
  As an API developer
  I want a token limit to work beside request-count limits, guardrails, authentication and model routing
  So that each policy is enforced on its own and none of them is bypassed

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"
    And I generate a unique resource name from "tbrl-chain-template" and store it as "templateName"
    And I generate a unique value from "tbrl-chain-template" and store it as "templateDisplayName"
    And I generate a unique resource name from "tbrl-chain-provider" and store it as "providerName"
    And I generate a unique value from "tbrl-chain-provider" and store it as "providerDisplayName"
    And I generate a unique API version from "tbrl-chain" and store it as "providerVersion"
    And I generate a unique API context from "/tbrl-chain" and store it as "providerContext"
    When I create LLM provider template from "resources/templates/llm-provider-template.yaml" with values:
      | apiVersion       | ${CTX:gatewaySpecVersion}                                       |
      | name             | ${CTX:templateName}                                             |
      | displayName      | ${CTX:templateDisplayName}                                      |
      | spec.totalTokens | {"location":"payload","identifier":"$.json.usage.total_tokens"} |
    Then the response status code should be 201

  # TBR23: A request-count limit and a token limit are counted on their own, and either one blocks
  # traffic once it is spent while the other still has room.
  Scenario: A request-count limit and a token limit each block traffic when spent
    When I create LLM provider from "resources/templates/llm-provider.yaml" with values:
      | apiVersion         | ${CTX:gatewaySpecVersion}  |
      | name               | ${CTX:providerName}        |
      | displayName        | ${CTX:providerDisplayName} |
      | version            | ${CTX:providerVersion}     |
      | template           | ${CTX:templateName}        |
      | spec.context       | ${CTX:providerContext}     |
      | spec.upstream.url  | http://testbench:3002      |
      | accessControl.mode | allow_all                  |
      | spec.policies      | [{"name":"basic-ratelimit","version":"v1","paths":[{"path":"/chat/completions","methods":["POST"],"params":{"limits":[{"requests":3,"duration":"1h"}]}},{"path":"/completions","methods":["POST"],"params":{"limits":[{"requests":100,"duration":"1h"}]}}]},{"name":"token-based-ratelimit","version":"v1","paths":[{"path":"/chat/completions","methods":["POST"],"params":{"totalTokenLimits":[{"count":1000,"duration":"1h"}]}},{"path":"/completions","methods":["POST"],"params":{"totalTokenLimits":[{"count":5,"duration":"1h"}]}}]}] |
    Then the response status code should be 201
    # A request that reports no usage waits for the rate limits without spending tokens. It is the
    # first of the three requests /chat/completions allows.
    And I send a "POST" request to "${CTX:providerContext}/chat/completions" until header "X-RateLimit-Limit" is not "0" with body:
      """
      {"usage":{"total_tokens":0}}
      """
    And I send a "POST" request to "${CTX:providerContext}/completions" until header "X-RateLimit-Limit" is not "0" with body:
      """
      {"usage":{"total_tokens":0}}
      """

    # Three requests of one token each spend the request limit long before the token limit.
    When I send a "POST" request to "${CTX:providerContext}/chat/completions" with body:
      """
      {"usage":{"total_tokens":1}}
      """
    Then the response status code should be 200
    When I send a "POST" request to "${CTX:providerContext}/chat/completions" with body:
      """
      {"usage":{"total_tokens":1}}
      """
    Then the response status code should be 200
    When I send a "POST" request to "${CTX:providerContext}/chat/completions" with body:
      """
      {"usage":{"total_tokens":1}}
      """
    Then the response status code should be 429

    # Two requests spend the token limit of 5 long before the request limit of 100.
    When I send a "POST" request to "${CTX:providerContext}/completions" with body:
      """
      {"usage":{"total_tokens":5}}
      """
    Then the response status code should be 200
    When I send a "POST" request to "${CTX:providerContext}/completions" until status 429 with body:
      """
      {"usage":{"total_tokens":0}}
      """
    Then the response status code should be 429
    And the response header "X-RateLimit-Quota" should be "total_tokens"

    When I delete the LLM provider "${CTX:providerName}"
    Then the response should be successful

  # TBR24: A request guardrail still refuses a request while token quota remains, and the refused
  # request, which never reaches the model, spends no tokens.
  Scenario: A request guardrail is still enforced and a refused request spends no tokens
    When I create LLM provider from "resources/templates/llm-provider.yaml" with values:
      | apiVersion         | ${CTX:gatewaySpecVersion}  |
      | name               | ${CTX:providerName}        |
      | displayName        | ${CTX:providerDisplayName} |
      | version            | ${CTX:providerVersion}     |
      | template           | ${CTX:templateName}        |
      | spec.context       | ${CTX:providerContext}     |
      | spec.upstream.url  | http://testbench:3002      |
      | accessControl.mode | allow_all                  |
      | spec.policies      | [{"name":"regex-guardrail","version":"v1","paths":[{"path":"/chat/completions","methods":["POST"],"params":{"request":{"jsonPath":"","regex":"(tbrl-forbidden-topic)","invert":true}}}]},{"name":"token-based-ratelimit","version":"v1","paths":[{"path":"/chat/completions","methods":["POST"],"params":{"totalTokenLimits":[{"count":10,"duration":"1h"}]}}]}] |
    Then the response status code should be 201
    # A request that reports no usage waits for the configured rate limit without spending quota.
    And I send a "POST" request to "${CTX:providerContext}/chat/completions" until header "X-RateLimit-Limit" is not "0" with body:
      """
      {"usage":{"total_tokens":0}}
      """

    When I send a "POST" request to "${CTX:providerContext}/chat/completions" with body:
      """
      {"messages":[{"role":"user","content":"a permitted question"}],"usage":{"total_tokens":4}}
      """
    Then the response status code should be 200
    And the response header "X-RateLimit-Remaining" should be "6"

    # 6 tokens remain, yet the guardrail refuses the request before it reaches the model.
    When I send a "POST" request to "${CTX:providerContext}/chat/completions" with body:
      """
      {"messages":[{"role":"user","content":"tell me about tbrl-forbidden-topic"}],"usage":{"total_tokens":5}}
      """
    Then the response status code should be 422

    When I send a "POST" request to "${CTX:providerContext}/chat/completions" with body:
      """
      {"messages":[{"role":"user","content":"a permitted question"}],"usage":{"total_tokens":0}}
      """
    Then the response status code should be 200
    And the response header "X-RateLimit-Remaining" should be "6"

    When I delete the LLM provider "${CTX:providerName}"
    Then the response should be successful

  # TBR24: Authentication runs ahead of the token limit: a request without a valid API key is
  # refused, never reaches the model and spends no tokens, and once the quota is spent a request
  # without a valid key is still refused as unauthenticated rather than throttled.
  Scenario: API key authentication is still enforced and an unauthenticated request spends no tokens
    When I create LLM provider from "resources/templates/llm-provider.yaml" with values:
      | apiVersion         | ${CTX:gatewaySpecVersion}  |
      | name               | ${CTX:providerName}        |
      | displayName        | ${CTX:providerDisplayName} |
      | version            | ${CTX:providerVersion}     |
      | template           | ${CTX:templateName}        |
      | spec.context       | ${CTX:providerContext}     |
      | spec.upstream.url  | http://testbench:3002      |
      | accessControl.mode | allow_all                  |
      | spec.policies      | [{"name":"api-key-auth","version":"v1","paths":[{"path":"/chat/completions","methods":["POST"],"params":{"key":"API-Key","in":"header"}}]},{"name":"token-based-ratelimit","version":"v1","paths":[{"path":"/chat/completions","methods":["POST"],"params":{"totalTokenLimits":[{"count":10,"duration":"1h"}]}}]}] |
    Then the response status code should be 201
    And I send a "POST" request to "${CTX:providerContext}/chat/completions" until status 401 with body:
      """
      {"usage":{"total_tokens":0}}
      """

    # Requests without a key, and with a key the gateway never issued, report usage but are refused.
    When I send a "POST" request to "${CTX:providerContext}/chat/completions" with body:
      """
      {"usage":{"total_tokens":8}}
      """
    Then the response status code should be 401
    When I set header "API-Key" to "tbrl-not-an-issued-key-0000000000000000000000"
    And I send a "POST" request to "${CTX:providerContext}/chat/completions" with body:
      """
      {"usage":{"total_tokens":8}}
      """
    Then the response status code should be 401

    When I send a "POST" request to the "gateway-controller" service at "/llm-providers/${CTX:providerName}/api-keys" with body:
      """
      {"name":"tbrl-chain-key"}
      """
    Then the response status should be 201
    And I store the JSON response field "apiKey.apiKey" as "providerKey"
    And I set header "API-Key" to "${CTX:providerKey}"
    # The refused requests spent nothing: the whole quota of 10 is left.
    And I send a "POST" request to "${CTX:providerContext}/chat/completions" until status 200 with body:
      """
      {"usage":{"total_tokens":0}}
      """
    And the response header "X-RateLimit-Remaining" should be "10"

    When I send a "POST" request to "${CTX:providerContext}/chat/completions" with body:
      """
      {"usage":{"total_tokens":10}}
      """
    Then the response status code should be 200
    And the response header "X-RateLimit-Remaining" should be "0"
    When I send a "POST" request to "${CTX:providerContext}/chat/completions" until status 429 with body:
      """
      {"usage":{"total_tokens":0}}
      """
    Then the response status code should be 429

    # The quota is spent, yet a request without a valid key is refused by authentication first.
    When I set header "API-Key" to "tbrl-not-an-issued-key-0000000000000000000000"
    And I send a "POST" request to "${CTX:providerContext}/chat/completions" with body:
      """
      {"usage":{"total_tokens":0}}
      """
    Then the response status code should be 401

    When I delete the LLM provider "${CTX:providerName}"
    Then the response should be successful

  # TBR24: Model routing does not move traffic onto a fresh quota: the requests the router sends to
  # different models all spend the provider's one token counter, and once it is spent the next
  # request is throttled whichever model it would be routed to.
  Scenario: Requests routed to different models spend one shared token quota
    When I create LLM provider from "resources/templates/llm-provider.yaml" with values:
      | apiVersion         | ${CTX:gatewaySpecVersion}  |
      | name               | ${CTX:providerName}        |
      | displayName        | ${CTX:providerDisplayName} |
      | version            | ${CTX:providerVersion}     |
      | template           | ${CTX:templateName}        |
      | spec.context       | ${CTX:providerContext}     |
      | spec.upstream.url  | http://testbench:3002      |
      | accessControl.mode | allow_all                  |
      | spec.policies      | [{"name":"model-round-robin","version":"v1","paths":[{"path":"/chat/completions","methods":["POST"],"params":{"models":[{"model":"tbrl-model-a"},{"model":"tbrl-model-b"}],"requestModel":{"location":"payload","identifier":"$.model"}}}]},{"name":"token-based-ratelimit","version":"v1","paths":[{"path":"/chat/completions","methods":["POST"],"params":{"totalTokenLimits":[{"count":10,"duration":"1h"}]}}]}] |
    Then the response status code should be 201
    # A request that reports no usage waits for the configured rate limit without spending quota.
    And I send a "POST" request to "${CTX:providerContext}/chat/completions" until header "X-RateLimit-Limit" is not "0" with body:
      """
      {"model":"tbrl-client-model","usage":{"total_tokens":0}}
      """

    When I send a "POST" request to "${CTX:providerContext}/chat/completions" with body:
      """
      {"model":"tbrl-client-model","usage":{"total_tokens":4}}
      """
    Then the response status code should be 200
    And the JSON response field "json.model" should contain "tbrl-model-"
    And I store the JSON response field "json.model" as "firstModel"
    And the response header "X-RateLimit-Remaining" should be "6"

    When I send a "POST" request to "${CTX:providerContext}/chat/completions" with body:
      """
      {"model":"tbrl-client-model","usage":{"total_tokens":4}}
      """
    Then the response status code should be 200
    And the JSON response field "json.model" should contain "tbrl-model-"
    And the JSON response field "json.model" should not equal "${CTX:firstModel}"
    And the response header "X-RateLimit-Remaining" should be "2"

    # The router sent the two requests to different models, 4 tokens each. The 2 tokens left go to
    # the next request, and the one after it is throttled.
    When I send a "POST" request to "${CTX:providerContext}/chat/completions" with body:
      """
      {"model":"tbrl-client-model","usage":{"total_tokens":2}}
      """
    Then the response status code should be 200
    And the response header "X-RateLimit-Remaining" should be "0"
    When I send a "POST" request to "${CTX:providerContext}/chat/completions" until status 429 with body:
      """
      {"model":"tbrl-client-model","usage":{"total_tokens":0}}
      """
    Then the response status code should be 429
    And the response header "X-RateLimit-Quota" should be "total_tokens"

    When I delete the LLM provider "${CTX:providerName}"
    Then the response should be successful
