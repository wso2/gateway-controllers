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

# Restarts the gateway runtime, so it runs in a block of its own. The gateway uses the default
# in-memory rate limit backend, whose counters live in the runtime process.
@token-based-ratelimit-restart
Feature: Token-based rate limiting across a gateway runtime restart
  As an API developer
  I want a token limit to keep being enforced after the gateway runtime restarts
  So that a restart leaves enforcement consistent with where the counters are kept

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"

  # TBR26: After a runtime restart the limit is enforced again. The in-memory counters start from
  # zero in the new process, and the limit refuses requests once that count passes it.
  Scenario: The token limit is enforced again after the gateway runtime restarts
    Given I generate a unique resource name from "tbrl-restart-template" and store it as "templateName"
    And I generate a unique value from "tbrl-restart-template" and store it as "templateDisplayName"
    And I generate a unique resource name from "tbrl-restart-provider" and store it as "providerName"
    And I generate a unique value from "tbrl-restart-provider" and store it as "providerDisplayName"
    And I generate a unique API version from "tbrl-restart" and store it as "providerVersion"
    And I generate a unique API context from "/tbrl-restart" and store it as "providerContext"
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
      | spec.policies      | [{"name":"token-based-ratelimit","version":"v1","paths":[{"path":"/chat/completions","methods":["POST"],"params":{"totalTokenLimits":[{"count":5,"duration":"1h"}]}}]}] |
    Then the response status code should be 201
    # A request that reports no usage waits for the configured rate limit without spending quota.
    And I send a "POST" request to "${CTX:providerContext}/chat/completions" until header "X-RateLimit-Limit" is "5" with body:
      """
      {"usage":{"total_tokens":0}}
      """

    When I send a "POST" request to "${CTX:providerContext}/chat/completions" with body:
      """
      {"usage":{"total_tokens":5}}
      """
    Then the response status code should be 200
    When I send a "POST" request to "${CTX:providerContext}/chat/completions" until status 429 with body:
      """
      {"usage":{"total_tokens":0}}
      """
    Then the response status code should be 429

    When I restart the "gateway-runtime" service
    And I send a "POST" request to "${CTX:providerContext}/chat/completions" until header "X-RateLimit-Limit" is "5" with body:
      """
      {"usage":{"total_tokens":0}}
      """
    Then the response status code should be 200
    And the response header "X-RateLimit-Remaining" should be "5"

    When I send a "POST" request to "${CTX:providerContext}/chat/completions" with body:
      """
      {"usage":{"total_tokens":3}}
      """
    Then the response status code should be 200
    And the response header "X-RateLimit-Remaining" should be "2"
    When I send a "POST" request to "${CTX:providerContext}/chat/completions" with body:
      """
      {"usage":{"total_tokens":2}}
      """
    Then the response status code should be 200
    When I send a "POST" request to "${CTX:providerContext}/chat/completions" until status 429 with body:
      """
      {"usage":{"total_tokens":0}}
      """
    Then the response status code should be 429
    And the response header "X-RateLimit-Quota" should be "total_tokens"

    When I delete the LLM provider "${CTX:providerName}"
    Then the response should be successful
