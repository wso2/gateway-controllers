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

# The gateway of this runner points the Redis TLS settings at a CA file that does not exist
# (overlays/redis-tls-misconfigured.toml) while failure_mode is open.
@token-based-ratelimit-redis-tls
Feature: Token-based rate limiting with a misconfigured Redis TLS setting
  As an API operator
  I want a broken Redis TLS configuration to stop the token limit from serving traffic
  So that a misconfiguration is never mistaken for a Redis outage and quietly left unthrottled

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"

  Scenario: A missing Redis CA file fails the limited resource instead of leaving it unthrottled
    Given I generate a unique resource name from "tbrl-redis-tls-template" and store it as "templateName"
    And I generate a unique value from "tbrl-redis-tls-template" and store it as "templateDisplayName"
    And I generate a unique resource name from "tbrl-redis-tls-provider" and store it as "providerName"
    And I generate a unique value from "tbrl-redis-tls-provider" and store it as "providerDisplayName"
    And I generate a unique API version from "tbrl-redis-tls" and store it as "providerVersion"
    And I generate a unique API context from "/tbrl-redis-tls" and store it as "providerContext"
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
      | spec.policies      | [{"name":"token-based-ratelimit","version":"v1","paths":[{"path":"/chat/completions","methods":["POST"],"params":{"totalTokenLimits":[{"count":10,"duration":"1h"}]}}]}] |
    Then the response status code should be 201
    # The provider's other resources have no token limit and serve traffic as usual.
    And I send a "POST" request to "${CTX:providerContext}/completions" until status 200 with body:
      """
      {"usage":{"total_tokens":1}}
      """

    # The limited resource fails instead of serving requests without a limit, and the client is
    # not told which file is missing.
    When I send a "POST" request to "${CTX:providerContext}/chat/completions" until status 500 with body:
      """
      {"usage":{"total_tokens":1}}
      """
    Then the response body should not contain "missing-ca.pem"
    When I send a "POST" request to "${CTX:providerContext}/chat/completions" with body:
      """
      {"usage":{"total_tokens":1}}
      """
    Then the response status code should be 500
    And the response body should not contain "missing-ca.pem"
    And the response header "X-RateLimit-Limit" should not exist
    And the "gateway-runtime" service logs should contain "missing-ca.pem"

    When I delete the LLM provider "${CTX:providerName}"
    Then the response should be successful
