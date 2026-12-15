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
@token-based-ratelimit-scope
Feature: Scope of token-based rate limits across resources, providers and proxies
  As an API developer
  I want a token limit to apply to exactly the traffic of the level it is attached at
  So that resources, providers and proxies share or keep their token quotas as configured

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"
    And I generate a unique resource name from "tbrl-scope-template" and store it as "templateName"
    And I generate a unique value from "tbrl-scope-template" and store it as "templateDisplayName"
    And I generate a unique resource name from "tbrl-scope-provider" and store it as "providerName"
    And I generate a unique value from "tbrl-scope-provider" and store it as "providerDisplayName"
    And I generate a unique API version from "tbrl-scope" and store it as "providerVersion"
    And I generate a unique API context from "/tbrl-scope" and store it as "providerContext"
    When I create LLM provider template from "resources/templates/llm-provider-template.yaml" with values:
      | apiVersion       | ${CTX:gatewaySpecVersion}                                       |
      | name             | ${CTX:templateName}                                             |
      | displayName      | ${CTX:templateDisplayName}                                      |
      | spec.totalTokens | {"location":"payload","identifier":"$.json.usage.total_tokens"} |
    Then the response status code should be 201

  # TBR19: A limit attached to each resource gives each its own quota: spending one leaves the other
  # untouched.
  Scenario: Limits attached per resource keep an independent quota for each resource
    When I create LLM provider from "resources/templates/llm-provider.yaml" with values:
      | apiVersion         | ${CTX:gatewaySpecVersion}  |
      | name               | ${CTX:providerName}        |
      | displayName        | ${CTX:providerDisplayName} |
      | version            | ${CTX:providerVersion}     |
      | template           | ${CTX:templateName}        |
      | spec.context       | ${CTX:providerContext}     |
      | spec.upstream.url  | http://testbench:3002      |
      | accessControl.mode | allow_all                  |
      | spec.policies      | [{"name":"token-based-ratelimit","version":"v1","paths":[{"path":"/chat/completions","methods":["POST"],"params":{"totalTokenLimits":[{"count":5,"duration":"1h"}]}},{"path":"/completions","methods":["POST"],"params":{"totalTokenLimits":[{"count":8,"duration":"1h"}]}}]}] |
    Then the response status code should be 201
    # A request that reports no usage waits for the configured rate limit without spending quota.
    And I send a "POST" request to "${CTX:providerContext}/chat/completions" until header "X-RateLimit-Limit" is "5" with body:
      """
      {"usage":{"total_tokens":0}}
      """
    And I send a "POST" request to "${CTX:providerContext}/completions" until header "X-RateLimit-Limit" is "8" with body:
      """
      {"usage":{"total_tokens":0}}
      """

    When I send a "POST" request to "${CTX:providerContext}/chat/completions" with body:
      """
      {"usage":{"total_tokens":5}}
      """
    Then the response status code should be 200
    And the response header "X-RateLimit-Remaining" should be "0"
    When I send a "POST" request to "${CTX:providerContext}/chat/completions" until status 429 with body:
      """
      {"usage":{"total_tokens":0}}
      """
    Then the response status code should be 429

    # The other resource still has its whole quota.
    When I send a "POST" request to "${CTX:providerContext}/completions" with body:
      """
      {"usage":{"total_tokens":3}}
      """
    Then the response status code should be 200
    And the response header "X-RateLimit-Limit" should be "8"
    And the response header "X-RateLimit-Remaining" should be "5"

    When I delete the LLM provider "${CTX:providerName}"
    Then the response should be successful

  # TBR20: A provider-wide limit and a per-resource limit are both enforced: the resource limit
  # stops its resource first, and the provider-wide limit caps every resource together.
  Scenario: A provider-wide limit and a per-resource limit are both enforced
    # globalPolicies, which attaches the limit to the whole provider or proxy, exists from gateway 1.2.0.
    Given the gateway version satisfies ">=1.2.0"
    When I create LLM provider from "resources/templates/llm-provider.yaml" with values:
      | apiVersion          | ${CTX:gatewaySpecVersion}  |
      | name                | ${CTX:providerName}        |
      | displayName         | ${CTX:providerDisplayName} |
      | version             | ${CTX:providerVersion}     |
      | template            | ${CTX:templateName}        |
      | spec.context        | ${CTX:providerContext}     |
      | spec.upstream.url   | http://testbench:3002      |
      | accessControl.mode  | allow_all                  |
      | spec.globalPolicies    | [{"name":"token-based-ratelimit","version":"v1","params":{"totalTokenLimits":[{"count":20,"duration":"1h"}]}}] |
      | spec.operationPolicies | [{"name":"token-based-ratelimit","version":"v1","paths":[{"path":"/chat/completions","methods":["POST"],"params":{"totalTokenLimits":[{"count":5,"duration":"1h"}]}}]}] |
    Then the response status code should be 201
    # A request that reports no usage waits for the configured rate limit without spending quota.
    And I send a "POST" request to "${CTX:providerContext}/completions" until header "X-RateLimit-Limit" is "20" with body:
      """
      {"usage":{"total_tokens":0}}
      """
    # Both limits apply here and both set the rate limit headers, so wait for any limit.
    And I send a "POST" request to "${CTX:providerContext}/chat/completions" until header "X-RateLimit-Limit" is not "0" with body:
      """
      {"usage":{"total_tokens":0}}
      """

    # 12 tokens on a resource with no limit of its own: only the provider-wide counter moves.
    When I send a "POST" request to "${CTX:providerContext}/completions" with body:
      """
      {"usage":{"total_tokens":12}}
      """
    Then the response status code should be 200
    And the response header "X-RateLimit-Remaining" should be "8"

    # 5 tokens spend the resource limit of 5, and leave 3 of the provider-wide 20.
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

    # The other resource still passes until the provider-wide limit is spent too.
    When I send a "POST" request to "${CTX:providerContext}/completions" with body:
      """
      {"usage":{"total_tokens":3}}
      """
    Then the response status code should be 200
    When I send a "POST" request to "${CTX:providerContext}/completions" until status 429 with body:
      """
      {"usage":{"total_tokens":0}}
      """
    Then the response header "X-RateLimit-Limit" should be "20"

    When I delete the LLM provider "${CTX:providerName}"
    Then the response should be successful

  # TBR21: A limit attached to the provider counts the traffic of every proxy that uses it in one
  # provider-wide quota.
  Scenario: A provider-wide limit is shared by every proxy that uses the provider
    # globalPolicies, which attaches the limit to the whole provider or proxy, exists from gateway 1.2.0.
    Given the gateway version satisfies ">=1.2.0"
    Given I generate a unique resource name from "tbrl-scope-proxy-a" and store it as "proxyAName"
    And I generate a unique value from "tbrl-scope-proxy-a" and store it as "proxyADisplayName"
    And I generate a unique API version from "tbrl-scope-proxy-a" and store it as "proxyAVersion"
    And I generate a unique API context from "/tbrl-scope-proxy-a" and store it as "proxyAContext"
    And I generate a unique resource name from "tbrl-scope-proxy-b" and store it as "proxyBName"
    And I generate a unique value from "tbrl-scope-proxy-b" and store it as "proxyBDisplayName"
    And I generate a unique API version from "tbrl-scope-proxy-b" and store it as "proxyBVersion"
    And I generate a unique API context from "/tbrl-scope-proxy-b" and store it as "proxyBContext"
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
    When I create LLM proxy from "resources/templates/llm-proxy.yaml" with values:
      | apiVersion  | ${CTX:gatewaySpecVersion} |
      | name        | ${CTX:proxyAName}         |
      | displayName | ${CTX:proxyADisplayName}  |
      | version     | ${CTX:proxyAVersion}      |
      | context     | ${CTX:proxyAContext}      |
      | provider.id | ${CTX:providerName}       |
    Then the response status code should be 201
    When I create LLM proxy from "resources/templates/llm-proxy.yaml" with values:
      | apiVersion  | ${CTX:gatewaySpecVersion} |
      | name        | ${CTX:proxyBName}         |
      | displayName | ${CTX:proxyBDisplayName}  |
      | version     | ${CTX:proxyBVersion}      |
      | context     | ${CTX:proxyBContext}      |
      | provider.id | ${CTX:providerName}       |
    Then the response status code should be 201
    # A request that reports no usage waits for the configured rate limit without spending quota.
    And I send a "POST" request to "${CTX:proxyAContext}/chat/completions" until header "X-RateLimit-Limit" is "10" with body:
      """
      {"usage":{"total_tokens":0}}
      """
    And I send a "POST" request to "${CTX:proxyBContext}/chat/completions" until header "X-RateLimit-Limit" is "10" with body:
      """
      {"usage":{"total_tokens":0}}
      """

    When I send a "POST" request to "${CTX:proxyAContext}/chat/completions" with body:
      """
      {"usage":{"total_tokens":4}}
      """
    Then the response status code should be 200
    And the response header "X-RateLimit-Remaining" should be "6"

    When I send a "POST" request to "${CTX:proxyBContext}/chat/completions" with body:
      """
      {"usage":{"total_tokens":4}}
      """
    Then the response status code should be 200
    And the response header "X-RateLimit-Remaining" should be "2"

    When I send a "POST" request to "${CTX:proxyAContext}/chat/completions" with body:
      """
      {"usage":{"total_tokens":2}}
      """
    Then the response status code should be 200
    And the response header "X-RateLimit-Remaining" should be "0"

    # Proxy B spent none of the last tokens, yet the shared quota refuses it.
    When I send a "POST" request to "${CTX:proxyBContext}/chat/completions" until status 429 with body:
      """
      {"usage":{"total_tokens":0}}
      """
    Then the response status code should be 429

    When I delete the LLM proxy "${CTX:proxyAName}"
    Then the response should be successful
    When I delete the LLM proxy "${CTX:proxyBName}"
    Then the response should be successful
    When I delete the LLM provider "${CTX:providerName}"
    Then the response should be successful

  # TBR22: A limit attached to one proxy only counts that proxy's traffic; another proxy of the same
  # provider is neither counted nor throttled.
  Scenario: A limit attached to one proxy leaves the other proxies of the provider unaffected
    # globalPolicies, which attaches the limit to the whole provider or proxy, exists from gateway 1.2.0.
    Given the gateway version satisfies ">=1.2.0"
    Given I generate a unique resource name from "tbrl-scope-limited" and store it as "limitedProxyName"
    And I generate a unique value from "tbrl-scope-limited" and store it as "limitedProxyDisplayName"
    And I generate a unique API version from "tbrl-scope-limited" and store it as "limitedProxyVersion"
    And I generate a unique API context from "/tbrl-scope-limited" and store it as "limitedProxyContext"
    And I generate a unique resource name from "tbrl-scope-open" and store it as "openProxyName"
    And I generate a unique value from "tbrl-scope-open" and store it as "openProxyDisplayName"
    And I generate a unique API version from "tbrl-scope-open" and store it as "openProxyVersion"
    And I generate a unique API context from "/tbrl-scope-open" and store it as "openProxyContext"
    When I create LLM provider from "resources/templates/llm-provider.yaml" with values:
      | apiVersion         | ${CTX:gatewaySpecVersion}  |
      | name               | ${CTX:providerName}        |
      | displayName        | ${CTX:providerDisplayName} |
      | version            | ${CTX:providerVersion}     |
      | template           | ${CTX:templateName}        |
      | spec.context       | ${CTX:providerContext}     |
      | spec.upstream.url  | http://testbench:3002      |
      | accessControl.mode | allow_all                  |
    Then the response status code should be 201
    When I create LLM proxy from "resources/templates/llm-proxy.yaml" with values:
      | apiVersion          | ${CTX:gatewaySpecVersion}      |
      | name                | ${CTX:limitedProxyName}        |
      | displayName         | ${CTX:limitedProxyDisplayName} |
      | version             | ${CTX:limitedProxyVersion}     |
      | context             | ${CTX:limitedProxyContext}     |
      | provider.id         | ${CTX:providerName}            |
      | spec.globalPolicies | [{"name":"token-based-ratelimit","version":"v1","params":{"totalTokenLimits":[{"count":5,"duration":"1h"}]}}] |
    Then the response status code should be 201
    When I create LLM proxy from "resources/templates/llm-proxy.yaml" with values:
      | apiVersion  | ${CTX:gatewaySpecVersion}   |
      | name        | ${CTX:openProxyName}        |
      | displayName | ${CTX:openProxyDisplayName} |
      | version     | ${CTX:openProxyVersion}     |
      | context     | ${CTX:openProxyContext}     |
      | provider.id | ${CTX:providerName}         |
    Then the response status code should be 201
    # A request that reports no usage waits for the configured rate limit without spending quota.
    And I send a "POST" request to "${CTX:limitedProxyContext}/chat/completions" until header "X-RateLimit-Limit" is "5" with body:
      """
      {"usage":{"total_tokens":0}}
      """
    And I send a "POST" request to "${CTX:openProxyContext}/chat/completions" until status 200 with body:
      """
      {"usage":{"total_tokens":0}}
      """

    When I send a "POST" request to "${CTX:limitedProxyContext}/chat/completions" with body:
      """
      {"usage":{"total_tokens":5}}
      """
    Then the response status code should be 200
    And the response header "X-RateLimit-Remaining" should be "0"
    When I send a "POST" request to "${CTX:limitedProxyContext}/chat/completions" until status 429 with body:
      """
      {"usage":{"total_tokens":0}}
      """
    Then the response status code should be 429

    # The other proxy and the provider itself carry no limit and are not throttled.
    When I send a "POST" request to "${CTX:openProxyContext}/chat/completions" with body:
      """
      {"usage":{"total_tokens":50}}
      """
    Then the response status code should be 200
    And the response header "X-RateLimit-Limit" should not exist
    When I send a "POST" request to "${CTX:providerContext}/chat/completions" with body:
      """
      {"usage":{"total_tokens":50}}
      """
    Then the response status code should be 200
    And the response header "X-RateLimit-Limit" should not exist

    When I delete the LLM proxy "${CTX:limitedProxyName}"
    Then the response should be successful
    When I delete the LLM proxy "${CTX:openProxyName}"
    Then the response should be successful
    When I delete the LLM provider "${CTX:providerName}"
    Then the response should be successful

  # The policy limits LLM traffic only. Attached to a plain REST API, whose traffic carries no LLM
  # provider, it steps aside: every request passes, whatever usage its response reports, and no rate
  # limit headers are added.
  Scenario: A limit attached to a REST API that is not an LLM provider leaves its traffic untouched
    Given I generate a unique value from "tbrl-scope-rest" and store it as "apiName"
    And I generate a unique API version from "tbrl-scope-rest" and store it as "apiVersion"
    And I generate a unique API context from "/tbrl-scope-rest" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3002      |
      | spec.operations        | [{"method":"POST","path":"/chat/completions","policies":[{"name":"token-based-ratelimit","version":"v1","params":{"totalTokenLimits":[{"count":5,"duration":"1h"}]}}]},{"method":"GET","path":"/health"}] |
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    # Each response reports 10 tokens, twice the limit, yet no request is throttled.
    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat/completions" with body:
      """
      {"usage":{"total_tokens":10}}
      """
    Then the response status code should be 200
    And the response header "X-RateLimit-Limit" should not exist
    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat/completions" with body:
      """
      {"usage":{"total_tokens":10}}
      """
    Then the response status code should be 200
    And the response header "X-RateLimit-Limit" should not exist
    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat/completions" with body:
      """
      {"usage":{"total_tokens":10}}
      """
    Then the response status code should be 200
    And the response header "X-RateLimit-Limit" should not exist

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
