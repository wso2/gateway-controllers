# --------------------------------------------------------------------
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
# --------------------------------------------------------------------

@subscription-tool-ratelimit-redis-closed
Feature: Subscription tool-call rate limit policy when its Redis store can't be reached (failureMode closed)
  As an operator of a gateway whose rate limits are kept in Redis
  I want a tool call rejected when its limiter can't be built and failureMode is closed
  So that a Redis outage doesn't lift the plan's limit

  # The gateway points the limiters at a Redis that does not exist (overlays/redis-unreachable-closed.toml).

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"

  Scenario: With failureMode closed, a tool call is rejected as JSON-RPC without rate-limit headers
    Given I generate a unique resource name from "sub-tool-closed" and store it as "mcpName"
    And I generate a unique value from "sub-tool-closed" and store it as "mcpDisplayName"
    And I generate a unique API version from "sub-tool-closed" and store it as "mcpVersion"
    And I generate a unique API context from "/sub-tool-closed" and store it as "mcpContext"
    And I generate a unique value from "sub-tool-closed-plan" and store it as "planName"
    And I generate a unique value from "sub-tool-closed-key" and store it as "subscriptionKey"
    When I send a "POST" request to the "gateway-controller" service at "/subscription-plans" with body:
      """
      {"planName":"${CTX:planName}","conditions":[{"type":"tool-call-count","params":{"limits":[{"count":100,"timeUnit":"HOUR"}],"onExceed":"reject"}}]}
      """
    Then the response status code should be 201
    And I store the JSON response field "id" as "planId"
    When I create MCP proxy from "resources/templates/mcp.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:mcpName} |
      | displayName            | ${CTX:mcpDisplayName} |
      | version                | ${CTX:mcpVersion} |
      | context                | ${CTX:mcpContext} |
      | specVersion            | 2025-06-18 |
      | spec.upstream.url      | http://testbench:3009${CTX:gatewayMCPUpstreamPath} |
      | spec.subscriptionPlans | ["${CTX:planName}"] |
      | spec.policies          | [{"name":"subscription-validation","version":"v2","params":{"subscriptionKeyHeader":"Subscription-Key"}},{"name":"subscription-tool-ratelimit","version":"v1","params":{}}] |
    Then the resource creation response should indicate successful deployment
    When I send a "POST" request to the "gateway-controller" service at "/subscriptions" with body:
      """
      {"apiId":"${CTX:mcpName}","subscriptionPlanId":"${CTX:planId}","subscriptionToken":"${CTX:subscriptionKey}"}
      """
    Then the response status code should be 201
    And I store the JSON response field "id" as "subscriptionId"
    When I clear all headers
    And I set header "Content-Type" to "application/json"
    And I set header "Accept" to "application/json, text/event-stream"
    And I set header "Subscription-Key" to "${CTX:subscriptionKey}"
    And I send a "POST" request to "${CTX:mcpContext}/mcp" until status 200 with body:
      """
      {"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"it","version":"1.0.0"}}}
      """
    When I send a "POST" request to "${CTX:mcpContext}/mcp" with body:
      """
      {"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"add","arguments":{"a":1,"b":2}}}
      """
    Then the response status code should be 429
    And the JSON response field "id" should be 7
    And the response body should contain "Subscription limit could not be checked"
    And the response header "x-ratelimit-limit" should not exist

    When I clear all headers
    And I send a "DELETE" request to the "gateway-controller" service at "/subscriptions/${CTX:subscriptionId}"
    And I delete the MCP proxy "${CTX:mcpName}"
    And I send a "DELETE" request to the "gateway-controller" service at "/subscription-plans/${CTX:planId}"
