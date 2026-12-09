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

@mcp-ratelimit-headers-off
Feature: mcp-ratelimit with the rate-limit headers switched off in the gateway's configuration
  As an API operator
  I want to switch the rate-limit headers off for the whole gateway
  So that responses do not reveal limits, counters or retry times

  # The gateway of this runner has every rate-limit header switched off (overlays/headers-off.toml).
  # The settings are mcp-ratelimit's system parameters headers.includeXRateLimit,
  # headers.includeIETF and headers.includeRetryAfter. They are read only from the gateway's
  # configuration: the controller refuses an API whose mcp-ratelimit params carry a "headers" key.
  #
  # The scenario sends handshake-era requests and builds its upstream URL with
  # ${CTX:gatewayMCPUpstreamPath}, so the file runs on gateways 1.1.0, 1.2.0 and latest.
  #
  # A "# MRL #N" line above a scenario names the MRL sheet row it covers.

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"

  # MRL #36: with the headers switched off, neither an allowed call nor the rejection carries
  # X-RateLimit-Limit, X-RateLimit-Remaining, X-RateLimit-Reset, RateLimit or RateLimit-Policy, and
  # the rejection carries no Retry-After. The rule allows two add calls per 1h, so the third is
  # rejected. X-RateLimit-Quota, which names the counter that rejected the call, is not one of the
  # headers these settings control, and the rejection keeps it.
  Scenario: With the rate-limit headers switched off, neither allowed calls nor the rejection carry them
    Given I generate a unique resource name from "mcp-rl-headers-off" and store it as "mcpName"
    And I generate a unique value from "mcp-rl-headers-off" and store it as "mcpDisplayName"
    And I generate a unique API version from "mcp-rl-headers-off" and store it as "mcpVersion"
    And I generate a unique API context from "/mcp-rl-headers-off" and store it as "mcpContext"
    When I create MCP proxy from "resources/templates/mcp.yaml" with values:
      | apiVersion        | ${CTX:gatewaySpecVersion} |
      | name              | ${CTX:mcpName}            |
      | displayName       | ${CTX:mcpDisplayName}     |
      | version           | ${CTX:mcpVersion}         |
      | context           | ${CTX:mcpContext}         |
      | specVersion       | 2025-06-18                |
      | spec.upstream.url | http://testbench:3009${CTX:gatewayMCPUpstreamPath} |
      | spec.policies     | [{"name":"mcp-ratelimit","version":"v1","params":{"tools":[{"name":"add","limits":[{"limit":2,"duration":"1h"}]}]}}] |
    Then the response should be successful
    And I send a "GET" request to "${CTX:mcpContext}/mcp" until status 405

    When I use the MCP Client to send "add" tools/call request to "${CTX:mcpContext}/mcp"
    Then the response should be successful
    And the JSON response field "result.content[0].text" should contain "The sum of 40 and 60 is 100."
    And the response header "X-RateLimit-Limit" should not exist
    And the response header "X-RateLimit-Remaining" should not exist
    And the response header "X-RateLimit-Reset" should not exist
    And the response header "RateLimit" should not exist
    And the response header "RateLimit-Policy" should not exist

    When I use the MCP Client to send "add" tools/call request to "${CTX:mcpContext}/mcp"
    Then the response should be successful

    When I use the MCP Client to send "add" tools/call request to "${CTX:mcpContext}/mcp"
    Then the response status code should be 429
    And the JSON response field "error.code" should be "-32000"
    And the response header "x-envoy-upstream-service-time" should not exist
    And the response header "X-RateLimit-Limit" should not exist
    And the response header "X-RateLimit-Remaining" should not exist
    And the response header "X-RateLimit-Reset" should not exist
    And the response header "RateLimit" should not exist
    And the response header "RateLimit-Policy" should not exist
    And the response header "Retry-After" should not exist
    And the response header "X-RateLimit-Quota" should be "mcp-tools-0-add"

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the MCP proxy "${CTX:mcpName}"
    Then the response should be successful
