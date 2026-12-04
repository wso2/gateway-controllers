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

@mcp-ratelimit-redis-open
Feature: mcp-ratelimit when its Redis backend cannot be reached and the failure mode is open
  As an API operator
  I want calls to go on when the rate-limit store is down, if I choose fail open
  So that a Redis outage does not take my MCP server offline

  # The gateway of this runner keeps the rate-limit counters in Redis (overlays/redis-unreachable-open.toml),
  # at the host name redis.invalid, which never resolves, with failure_mode open and 1 s timeouts. No
  # Redis component is started. The backend and the Redis settings are mcp-ratelimit's system
  # parameters, read only from the gateway's configuration.
  #
  # The scenario sends handshake-era requests and builds its upstream URL with
  # ${CTX:gatewayMCPUpstreamPath}, and the overlay uses no {{ env }} placeholder, so the file runs on
  # gateways 1.1.0, 1.2.0 and latest.
  #
  # A "# MRL #N" line above a scenario names the MRL sheet row it covers.

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"

  # MRL #38: with Redis unreachable and the failure mode open, the policy cannot check the limit and
  # lets every call through. The rule allows one add call per 1h, yet three calls reach the MCP
  # server and get its answer, with no X-RateLimit-Limit header, because no counter was read. The
  # runtime log records the failed check. The first calls take several seconds while the Redis
  # client retries its connection.
  Scenario: With Redis unreachable and the failure mode open, calls past the limit are allowed
    Given I generate a unique resource name from "mcp-rl-redis-open" and store it as "mcpName"
    And I generate a unique value from "mcp-rl-redis-open" and store it as "mcpDisplayName"
    And I generate a unique API version from "mcp-rl-redis-open" and store it as "mcpVersion"
    And I generate a unique API context from "/mcp-rl-redis-open" and store it as "mcpContext"
    When I create MCP proxy from "resources/templates/mcp.yaml" with values:
      | apiVersion        | ${CTX:gatewaySpecVersion} |
      | name              | ${CTX:mcpName}            |
      | displayName       | ${CTX:mcpDisplayName}     |
      | version           | ${CTX:mcpVersion}         |
      | context           | ${CTX:mcpContext}         |
      | specVersion       | 2025-06-18                |
      | spec.upstream.url | http://testbench:3009${CTX:gatewayMCPUpstreamPath} |
      | spec.policies     | [{"name":"mcp-ratelimit","version":"v1","params":{"tools":[{"name":"add","limits":[{"limit":1,"duration":"1h"}]}]}}] |
    Then the response should be successful
    And I send a "GET" request to "${CTX:mcpContext}/mcp" until status 405

    When I use the MCP Client to send "add" tools/call request to "${CTX:mcpContext}/mcp"
    Then the response should be successful
    And the JSON response field "result.content[0].text" should contain "The sum of 40 and 60 is 100."
    And the response header "X-RateLimit-Limit" should not exist
    When I use the MCP Client to send "add" tools/call request to "${CTX:mcpContext}/mcp"
    Then the response should be successful
    And the JSON response field "result.content[0].text" should contain "The sum of 40 and 60 is 100."
    And the response header "X-RateLimit-Limit" should not exist
    When I use the MCP Client to send "add" tools/call request to "${CTX:mcpContext}/mcp"
    Then the response should be successful
    And the JSON response field "result.content[0].text" should contain "The sum of 40 and 60 is 100."
    And the response header "X-RateLimit-Limit" should not exist
    And the "gateway-runtime" service logs should contain "Rate limit check failed (fail-open)"

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the MCP proxy "${CTX:mcpName}"
    Then the response should be successful
