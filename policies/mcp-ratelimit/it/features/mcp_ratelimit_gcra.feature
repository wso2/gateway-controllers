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

@mcp-ratelimit-gcra
Feature: mcp-ratelimit with the GCRA algorithm
  As an API operator
  I want mcp-ratelimit to spread the allowed calls through the window
  So that a client that has used its quota gets calls back one at a time, not all at once

  # The gateway of this runner uses the gcra algorithm on the in-memory backend (overlays/gcra.toml).
  # The algorithm is mcp-ratelimit's system parameter "algorithm", read only from the gateway's
  # configuration. The same limit on the default algorithm, the fixed window, is tested in
  # mcp_ratelimit.feature ("A fixed window gives the whole quota back at the start of the next window").
  #
  # The scenario sends handshake-era requests and builds its upstream URL with
  # ${CTX:gatewayMCPUpstreamPath}, so the file runs on gateways 1.1.0, 1.2.0 and latest.
  #
  # A "# MRL #N" line above a scenario names the MRL sheet row it covers.

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"

  # MRL #37: the limit is 3 add calls per 15s. GCRA lets the first three calls through at once and
  # rejects the fourth, as the fixed window does. After that it gives one call back every 5 seconds
  # (15s divided by 3), not the whole quota: the next allowed call shows X-RateLimit-Remaining 0, and
  # the call right after it is rejected again. A rejected call does not use up any quota, so polling
  # until a call is allowed does not delay it. The fourth call would be allowed only if it were sent
  # 5 seconds or more after the first one, which would take calls of about 1.7 seconds each.
  Scenario: After the limit, GCRA gives calls back one at a time
    Given I generate a unique resource name from "mcp-rl-gcra" and store it as "mcpName"
    And I generate a unique value from "mcp-rl-gcra" and store it as "mcpDisplayName"
    And I generate a unique API version from "mcp-rl-gcra" and store it as "mcpVersion"
    And I generate a unique API context from "/mcp-rl-gcra" and store it as "mcpContext"
    When I create MCP proxy from "resources/templates/mcp.yaml" with values:
      | apiVersion        | ${CTX:gatewaySpecVersion} |
      | name              | ${CTX:mcpName}            |
      | displayName       | ${CTX:mcpDisplayName}     |
      | version           | ${CTX:mcpVersion}         |
      | context           | ${CTX:mcpContext}         |
      | specVersion       | 2025-06-18                |
      | spec.upstream.url | http://testbench:3009${CTX:gatewayMCPUpstreamPath} |
      | spec.policies     | [{"name":"mcp-ratelimit","version":"v1","params":{"tools":[{"name":"add","limits":[{"limit":3,"duration":"15s"}]}]}}] |
    Then the response should be successful
    And I send a "GET" request to "${CTX:mcpContext}/mcp" until status 405

    When I use the MCP Client to send "add" tools/call request to "${CTX:mcpContext}/mcp"
    Then the response should be successful
    And the response header "X-RateLimit-Remaining" should be "2"
    When I use the MCP Client to send "add" tools/call request to "${CTX:mcpContext}/mcp"
    Then the response should be successful
    And the response header "X-RateLimit-Remaining" should be "1"
    When I use the MCP Client to send "add" tools/call request to "${CTX:mcpContext}/mcp"
    Then the response should be successful
    And the response header "X-RateLimit-Remaining" should be "0"
    When I use the MCP Client to send "add" tools/call request to "${CTX:mcpContext}/mcp"
    Then the response status code should be 429

    When I set header "Content-Type" to "application/json"
    And I set header "Accept" to "application/json, text/event-stream"
    And I send a "POST" request to "${CTX:mcpContext}/mcp" until status 200 with body:
      """
      {"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"add","arguments":{"a":40,"b":60}}}
      """
    Then the response header "X-RateLimit-Remaining" should be "0"
    When I use the MCP Client to send "add" tools/call request to "${CTX:mcpContext}/mcp"
    Then the response status code should be 429

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the MCP proxy "${CTX:mcpName}"
    Then the response should be successful
