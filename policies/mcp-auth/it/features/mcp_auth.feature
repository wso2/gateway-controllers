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

@mcp-auth-policy
Feature: MCP proxies protected by mcp-auth
  As an API developer
  I want mcp-auth to decide which MCP calls need a token
  So that an operator can open selected capabilities without opening the whole proxy

  # The scenarios here send handshake-era requests, which mirror nothing into headers, and every
  # MCP proxy builds its upstream URL with ${CTX:gatewayMCPUpstreamPath}, so the file runs on
  # gateways 1.1.0, 1.2.0 and latest. The 2026-07-28 scenarios and the protected-resource route
  # scenario are in mcp_auth_latest_gateway.feature, and the set-headers scenarios, which need
  # gateway 1.2.0 or newer, are in mcp_auth_set_headers.feature.

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"

  Scenario: An MCP proxy with mcp-auth rejects an unauthenticated request
    Given I generate a unique resource name from "mcp-auth" and store it as "mcpName"
    And I generate a unique value from "mcp-auth" and store it as "mcpDisplayName"
    And I generate a unique API version from "mcp-auth" and store it as "mcpVersion"
    And I generate a unique API context from "/mcp-auth" and store it as "mcpContext"
    When I create MCP proxy from "resources/templates/mcp.yaml" with values:
      | apiVersion        | ${CTX:gatewaySpecVersion} |
      | name              | ${CTX:mcpName}                    |
      | displayName       | ${CTX:mcpDisplayName}             |
      | version           | ${CTX:mcpVersion}                 |
      | context           | ${CTX:mcpContext}                 |
      | specVersion       | 2025-06-18                         |
      | spec.upstream.url | http://testbench:3009${CTX:gatewayMCPUpstreamPath}          |
      | spec.policies     | [{"name":"mcp-auth","version":"v1","params":{"issuers":["mock-jwks"]}}] |
    Then the response should be successful
    And the JSON response field "status.state" should be "deployed"

    And I set header "Content-Type" to "application/json"
    And I set header "Accept" to "application/json, text/event-stream"
    And I send a "POST" request to "${CTX:mcpContext}/mcp" until status 401 with body:
      """
      {"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"warmup","version":"1.0.0"}}}
      """
    And the response header "WWW-Authenticate" should contain "${CTX:mcpContext}/.well-known/oauth-protected-resource"

    When I send a "GET" request to "${CTX:mcpContext}/.well-known/oauth-protected-resource"
    Then the response should be successful
    And the response should be valid JSON
    And the JSON response field "authorization_servers[0]" should be "http://testbench:3001/token"

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the MCP proxy "${CTX:mcpName}"
    Then the response should be successful

  Scenario: An MCP proxy with mcp-auth accepts a valid token
    Given I generate a unique resource name from "mcp-auth-valid" and store it as "mcpName"
    And I generate a unique value from "mcp-auth-valid" and store it as "mcpDisplayName"
    And I generate a unique API version from "mcp-auth-valid" and store it as "mcpVersion"
    And I generate a unique API context from "/mcp-auth-valid" and store it as "mcpContext"
    When I create MCP proxy from "resources/templates/mcp.yaml" with values:
      | apiVersion        | ${CTX:gatewaySpecVersion} |
      | name              | ${CTX:mcpName}                    |
      | displayName       | ${CTX:mcpDisplayName}             |
      | version           | ${CTX:mcpVersion}                 |
      | context           | ${CTX:mcpContext}                 |
      | specVersion       | 2025-06-18                         |
      | spec.upstream.url | http://testbench:3009${CTX:gatewayMCPUpstreamPath}          |
      | spec.policies     | [{"name":"mcp-auth","version":"v1","params":{"issuers":["mock-jwks"]}}] |
    Then the response should be successful

    And I set header "Content-Type" to "application/json"
    And I set header "Accept" to "application/json, text/event-stream"
    And I send a "POST" request to "${CTX:mcpContext}/mcp" until status 401 with body:
      """
      {"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"warmup","version":"1.0.0"}}}
      """
    # The 401 is answered before the upstream, so also wait until the upstream is warm; this
    # reads only the router's state and sends nothing to the backend.
    And I wait until the router can forward "${CTX:mcpContext}/mcp" to its upstream

    When I get a JWT token from the mock JWKS server with issuer "http://testbench:3001/token" and store it as "token"
    And I set header "Authorization" to "Bearer ${CTX:token}"
    And I use the MCP Client to send an initialize request to "${CTX:mcpContext}/mcp"
    Then the response should be successful

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the MCP proxy "${CTX:mcpName}"
    Then the response should be successful

  Scenario: mcp-auth restricting only tools leaves the handshake unauthenticated
    Given I generate a unique resource name from "mcp-auth-tools-only" and store it as "mcpName"
    And I generate a unique value from "mcp-auth-tools-only" and store it as "mcpDisplayName"
    And I generate a unique API version from "mcp-auth-tools-only" and store it as "mcpVersion"
    And I generate a unique API context from "/mcp-auth-tools-only" and store it as "mcpContext"
    When I create MCP proxy from "resources/templates/mcp.yaml" with values:
      | apiVersion        | ${CTX:gatewaySpecVersion} |
      | name              | ${CTX:mcpName}                    |
      | displayName       | ${CTX:mcpDisplayName}             |
      | version           | ${CTX:mcpVersion}                 |
      | context           | ${CTX:mcpContext}                 |
      | specVersion       | 2025-06-18                         |
      | spec.upstream.url | http://testbench:3009${CTX:gatewayMCPUpstreamPath}          |
      | spec.policies     | [{"name":"mcp-auth","version":"v1","params":{"issuers":["mock-jwks"],"methods":{"enabled":false}}}] |
    Then the response should be successful

    And I set header "Content-Type" to "application/json"
    And I set header "Accept" to "application/json, text/event-stream"
    And I send a "POST" request to "${CTX:mcpContext}/mcp" until status 200 with body:
      """
      {"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"warmup","version":"1.0.0"}}}
      """

    When I use the MCP Client to send "add" tools/call request to "${CTX:mcpContext}/mcp"
    Then the response status code should be 401
    And the response header "WWW-Authenticate" should contain "${CTX:mcpContext}/.well-known/oauth-protected-resource"

    When I get a JWT token from the mock JWKS server with issuer "http://testbench:3001/token" and store it as "token"
    And I set header "Authorization" to "Bearer ${CTX:token}"
    And I use the MCP Client to send "add" tools/call request to "${CTX:mcpContext}/mcp"
    Then the response should be successful

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the MCP proxy "${CTX:mcpName}"
    Then the response should be successful

  @gateway-v1.2
  Scenario: mcp-auth accepts token-forwarding parameters and preserves the auth flow
    Given I generate a unique resource name from "mcp-auth-forward" and store it as "mcpName"
    And I generate a unique value from "mcp-auth-forward" and store it as "mcpDisplayName"
    And I generate a unique API version from "mcp-auth-forward" and store it as "mcpVersion"
    And I generate a unique API context from "/mcp-auth-forward" and store it as "mcpContext"
    When I create MCP proxy from "resources/templates/mcp.yaml" with values:
      | apiVersion        | ${CTX:gatewaySpecVersion} |
      | name              | ${CTX:mcpName}                    |
      | displayName       | ${CTX:mcpDisplayName}             |
      | version           | ${CTX:mcpVersion}                 |
      | context           | ${CTX:mcpContext}                 |
      | specVersion       | 2025-06-18                         |
      | spec.upstream.url | http://testbench:3009${CTX:gatewayMCPUpstreamPath}          |
      | spec.policies     | [{"name":"mcp-auth","version":"v1","params":{"issuers":["mock-jwks"],"forwardToken":true,"forwardedTokenHeader":"x-forwarded-authorization","forwardTokenStripScheme":true,"userIdClaim":"email"}}] |
    Then the response should be successful

    And I set header "Content-Type" to "application/json"
    And I set header "Accept" to "application/json, text/event-stream"
    And I send a "POST" request to "${CTX:mcpContext}/mcp" until status 401 with body:
      """
      {"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"warmup","version":"1.0.0"}}}
      """
    # The 401 is answered before the upstream, so also wait until the upstream is warm; this
    # reads only the router's state and sends nothing to the backend.
    And I wait until the router can forward "${CTX:mcpContext}/mcp" to its upstream

    When I get a JWT token from the mock JWKS server with issuer "http://testbench:3001/token" and claims "email=alice@example.com" and store it as "token"
    And I set header "Authorization" to "Bearer ${CTX:token}"
    And I use the MCP Client to send an initialize request to "${CTX:mcpContext}/mcp"
    Then the response should be successful
    And I use the MCP Client to send "add" tools/call request to "${CTX:mcpContext}/mcp"
    Then the response should be successful

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the MCP proxy "${CTX:mcpName}"
    Then the response should be successful
