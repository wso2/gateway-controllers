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

@mcp-auth-set-headers
Feature: mcp-auth with set-headers overwriting Authorization (gateway 1.2.0 and newer)
  As an API developer
  I want mcp-auth to authenticate the client's own token when a peer policy rewrites Authorization
  So that set-headers and mcp-auth can be attached to one MCP proxy

  # These scenarios belong here rather than with set-headers: what they assert is that mcp-auth
  # still reads the client's own Authorization header after a peer policy has overwritten it, which
  # is mcp-auth's behaviour, not set-headers'. mcp-auth reads the header from the snapshot of the
  # downstream request that the policy engine keeps; gateway 1.1.0 has no snapshot and hands
  # mcp-auth the overwritten value, so the runner of this file is gated to gateway 1.2.0 and newer.

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"

  # A peer policy (set-headers) overwriting the live Authorization header during the header
  # phase must not break mcp-auth: it validates the client's ORIGINAL Authorization from the
  # downstream request snapshot, not the peer-mutated live value.
  @gateway-v1.2
  Scenario: mcp-auth authenticates the client token even when set-headers overwrites Authorization
    Given I generate a unique resource name from "mcp-auth-setheaders" and store it as "mcpName"
    And I generate a unique value from "mcp-auth-setheaders" and store it as "mcpDisplayName"
    And I generate a unique API version from "mcp-auth-setheaders" and store it as "mcpVersion"
    And I generate a unique API context from "/mcp-auth-setheaders" and store it as "mcpContext"
    When I create MCP proxy from "resources/templates/mcp.yaml" with values:
      | apiVersion        | ${CTX:gatewaySpecVersion} |
      | name              | ${CTX:mcpName}                    |
      | displayName       | ${CTX:mcpDisplayName}             |
      | version           | ${CTX:mcpVersion}                 |
      | context           | ${CTX:mcpContext}                 |
      | specVersion       | 2025-06-18                         |
      | spec.upstream.url | http://testbench:3009${CTX:gatewayMCPUpstreamPath}          |
      | spec.policies     | [{"name":"mcp-auth","version":"v1","params":{"issuers":["mock-jwks"]}},{"name":"set-headers","version":"v1","params":{"request":{"headers":[{"name":"Authorization","value":"Bearer backend-service-credential"}]}}}] |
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
    And I use the MCP Client to send "add" tools/call request to "${CTX:mcpContext}/mcp"
    Then the response should be successful

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the MCP proxy "${CTX:mcpName}"
    Then the response should be successful

  # The exact failing combination from a past regression: token forwarding AND set-headers
  # together, forwarding under a DIFFERENT header than the one set-headers owns.
  @gateway-v1.2
  Scenario: mcp-auth forwardToken coexists with set-headers injecting Authorization
    Given I generate a unique resource name from "mcp-auth-forward-setheaders" and store it as "mcpName"
    And I generate a unique value from "mcp-auth-forward-setheaders" and store it as "mcpDisplayName"
    And I generate a unique API version from "mcp-auth-forward-setheaders" and store it as "mcpVersion"
    And I generate a unique API context from "/mcp-auth-forward-setheaders" and store it as "mcpContext"
    When I create MCP proxy from "resources/templates/mcp.yaml" with values:
      | apiVersion        | ${CTX:gatewaySpecVersion} |
      | name              | ${CTX:mcpName}                    |
      | displayName       | ${CTX:mcpDisplayName}             |
      | version           | ${CTX:mcpVersion}                 |
      | context           | ${CTX:mcpContext}                 |
      | specVersion       | 2025-06-18                         |
      | spec.upstream.url | http://testbench:3009${CTX:gatewayMCPUpstreamPath}          |
      | spec.policies     | [{"name":"mcp-auth","version":"v1","params":{"issuers":["mock-jwks"],"forwardToken":true,"forwardedTokenHeader":"x-forwarded-authorization"}},{"name":"set-headers","version":"v1","params":{"request":{"headers":[{"name":"Authorization","value":"Bearer backend-service-credential"}]}}}] |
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
    And I use the MCP Client to send "add" tools/call request to "${CTX:mcpContext}/mcp"
    Then the response should be successful

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the MCP proxy "${CTX:mcpName}"
    Then the response should be successful

  # Collision variant: forwardedTokenHeader names the SAME header set-headers owns
  # (Authorization). mcp-auth must skip forwarding rather than overwrite the peer's value, but
  # must still validate the client's snapshot token.
  @gateway-v1.2
  Scenario: mcp-auth skips forwarding when forwardedTokenHeader collides with a set-headers-owned header
    Given I generate a unique resource name from "mcp-auth-collision" and store it as "mcpName"
    And I generate a unique value from "mcp-auth-collision" and store it as "mcpDisplayName"
    And I generate a unique API version from "mcp-auth-collision" and store it as "mcpVersion"
    And I generate a unique API context from "/mcp-auth-collision" and store it as "mcpContext"
    When I create MCP proxy from "resources/templates/mcp.yaml" with values:
      | apiVersion        | ${CTX:gatewaySpecVersion} |
      | name              | ${CTX:mcpName}                    |
      | displayName       | ${CTX:mcpDisplayName}             |
      | version           | ${CTX:mcpVersion}                 |
      | context           | ${CTX:mcpContext}                 |
      | specVersion       | 2025-06-18                         |
      | spec.upstream.url | http://testbench:3009${CTX:gatewayMCPUpstreamPath}          |
      | spec.policies     | [{"name":"mcp-auth","version":"v1","params":{"issuers":["mock-jwks"],"forwardToken":true,"forwardedTokenHeader":"Authorization"}},{"name":"set-headers","version":"v1","params":{"request":{"headers":[{"name":"Authorization","value":"Bearer backend-service-credential"}]}}}] |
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
    And I use the MCP Client to send "add" tools/call request to "${CTX:mcpContext}/mcp"
    Then the response should be successful

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the MCP proxy "${CTX:mcpName}"
    Then the response should be successful
