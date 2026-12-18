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

@mcp-authz-sdk-client
Feature: mcp-authz with a real MCP SDK client
  As an API developer
  I want an MCP proxy that has mcp-authz to work with a client built on the official MCP SDK
  So that a real MCP client whose token holds a tool's required scope can call that tool

  # The other mcp-authz features write each JSON-RPC body by hand. Here the client is the official
  # MCP Go SDK (go-sdk v1.7.0, through the framework's mcpx), which runs the protocol itself: it
  # chooses the handshake, carries the session id, unwraps event-stream answers and numbers the
  # requests. It first sends server/discover (MCP 2026-07-28) and falls back to initialize
  # (2025-11-25) after any error from it, not only after "Method not found"; the one exception, an
  # "unsupported protocol version" error that lists 2026-07-28, makes it try server/discover once
  # more first, and neither mock sends one. The upstream's answer decides the
  # handshake, so each scenario runs once per handshake, and waits for the route first,
  # because the gateway's own error before the route is ready would cause the fallback too. The
  # proxy declares 2025-11-25, the newest version gateway 1.2.0 accepts, and the upstream path
  # comes from ${CTX:gatewayMCPUpstreamPath}, so the file runs on gateways 1.1.0, 1.2.0 and latest.
  #
  # Not from the MAZ sheet: no row drives the policy with a real MCP SDK client. This happy path
  # was added with the shared SDK client steps.

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"

  # mcp-legacy (testbench port 3014) refuses server/discover and issues an Mcp-Session-Id, so the
  # client opens the session with initialize and notifications/initialized; the scenario's own
  # partition keeps its sessions apart from other scenarios'. mcp (testbench port 3009) answers
  # server/discover and keeps no session. Both serve the same add tool, so the rows differ only in
  # the handshake, and each row asserts both what was sent and what was agreed.
  # mcp-auth checks the token on every request. mcp-authz governs only tool, resource and prompt
  # calls, so the handshake passes it, and the call to add needs add-scope, which the token holds.
  Scenario Outline: A real MCP SDK client whose token holds the required scope calls a tool through mcp-authz (<case>)
    Given I generate a unique resource name from "mcp-authz-sdk" and store it as "mcpName"
    And I generate a unique value from "mcp-authz-sdk" and store it as "mcpDisplayName"
    And I generate a unique API version from "mcp-authz-sdk" and store it as "mcpVersion"
    And I generate a unique API context from "/mcp-authz-sdk" and store it as "mcpContext"
    And I generate a unique resource name from "mcp-authz-sdk" and store it as "partition"
    When I create MCP proxy from "resources/templates/mcp.yaml" with values:
      | apiVersion        | ${CTX:gatewaySpecVersion} |
      | name              | ${CTX:mcpName} |
      | displayName       | ${CTX:mcpDisplayName} |
      | version           | ${CTX:mcpVersion} |
      | context           | ${CTX:mcpContext} |
      | specVersion       | 2025-11-25 |
      | spec.upstream.url | <upstream> |
      | spec.policies     | [{"name":"mcp-auth","version":"v1","params":{"issuers":["mock-jwks"]}},{"name":"mcp-authz","version":"v1","params":{"tools":[{"name":"add","requiredScopes":["add-scope"]},{"name":"echo","requiredScopes":["echo-scope"]}]}}] |
    Then the resource creation response should indicate successful deployment

    When I get a JWT token from the mock JWKS server with issuer "http://testbench:3001/token" and scope "add-scope" and store it as "token"
    And I set header "Authorization" to "Bearer ${CTX:token}"
    # The deployment call returns before the gateway applies the proxy. Until it does, the gateway
    # answers by itself: 404 while the router has no route, 500 while the policy engine has no
    # policy chain for it, and 503 while the upstream cluster warms. The SDK would fall back to
    # initialize on any of those answers to server/discover, so first wait until a GET reaches the
    # upstream. A GET opens no session: mcp-legacy answers it with 400 and mcp, which takes only
    # POST, with 405. The wait also matches the body: mcp-legacy's 400 text is go-sdk's own, so
    # no other 400 can end that row, and no part of the gateway answers 405.
    # mcp-auth checks the token on a GET too, so the GET goes after the token is set;
    # mcp-authz checks only POST requests.
    And I send a "GET" request to "${CTX:mcpContext}/mcp" until status <readyStatus> and the response body contains "<readyBody>"
    And I connect an MCP SDK client to "${CTX:mcpContext}/mcp" until successful
    Then the MCP SDK client should have opened the session with "<handshake>"
    And the MCP SDK session should have protocol version "<protocolVersion>"
    And the MCP SDK session should have <session> session id
    When the MCP SDK client calls the tool "add" with arguments:
      """
      {"a":1,"b":2}
      """
    Then the MCP SDK tool result text should be "The sum of 1 and 2 is 3."

    # Close the client while the proxy still exists, so that, when the upstream keeps a session,
    # the gateway can still pass the session's DELETE to it.
    When I close the MCP SDK client
    And I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the MCP proxy "${CTX:mcpName}"
    Then the response should be successful

    Examples: handshakes
      | case               | upstream                                                            | handshake       | protocolVersion | session | readyStatus | readyBody                                                |
      # The upstream refuses server/discover, so the client falls back to initialize and a session.
      | with initialize    | http://testbench:3014/${CTX:partition}${CTX:gatewayMCPUpstreamPath} | initialize      | 2025-11-25      | a       | 400         | Accept must contain 'text/event-stream' for GET requests |
      # The upstream answers server/discover, so the client skips initialize and has no session.
      | without initialize | http://testbench:3009${CTX:gatewayMCPUpstreamPath}                  | server/discover | 2026-07-28      | no      | 405         | Method Not Allowed                                       |
