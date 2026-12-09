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

@mcp-authz-without-resolver
Feature: mcp-authz on gateways without the MCP resolver (1.2.0 and older)
  As an API developer
  I want mcp-authz on a gateway without the MCP resolver to decide by the tool in the body
  So that a header naming another tool does not change the decision there

  # The runner of this file is gated to gateway 1.2.0 and older in it-suite.yaml. Those gateways
  # have no MCP resolver, so mcp-authz reads the tool from the body and ignores the Mcp-Method and
  # Mcp-Name headers. Gateway latest decides a 2026-07-28 request from those headers instead; that
  # is in mcp_authz_latest_gateway.feature.
  #
  # A "# MAZ #N" line above an Examples row names the MAZ sheet row it covers.

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"

  # Gateways 1.1.0 and 1.2.0 have no MCP resolver, so mcp-authz reads the tool from the body and
  # ignores the mirrored headers, even on a request that declares 2026-07-28. These gateways do not
  # accept a 2026-07-28 proxy, so the proxy is 2025-06-18; the request still carries the headers.
  # The upstream is the scripted MCP server, which records the tool each call ran.
  Scenario Outline: Without the MCP resolver, mcp-authz reads the tool from the body (<case>)
    Given I generate a unique resource name from "mcp-authz-body-decides" and store it as "mcpName"
    And I generate a unique value from "mcp-authz-body-decides" and store it as "mcpDisplayName"
    And I generate a unique API version from "mcp-authz-body-decides" and store it as "mcpVersion"
    And I generate a unique API context from "/mcp-authz-body-decides" and store it as "mcpContext"
    And I generate a unique resource name from "mcp-authz-body-decides" and store it as "partition"
    When I create MCP proxy from "resources/templates/mcp.yaml" with values:
      | apiVersion        | ${CTX:gatewaySpecVersion}                                                                                |
      | name              | ${CTX:mcpName}                                                                                           |
      | displayName       | ${CTX:mcpDisplayName}                                                                                    |
      | version           | ${CTX:mcpVersion}                                                                                        |
      | context           | ${CTX:mcpContext}                                                                                        |
      | specVersion       | 2025-06-18                                                                                               |
      | spec.upstream.url | http://testbench:3021/${CTX:partition}${CTX:gatewayMCPUpstreamPath}                                      |
      | spec.policies     | [{"name":"mcp-authz","version":"v1","params":{"tools":[{"name":"add","scopes":{"allOf":["maz-all"]}}]}}] |
    Then the resource creation response should indicate successful deployment

    When I clear all headers
    And I set header "Content-Type" to "application/json"
    And I set header "Accept" to "application/json, text/event-stream"
    And I send a "POST" request to "${CTX:mcpContext}/mcp" until status 200 with body:
      """
      {"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"warmup","version":"1.0.0"}}}
      """

    When I set header "MCP-Protocol-Version" to "2026-07-28"
    And I set header "Mcp-Method" to "tools/call"
    And I set header "Mcp-Name" to "<mcp name>"
    And I use the MCP Client to send this request to "${CTX:mcpContext}/mcp":
      """
      {"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"<body tool>","arguments":{"text":"ran"}}}
      """
    Then the response status code should be <status>

    When I clear all headers
    And I send a "GET" request to the "mcp-scripted" service at "/${CTX:partition}/test/requests"
    Then the response should be successful
    And the JSON response array "requests" should <ran> an item with "tool" equal to "<body tool>"

    When I authenticate using basic auth as "admin"
    And I delete the MCP proxy "${CTX:mcpName}"
    Then the response should be successful

    Examples: the body decides
      | case                                       | mcp name | body tool | status | ran         |
      # MAZ #49: the header names echo, but the body's add is protected, so the caller with no identity gets 401.
      | header names echo while the body calls add | echo     | add       | 401    | not contain |
      # MAZ #49: the header names the protected add, but the body's echo is not protected, so it runs.
      | header names add while the body calls echo | add      | echo      | 200    | contain     |
