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

@mcp-acl-list-latest-gateway
Feature: mcp-acl-list on gateways newer than 1.2.0: mirrored headers
  As an API developer
  I want mcp-acl-list to block and hide a denied capability on a 2026-07-28 request
  So that modern MCP clients are filtered the same way

  # The runner of this file is gated to gateways newer than 1.2.0 in it-suite.yaml. Gateways 1.1.0
  # and 1.2.0 refuse an MCP proxy with specVersion 2026-07-28 and have no MCP resolver. A step that
  # says "declaring MCP version" sends a 2026-07-28 request, which mirrors the method and capability
  # name into the Mcp-Method and Mcp-Name headers.

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"

  # Two jobs, and the second is the reason this policy has a response phase: blocking a call is
  # pointless if the tool is still advertised to the client that would make it.
  Scenario: mcp-acl-list blocks and hides a denied tool on a modern request
    Given I generate a unique resource name from "mcp-acl-modern" and store it as "mcpName"
    And I generate a unique value from "mcp-acl-modern" and store it as "mcpDisplayName"
    And I generate a unique API version from "mcp-acl-modern" and store it as "mcpVersion"
    And I generate a unique API context from "/mcp-acl-modern" and store it as "mcpContext"
    When I create MCP proxy from "resources/templates/mcp.yaml" with values:
      | apiVersion        | ${CTX:gatewaySpecVersion} |
      | name              | ${CTX:mcpName}            |
      | displayName       | ${CTX:mcpDisplayName}     |
      | version           | ${CTX:mcpVersion}         |
      | context           | ${CTX:mcpContext}         |
      | specVersion       | 2026-07-28                |
      | spec.upstream.url | http://testbench:3009/mcp |
      | spec.policies     | [{"name":"mcp-acl-list","version":"v1","params":{"tools":{"mode":"deny","exceptions":["add"]}}}] |
    Then the response should be successful

    And I set header "Content-Type" to "application/json"
    And I set header "Accept" to "application/json, text/event-stream"
    And I set header "MCP-Protocol-Version" to "2026-07-28"
    And I set header "Mcp-Method" to "tools/call"
    And I set header "Mcp-Name" to "add"
    And I send a "POST" request to "${CTX:mcpContext}/mcp" until status 200 with body:
      """
      {"jsonrpc":"2.0","id":0,"method":"tools/call","params":{"name":"add","arguments":{"a":1,"b":2},"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientInfo":{"name":"warmup","version":"1.0.0"},"io.modelcontextprotocol/clientCapabilities":{}}}}
      """
    And I clear all headers
    And I authenticate using basic auth as "admin"

    When I use the MCP Client to send a "tools/call" request for "add" to "${CTX:mcpContext}/mcp" declaring MCP version "2026-07-28"
    Then the response should be successful
    And the JSON response should have field "result"

    When I use the MCP Client to send a "tools/call" request for "echo" to "${CTX:mcpContext}/mcp" declaring MCP version "2026-07-28"
    Then the response status code should be 400
    And the JSON response should have field "error"

    # The list the client is shown is filtered from the upstream's real answer, which names both.
    When I use the MCP Client to send a "tools/list" request to "${CTX:mcpContext}/mcp" declaring MCP version "2026-07-28"
    Then the response should be successful
    And the response body should contain "add"
    And the response body should not contain "echo"

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the MCP proxy "${CTX:mcpName}"
    Then the response should be successful
