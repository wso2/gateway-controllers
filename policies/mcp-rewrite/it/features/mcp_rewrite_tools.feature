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

@mcp-rewrite-tools
Feature: mcp-rewrite tool calls and tool lists
  As an API developer
  I want mcp-rewrite to expose only the tools I configure, under the names I choose
  So that clients see a curated tool set and the MCP server still receives its own tool names

  # Every scenario sends handshake-era requests to a proxy with specVersion 2025-06-18 and builds
  # its upstream URL with ${CTX:gatewayMCPUpstreamPath}, so it runs on gateways 1.1.0, 1.2.0 and
  # latest.

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"

  # MR6, MR7, MR8, MR9, MR10, MR13: get_weather is forwarded as weather_v2 with its arguments
  # unchanged; lookup has no target and same has a target equal to its name, so both are forwarded
  # under their own names. echo (not configured), weather_v2 (the backend name) and getweather (a
  # configured name in other casing) are refused with 403 and never reach the server: the server's
  # log holds exactly one weather_v2 call, the one get_weather became, and no call to the others.
  Scenario: mcp-rewrite forwards configured tools under their target names and refuses the rest
    Given I generate a unique resource name from "mcp-rw-calls" and store it as "mcpName"
    And I generate a unique value from "mcp-rw-calls" and store it as "mcpDisplayName"
    And I generate a unique API version from "mcp-rw-calls" and store it as "mcpVersion"
    And I generate a unique API context from "/mcp-rw-calls" and store it as "mcpContext"
    And I generate a unique resource name from "mcp-rw-calls" and store it as "partition"
    When I create MCP proxy from "resources/templates/mcp.yaml" with values:
      | apiVersion        | ${CTX:gatewaySpecVersion} |
      | name              | ${CTX:mcpName} |
      | displayName       | ${CTX:mcpDisplayName} |
      | version           | ${CTX:mcpVersion} |
      | context           | ${CTX:mcpContext} |
      | specVersion       | 2025-06-18 |
      | spec.upstream.url | http://testbench:3021/${CTX:partition}${CTX:gatewayMCPUpstreamPath} |
      | spec.policies     | [{"name":"mcp-rewrite","version":"v1","params":{"tools":[{"name":"get_weather","description":"Weather","inputSchema":"{\"type\":\"object\"}","target":"weather_v2"},{"name":"lookup","description":"Lookup","inputSchema":"{\"type\":\"object\"}"},{"name":"same","description":"Same","inputSchema":"{\"type\":\"object\"}","target":"same"},{"name":"getWeather","description":"Weather","inputSchema":"{\"type\":\"object\"}"}]}}] |
    Then the resource creation response should indicate successful deployment
    And I use the MCP Client to send an initialize request to "${CTX:mcpContext}/mcp" until successful

    When I use the MCP Client to send this request to "${CTX:mcpContext}/mcp":
      """
      {"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"get_weather","arguments":{"text":"sunny","city":"Colombo"}}}
      """
    Then the response should be successful
    And the JSON response field "result.content[0].text" should be "sunny"

    When I use the MCP Client to send this request to "${CTX:mcpContext}/mcp":
      """
      {"jsonrpc":"2.0","id":12,"method":"tools/call","params":{"name":"lookup","arguments":{"text":"found"}}}
      """
    Then the response should be successful
    And the JSON response field "result.content[0].text" should be "found"

    When I use the MCP Client to send this request to "${CTX:mcpContext}/mcp":
      """
      {"jsonrpc":"2.0","id":13,"method":"tools/call","params":{"name":"same","arguments":{"text":"unchanged"}}}
      """
    Then the response should be successful
    And the JSON response field "result.content[0].text" should be "unchanged"

    When I use the MCP Client to send this request to "${CTX:mcpContext}/mcp":
      """
      {"jsonrpc":"2.0","id":14,"method":"tools/call","params":{"name":"echo","arguments":{"text":"x"}}}
      """
    Then the response status code should be 403
    And the JSON response field "error.code" should be "-32602"
    And the JSON response field "error.message" should be "MCP tools 'echo' is not allowed"
    And the response header "x-envoy-upstream-service-time" should not exist

    When I use the MCP Client to send this request to "${CTX:mcpContext}/mcp":
      """
      {"jsonrpc":"2.0","id":15,"method":"tools/call","params":{"name":"weather_v2","arguments":{"text":"x"}}}
      """
    Then the response status code should be 403
    And the JSON response field "error.message" should be "MCP tools 'weather_v2' is not allowed"

    When I use the MCP Client to send this request to "${CTX:mcpContext}/mcp":
      """
      {"jsonrpc":"2.0","id":16,"method":"tools/call","params":{"name":"getweather","arguments":{"text":"x"}}}
      """
    Then the response status code should be 403
    And the JSON response field "error.message" should be "MCP tools 'getweather' is not allowed"

    When I send a "GET" request to the "mcp-scripted" service at "/${CTX:partition}/test/requests"
    Then the response should be successful
    And the JSON response array "requests" item with "tool" equal to "weather_v2" should have "arguments.text" equal to "sunny"
    And the JSON response array "requests" item with "tool" equal to "weather_v2" should have "arguments.city" equal to "Colombo"
    And the JSON response array "requests" should contain an item with "tool" equal to "lookup"
    And the JSON response array "requests" should contain an item with "tool" equal to "same"
    And the JSON response array "requests" should not contain an item with "tool" equal to "get_weather"
    And the JSON response array "requests" should not contain an item with "tool" equal to "echo"
    And the JSON response array "requests" should not contain an item with "tool" equal to "getweather"
    And the JSON response array "requests" should not contain an item with "tool" equal to "getWeather"

    When I delete the MCP proxy "${CTX:mcpName}"
    Then the response should be successful

  # MR14, MR15, MR16, MR17, MR18: the SDK server has three tools, and the list shows only the one
  # configured for add, under the configured name and with the configured description, title and
  # annotations. inputSchema and outputSchema are configured as JSON strings and come back as JSON
  # objects; the target is not shown. ghost points to a tool the server does not have, so it is
  # not listed.
  Scenario: mcp-rewrite lists only configured tools, with the configured details
    Given I generate a unique resource name from "mcp-rw-list" and store it as "mcpName"
    And I generate a unique value from "mcp-rw-list" and store it as "mcpDisplayName"
    And I generate a unique API version from "mcp-rw-list" and store it as "mcpVersion"
    And I generate a unique API context from "/mcp-rw-list" and store it as "mcpContext"
    When I create MCP proxy from "resources/templates/mcp.yaml" with values:
      | apiVersion        | ${CTX:gatewaySpecVersion} |
      | name              | ${CTX:mcpName} |
      | displayName       | ${CTX:mcpDisplayName} |
      | version           | ${CTX:mcpVersion} |
      | context           | ${CTX:mcpContext} |
      | specVersion       | 2025-06-18 |
      | spec.upstream.url | http://testbench:3009${CTX:gatewayMCPUpstreamPath} |
      | spec.policies     | [{"name":"mcp-rewrite","version":"v1","params":{"tools":[{"name":"sum","description":"Take the sum of two numbers","target":"add","inputSchema":"{\"type\":\"object\",\"properties\":{\"a\":{\"type\":\"number\"},\"b\":{\"type\":\"number\"}}}","outputSchema":"{\"type\":\"object\",\"properties\":{\"total\":{\"type\":\"number\"}}}","title":"Sum","annotations":{"readOnlyHint":true}},{"name":"ghost","description":"Not on the server","inputSchema":"{\"type\":\"object\"}","target":"nonexistent"}]}}] |
    Then the resource creation response should indicate successful deployment
    And I use the MCP Client to send an initialize request to "${CTX:mcpContext}/mcp" until successful

    When I use the MCP Client to send a tools/list request to "${CTX:mcpContext}/mcp"
    Then the response should be successful
    And the JSON response array field "result.tools" should have 1 item
    And the JSON response array "result.tools" item with "name" equal to "sum" should have "description" equal to "Take the sum of two numbers"
    And the JSON response array "result.tools" item with "name" equal to "sum" should have "title" equal to "Sum"
    And the JSON response array "result.tools" item with "name" equal to "sum" should have "annotations.readOnlyHint" equal to "true"
    And the JSON response array "result.tools" item with "name" equal to "sum" should have "inputSchema.type" equal to "object"
    And the JSON response array "result.tools" item with "name" equal to "sum" should have "inputSchema.properties.a.type" equal to "number"
    And the JSON response array "result.tools" item with "name" equal to "sum" should have "outputSchema.properties.total.type" equal to "number"
    And the JSON response array "result.tools" item with "name" equal to "sum" should not have field "target"
    And the JSON response array "result.tools" should not contain an item with "name" equal to "add"
    And the JSON response array "result.tools" should not contain an item with "name" equal to "echo"
    And the JSON response array "result.tools" should not contain an item with "name" equal to "ghost"

    When I delete the MCP proxy "${CTX:mcpName}"
    Then the response should be successful

  # MR46: the MCP server answers tools/list in plain JSON, not as an event stream,
  # with one tool, respond. The list holds only reply, configured for respond, under the configured
  # name and description; ghost points to a tool the server does not have, so it is not listed.
  Scenario: mcp-rewrite rewrites a tools/list answered in plain JSON
    Given I generate a unique resource name from "mcp-rw-list-json" and store it as "mcpName"
    And I generate a unique value from "mcp-rw-list-json" and store it as "mcpDisplayName"
    And I generate a unique API version from "mcp-rw-list-json" and store it as "mcpVersion"
    And I generate a unique API context from "/mcp-rw-list-json" and store it as "mcpContext"
    And I generate a unique resource name from "mcp-rw-list-json" and store it as "partition"
    When I create MCP proxy from "resources/templates/mcp.yaml" with values:
      | apiVersion        | ${CTX:gatewaySpecVersion} |
      | name              | ${CTX:mcpName} |
      | displayName       | ${CTX:mcpDisplayName} |
      | version           | ${CTX:mcpVersion} |
      | context           | ${CTX:mcpContext} |
      | specVersion       | 2025-06-18 |
      | spec.upstream.url | http://testbench:3021/${CTX:partition}${CTX:gatewayMCPUpstreamPath} |
      | spec.policies     | [{"name":"mcp-rewrite","version":"v1","params":{"tools":[{"name":"reply","description":"Reply with a scripted result","inputSchema":"{\"type\":\"object\",\"properties\":{\"text\":{\"type\":\"string\"}}}","target":"respond"},{"name":"ghost","description":"Not on the server","inputSchema":"{\"type\":\"object\"}","target":"nonexistent"}]}}] |
    Then the resource creation response should indicate successful deployment
    And I use the MCP Client to send an initialize request to "${CTX:mcpContext}/mcp" until successful

    When I use the MCP Client to send a tools/list request to "${CTX:mcpContext}/mcp"
    Then the response should be successful
    And the response header "Content-Type" should contain "application/json"
    And the JSON response array field "result.tools" should have 1 item
    And the JSON response array "result.tools" item with "name" equal to "reply" should have "description" equal to "Reply with a scripted result"
    And the JSON response array "result.tools" item with "name" equal to "reply" should have "inputSchema.properties.text.type" equal to "string"
    And the JSON response array "result.tools" item with "name" equal to "reply" should not have field "target"
    And the JSON response array "result.tools" should not contain an item with "name" equal to "respond"
    And the JSON response array "result.tools" should not contain an item with "name" equal to "ghost"

    When I delete the MCP proxy "${CTX:mcpName}"
    Then the response should be successful

  # MR5, MR11, MR19: tools: [] deploys, hides every tool and refuses every call.
  Scenario: mcp-rewrite with an empty tools list hides and refuses every tool
    Given I generate a unique resource name from "mcp-rw-none" and store it as "mcpName"
    And I generate a unique value from "mcp-rw-none" and store it as "mcpDisplayName"
    And I generate a unique API version from "mcp-rw-none" and store it as "mcpVersion"
    And I generate a unique API context from "/mcp-rw-none" and store it as "mcpContext"
    When I create MCP proxy from "resources/templates/mcp.yaml" with values:
      | apiVersion        | ${CTX:gatewaySpecVersion} |
      | name              | ${CTX:mcpName} |
      | displayName       | ${CTX:mcpDisplayName} |
      | version           | ${CTX:mcpVersion} |
      | context           | ${CTX:mcpContext} |
      | specVersion       | 2025-06-18 |
      | spec.upstream.url | http://testbench:3009${CTX:gatewayMCPUpstreamPath} |
      | spec.policies     | [{"name":"mcp-rewrite","version":"v1","params":{"tools":[]}}] |
    Then the resource creation response should indicate successful deployment
    And I use the MCP Client to send an initialize request to "${CTX:mcpContext}/mcp" until successful

    When I use the MCP Client to send a tools/list request to "${CTX:mcpContext}/mcp"
    Then the response should be successful
    And the JSON response array field "result.tools" should have 0 items

    When I use the MCP Client to send "add" tools/call request to "${CTX:mcpContext}/mcp"
    Then the response status code should be 403
    And the JSON response field "error.code" should be "-32602"
    And the JSON response field "error.message" should be "MCP tools 'add' is not allowed"

    When I delete the MCP proxy "${CTX:mcpName}"
    Then the response should be successful

  # MR12: with no tools section (only prompts are configured), tools pass through untouched: every
  # tool of the server is listed and any of them can be called.
  Scenario: mcp-rewrite without a tools section leaves tools untouched
    Given I generate a unique resource name from "mcp-rw-tools-open" and store it as "mcpName"
    And I generate a unique value from "mcp-rw-tools-open" and store it as "mcpDisplayName"
    And I generate a unique API version from "mcp-rw-tools-open" and store it as "mcpVersion"
    And I generate a unique API context from "/mcp-rw-tools-open" and store it as "mcpContext"
    When I create MCP proxy from "resources/templates/mcp.yaml" with values:
      | apiVersion        | ${CTX:gatewaySpecVersion} |
      | name              | ${CTX:mcpName} |
      | displayName       | ${CTX:mcpDisplayName} |
      | version           | ${CTX:mcpVersion} |
      | context           | ${CTX:mcpContext} |
      | specVersion       | 2025-06-18 |
      | spec.upstream.url | http://testbench:3009${CTX:gatewayMCPUpstreamPath} |
      | spec.policies     | [{"name":"mcp-rewrite","version":"v1","params":{"prompts":[{"name":"greeting"}]}}] |
    Then the resource creation response should indicate successful deployment
    And I use the MCP Client to send an initialize request to "${CTX:mcpContext}/mcp" until successful

    When I use the MCP Client to send a tools/list request to "${CTX:mcpContext}/mcp"
    Then the response should be successful
    And the JSON response array "result.tools" should contain an item with "name" equal to "add"
    And the JSON response array "result.tools" should contain an item with "name" equal to "echo"
    And the JSON response array "result.tools" should contain an item with "name" equal to "headers"

    When I use the MCP Client to send "echo" tools/call request to "${CTX:mcpContext}/mcp"
    Then the response should be successful
    And the JSON response field "result.content[0].text" should be "Echo: Hello, World!"

    When I delete the MCP proxy "${CTX:mcpName}"
    Then the response should be successful
