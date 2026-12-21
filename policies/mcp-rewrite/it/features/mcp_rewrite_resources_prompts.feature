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

@mcp-rewrite-resources-prompts
Feature: mcp-rewrite resources and prompts
  As an API developer
  I want mcp-rewrite to expose only the resources and prompts I configure, under the URIs and names I choose
  So that clients see a curated set and the MCP server still receives its own URIs and prompt names

  # Every scenario sends handshake-era requests to a proxy with specVersion 2025-06-18 and builds
  # its upstream URL with ${CTX:gatewayMCPUpstreamPath}, so it runs on gateways 1.1.0, 1.2.0 and
  # latest.

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"

  # MR21, MR22, MR23, MR24: about is served from the readme the target names; changelog has no
  # target and is forwarded under its own URI; the readme's own URI is not configured, so it is
  # refused. The list shows only the configured resources, with the configured name, uri and
  # description, and not the server's readme.
  Scenario: mcp-rewrite reads and lists configured resources under their configured URIs
    Given I generate a unique resource name from "mcp-rw-resources" and store it as "mcpName"
    And I generate a unique value from "mcp-rw-resources" and store it as "mcpDisplayName"
    And I generate a unique API version from "mcp-rw-resources" and store it as "mcpVersion"
    And I generate a unique API context from "/mcp-rw-resources" and store it as "mcpContext"
    When I create MCP proxy from "resources/templates/mcp.yaml" with values:
      | apiVersion        | ${CTX:gatewaySpecVersion} |
      | name              | ${CTX:mcpName} |
      | displayName       | ${CTX:mcpDisplayName} |
      | version           | ${CTX:mcpVersion} |
      | context           | ${CTX:mcpContext} |
      | specVersion       | 2025-06-18 |
      | spec.upstream.url | http://testbench:3009${CTX:gatewayMCPUpstreamPath} |
      | spec.policies     | [{"name":"mcp-rewrite","version":"v1","params":{"resources":[{"name":"about","uri":"file:///docs/about.txt","description":"About the project","target":"file:///docs/readme.txt"},{"name":"changelog","uri":"file:///docs/changelog.txt"}]}}] |
    Then the resource creation response should indicate successful deployment
    And I use the MCP Client to send an initialize request to "${CTX:mcpContext}/mcp" until successful

    When I use the MCP Client to send this request to "${CTX:mcpContext}/mcp":
      """
      {"jsonrpc":"2.0","id":21,"method":"resources/read","params":{"uri":"file:///docs/about.txt"}}
      """
    Then the response should be successful
    And the JSON response field "result.contents[0].text" should be "This is the readme."

    When I use the MCP Client to send this request to "${CTX:mcpContext}/mcp":
      """
      {"jsonrpc":"2.0","id":22,"method":"resources/read","params":{"uri":"file:///docs/changelog.txt"}}
      """
    Then the response should be successful
    And the JSON response field "result.contents[0].text" should be "v1.0.0: first release."

    When I use the MCP Client to send this request to "${CTX:mcpContext}/mcp":
      """
      {"jsonrpc":"2.0","id":23,"method":"resources/read","params":{"uri":"file:///docs/readme.txt"}}
      """
    Then the response status code should be 403
    And the JSON response field "error.code" should be "-32602"
    And the JSON response field "error.message" should be "MCP resources 'file:///docs/readme.txt' is not allowed"
    And the response header "x-envoy-upstream-service-time" should not exist

    When I use the MCP Client to send this request to "${CTX:mcpContext}/mcp":
      """
      {"jsonrpc":"2.0","id":24,"method":"resources/list","params":{}}
      """
    Then the response should be successful
    And the JSON response array field "result.resources" should have 2 items
    And the JSON response array "result.resources" item with "uri" equal to "file:///docs/about.txt" should have "name" equal to "about"
    And the JSON response array "result.resources" item with "uri" equal to "file:///docs/about.txt" should have "description" equal to "About the project"
    And the JSON response array "result.resources" item with "uri" equal to "file:///docs/about.txt" should not have field "target"
    And the JSON response array "result.resources" item with "uri" equal to "file:///docs/changelog.txt" should have "name" equal to "changelog"
    And the JSON response array "result.resources" should not contain an item with "uri" equal to "file:///docs/readme.txt"

    When I delete the MCP proxy "${CTX:mcpName}"
    Then the response should be successful

  # MR25: resources: [] lists no resource and refuses every read.
  Scenario: mcp-rewrite with an empty resources list hides and refuses every resource
    Given I generate a unique resource name from "mcp-rw-no-res" and store it as "mcpName"
    And I generate a unique value from "mcp-rw-no-res" and store it as "mcpDisplayName"
    And I generate a unique API version from "mcp-rw-no-res" and store it as "mcpVersion"
    And I generate a unique API context from "/mcp-rw-no-res" and store it as "mcpContext"
    When I create MCP proxy from "resources/templates/mcp.yaml" with values:
      | apiVersion        | ${CTX:gatewaySpecVersion} |
      | name              | ${CTX:mcpName} |
      | displayName       | ${CTX:mcpDisplayName} |
      | version           | ${CTX:mcpVersion} |
      | context           | ${CTX:mcpContext} |
      | specVersion       | 2025-06-18 |
      | spec.upstream.url | http://testbench:3009${CTX:gatewayMCPUpstreamPath} |
      | spec.policies     | [{"name":"mcp-rewrite","version":"v1","params":{"resources":[]}}] |
    Then the resource creation response should indicate successful deployment
    And I use the MCP Client to send an initialize request to "${CTX:mcpContext}/mcp" until successful

    When I use the MCP Client to send this request to "${CTX:mcpContext}/mcp":
      """
      {"jsonrpc":"2.0","id":25,"method":"resources/list","params":{}}
      """
    Then the response should be successful
    And the JSON response array field "result.resources" should have 0 items

    When I use the MCP Client to send this request to "${CTX:mcpContext}/mcp":
      """
      {"jsonrpc":"2.0","id":26,"method":"resources/read","params":{"uri":"file:///docs/readme.txt"}}
      """
    Then the response status code should be 403
    And the JSON response field "error.message" should be "MCP resources 'file:///docs/readme.txt' is not allowed"

    When I delete the MCP proxy "${CTX:mcpName}"
    Then the response should be successful

  # MR26, MR27, MR28: welcome is served by the greeting prompt its target names; summary is not
  # configured and is refused. The list shows only welcome, with the configured description and
  # without the target.
  Scenario: mcp-rewrite gets and lists configured prompts under their configured names
    Given I generate a unique resource name from "mcp-rw-prompts" and store it as "mcpName"
    And I generate a unique value from "mcp-rw-prompts" and store it as "mcpDisplayName"
    And I generate a unique API version from "mcp-rw-prompts" and store it as "mcpVersion"
    And I generate a unique API context from "/mcp-rw-prompts" and store it as "mcpContext"
    When I create MCP proxy from "resources/templates/mcp.yaml" with values:
      | apiVersion        | ${CTX:gatewaySpecVersion} |
      | name              | ${CTX:mcpName} |
      | displayName       | ${CTX:mcpDisplayName} |
      | version           | ${CTX:mcpVersion} |
      | context           | ${CTX:mcpContext} |
      | specVersion       | 2025-06-18 |
      | spec.upstream.url | http://testbench:3009${CTX:gatewayMCPUpstreamPath} |
      | spec.policies     | [{"name":"mcp-rewrite","version":"v1","params":{"prompts":[{"name":"welcome","description":"Welcomes someone","target":"greeting"}]}}] |
    Then the resource creation response should indicate successful deployment
    And I use the MCP Client to send an initialize request to "${CTX:mcpContext}/mcp" until successful

    When I use the MCP Client to send this request to "${CTX:mcpContext}/mcp":
      """
      {"jsonrpc":"2.0","id":31,"method":"prompts/get","params":{"name":"welcome","arguments":{"name":"Ada"}}}
      """
    Then the response should be successful
    And the JSON response field "result.messages[0].content.text" should be "Say hello to Ada."

    When I use the MCP Client to send this request to "${CTX:mcpContext}/mcp":
      """
      {"jsonrpc":"2.0","id":32,"method":"prompts/get","params":{"name":"summary","arguments":{"text":"x"}}}
      """
    Then the response status code should be 403
    And the JSON response field "error.code" should be "-32602"
    And the JSON response field "error.message" should be "MCP prompts 'summary' is not allowed"
    And the response header "x-envoy-upstream-service-time" should not exist

    When I use the MCP Client to send this request to "${CTX:mcpContext}/mcp":
      """
      {"jsonrpc":"2.0","id":33,"method":"prompts/list","params":{}}
      """
    Then the response should be successful
    And the JSON response array field "result.prompts" should have 1 item
    And the JSON response array "result.prompts" item with "name" equal to "welcome" should have "description" equal to "Welcomes someone"
    And the JSON response array "result.prompts" item with "name" equal to "welcome" should not have field "target"
    And the JSON response array "result.prompts" should not contain an item with "name" equal to "greeting"
    And the JSON response array "result.prompts" should not contain an item with "name" equal to "summary"

    When I delete the MCP proxy "${CTX:mcpName}"
    Then the response should be successful

  # MR29: only tools are configured, so a resource read and a prompt get are forwarded unchanged,
  # and the resource and prompt lists are not filtered.
  Scenario: mcp-rewrite with only tools configured leaves resources and prompts untouched
    Given I generate a unique resource name from "mcp-rw-tools-only" and store it as "mcpName"
    And I generate a unique value from "mcp-rw-tools-only" and store it as "mcpDisplayName"
    And I generate a unique API version from "mcp-rw-tools-only" and store it as "mcpVersion"
    And I generate a unique API context from "/mcp-rw-tools-only" and store it as "mcpContext"
    When I create MCP proxy from "resources/templates/mcp.yaml" with values:
      | apiVersion        | ${CTX:gatewaySpecVersion} |
      | name              | ${CTX:mcpName} |
      | displayName       | ${CTX:mcpDisplayName} |
      | version           | ${CTX:mcpVersion} |
      | context           | ${CTX:mcpContext} |
      | specVersion       | 2025-06-18 |
      | spec.upstream.url | http://testbench:3009${CTX:gatewayMCPUpstreamPath} |
      | spec.policies     | [{"name":"mcp-rewrite","version":"v1","params":{"tools":[{"name":"sum","description":"Adds","inputSchema":"{\"type\":\"object\"}","target":"add"}]}}] |
    Then the resource creation response should indicate successful deployment
    And I use the MCP Client to send an initialize request to "${CTX:mcpContext}/mcp" until successful

    When I use the MCP Client to send this request to "${CTX:mcpContext}/mcp":
      """
      {"jsonrpc":"2.0","id":41,"method":"resources/read","params":{"uri":"file:///docs/readme.txt"}}
      """
    Then the response should be successful
    And the JSON response field "result.contents[0].text" should be "This is the readme."

    When I use the MCP Client to send this request to "${CTX:mcpContext}/mcp":
      """
      {"jsonrpc":"2.0","id":42,"method":"prompts/get","params":{"name":"greeting","arguments":{}}}
      """
    Then the response should be successful
    And the JSON response field "result.messages[0].content.text" should be "Say hello to World."

    When I use the MCP Client to send this request to "${CTX:mcpContext}/mcp":
      """
      {"jsonrpc":"2.0","id":43,"method":"resources/list","params":{}}
      """
    Then the response should be successful
    And the JSON response array field "result.resources" should have 2 items

    When I use the MCP Client to send this request to "${CTX:mcpContext}/mcp":
      """
      {"jsonrpc":"2.0","id":44,"method":"prompts/list","params":{}}
      """
    Then the response should be successful
    And the JSON response array field "result.prompts" should have 2 items

    When I delete the MCP proxy "${CTX:mcpName}"
    Then the response should be successful
