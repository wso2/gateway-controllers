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

@mcp-rewrite-validation
Feature: mcp-rewrite configuration checked at deploy time
  As an API developer
  I want an MCP proxy with an invalid mcp-rewrite configuration to be refused
  So that a rewrite that could not work is never attached to a proxy

  # The gateway controller validates the policy's params against its definition before it creates
  # the proxy, so an invalid configuration is answered with 400 and status "error". The proxy is
  # then read back and must not exist. The MCP proxy API writes "configuration validation failed"
  # in lower case where the REST API capitalises it, so that part is matched without regard to
  # case. Every scenario runs on gateways 1.1.0, 1.2.0 and latest.

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"

  Scenario Outline: An invalid mcp-rewrite configuration is refused at deploy time (<case>)
    Given I generate a unique resource name from "mcp-rw-invalid" and store it as "mcpName"
    And I generate a unique value from "mcp-rw-invalid" and store it as "mcpDisplayName"
    And I generate a unique API version from "mcp-rw-invalid" and store it as "mcpVersion"
    And I generate a unique API context from "/mcp-rw-invalid" and store it as "mcpContext"
    When I create MCP proxy from "resources/templates/mcp.yaml" with values:
      | apiVersion        | ${CTX:gatewaySpecVersion} |
      | name              | ${CTX:mcpName} |
      | displayName       | ${CTX:mcpDisplayName} |
      | version           | ${CTX:mcpVersion} |
      | context           | ${CTX:mcpContext} |
      | specVersion       | 2025-06-18 |
      | spec.upstream.url | http://testbench:3009${CTX:gatewayMCPUpstreamPath} |
      | spec.policies     | [{"name":"mcp-rewrite","version":"v1","params":<params>}] |
    Then the response status code should be 400
    And the response should be valid JSON
    And the JSON response field "status" should be "error"
    And the response body should match pattern "(?i)configuration validation failed"
    And the response body should contain "<message>"

    When I get the MCP proxy "${CTX:mcpName}"
    Then the response status code should be 404

    Examples: invalid configurations
      | case                          | params                                                                                                    | message                    |
      # MR2: no tools, resources or prompts section; the definition requires at least one.
      | no capability section         | {}                                                                                                        | (anyOf)                    |
      # MR2: a top-level parameter the definition does not know.
      | an unknown top-level param    | {"tools":[{"name":"sum","description":"Adds","inputSchema":"{\"type\":\"object\"}"}],"toolz":[]}          | toolz                      |
      # MR3: a tool without a description or an inputSchema.
      | a tool without description    | {"tools":[{"name":"sum","inputSchema":"{\"type\":\"object\"}"}]}                                          | description                |
      | a tool without inputSchema    | {"tools":[{"name":"sum","description":"Adds"}]}                                                           | inputSchema                |
      # MR3: a resource without a uri.
      | a resource without uri        | {"resources":[{"name":"readme"}]}                                                                         | uri                        |
      # MR3: an entry of any kind without a name.
      | a tool without name           | {"tools":[{"description":"Adds","inputSchema":"{\"type\":\"object\"}"}]}                                  | name                       |
      | a resource without name       | {"resources":[{"uri":"file:///docs/readme.txt"}]}                                                         | name                       |
      | a prompt without name         | {"prompts":[{"description":"Greets"}]}                                                                    | name                       |
      # MR4: an entry with an empty target.
      | a tool with an empty target   | {"tools":[{"name":"sum","description":"Adds","inputSchema":"{\"type\":\"object\"}","target":""}]}         | target                     |
      | a resource with empty target  | {"resources":[{"name":"readme","uri":"file:///docs/readme.txt","target":""}]}                             | target                     |
      | a prompt with an empty target | {"prompts":[{"name":"greeting","target":""}]}                                                             | target                     |
