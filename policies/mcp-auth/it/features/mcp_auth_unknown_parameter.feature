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

@mcp-auth-unknown-parameter
Feature: mcp-auth accepts an unknown top-level parameter, on every gateway except 1.2.0
  As an API developer
  I want an unknown top-level mcp-auth parameter to be accepted and ignored
  So that a configuration with an extra field still deploys

  # The two runners of this file in it-suite.yaml run it on gateways 1.1.0 and latest, and skip
  # 1.2.0, which rejects the parameter (a known issue of that release). The scenario only deploys
  # and deletes a proxy, and builds its upstream URL with ${CTX:gatewayMCPUpstreamPath}.

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"

  # MAN #31: an unknown top-level parameter is accepted and ignored, because the top of mcp-auth's
  # parameter schema allows additional properties (policy-definition.yaml, line 8). The spreadsheet
  # expected 400; the team confirmed (2026-11-12) that accepting it is the intended behaviour, as
  # gateways 1.1.0 and latest do with {"foo":true}. Gateway 1.2.0 rejecting it is a known issue of
  # that release, which the tag marks; the runners of this file skip 1.2.0.
  @known-issue-1.2.0
  Scenario: An unknown top-level mcp-auth parameter is accepted
    Given I generate a unique resource name from "mcp-auth-unknown-param" and store it as "mcpName"
    And I generate a unique value from "mcp-auth-unknown-param" and store it as "mcpDisplayName"
    And I generate a unique API version from "mcp-auth-unknown-param" and store it as "mcpVersion"
    And I generate a unique API context from "/mcp-auth-unknown-param" and store it as "mcpContext"
    When I create MCP proxy from "resources/templates/mcp.yaml" with values:
      | apiVersion        | ${CTX:gatewaySpecVersion} |
      | name              | ${CTX:mcpName} |
      | displayName       | ${CTX:mcpDisplayName} |
      | version           | ${CTX:mcpVersion} |
      | context           | ${CTX:mcpContext} |
      | specVersion       | 2025-06-18 |
      | spec.upstream.url | http://testbench:3009${CTX:gatewayMCPUpstreamPath} |
      | spec.policies     | [{"name":"mcp-auth","version":"v1","params":{"foo":true}}] |
    Then the resource creation response should indicate successful deployment

    When I authenticate using basic auth as "admin"
    And I delete the MCP proxy "${CTX:mcpName}"
    Then the response should be successful
