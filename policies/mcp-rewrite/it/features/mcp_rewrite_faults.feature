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

@mcp-rewrite-faults
Feature: mcp-rewrite rejections reported as faults
  As an API developer
  I want every request mcp-rewrite rejects to be reported as a fault
  So that analytics records why it failed and the API's fault policies run for it

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"

  # MR45: each rejection carries a fault, which gateways newer than 1.2.0 record in analytics and
  # hand to the API's fault policies. The fault policy here is error-response-formatter with the
  # canonical preset, which rewrites the client's body into the fault's code and type, so a body
  # with them shows the fault policy ran for that rejection. A 403 is an authorization fault
  # (900908); a 400 is a validation fault, 960001 for a body that cannot be read and 960004 for a
  # mirrored header that does not agree with it. The JSON-RPC code is recorded
  # with the event.
  # Analytics records a request under the API's context, without /mcp, so the collector is
  # emptied before each rejection and then holds only its event.
  Scenario: mcp-rewrite rejections reach analytics and the API's fault policies
    Given I generate a unique resource name from "mcp-rw-fault" and store it as "mcpName"
    And I generate a unique value from "mcp-rw-fault" and store it as "mcpDisplayName"
    And I generate a unique API version from "mcp-rw-fault" and store it as "mcpVersion"
    And I generate a unique API context from "/mcp-rw-fault" and store it as "mcpContext"
    When I create MCP proxy from "resources/templates/mcp.yaml" with values:
      | apiVersion         | ${CTX:gatewaySpecVersion}                                                            |
      | name               | ${CTX:mcpName}                                                                       |
      | displayName        | ${CTX:mcpDisplayName}                                                                |
      | version            | ${CTX:mcpVersion}                                                                    |
      | context            | ${CTX:mcpContext}                                                                    |
      | specVersion        | 2026-07-28                                                                           |
      | spec.upstream.url  | http://testbench:3009/mcp                                                            |
      | spec.policies      | [{"name":"mcp-rewrite","version":"v1","params":{"tools":[{"name":"sum","description":"Adds","inputSchema":"{\"type\":\"object\"}","target":"add"}]}}] |
      | spec.faultPolicies | [{"name":"error-response-formatter","version":"v1","params":{"preset":"canonical"}}] |
    Then the response should be successful
    And I send a "GET" request to "${CTX:mcpContext}/mcp" until status 405

    # A 403 to a handshake-style call of a tool that is not configured.
    When I clear all headers
    And I wait for the analytics collector to settle
    And I reset the analytics collector
    And I use the MCP Client to send this request to "${CTX:mcpContext}/mcp":
      """
      {"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{"message":"hi"}}}
      """
    Then the response status code should be 403
    And the JSON response field "code" should be "900908"
    And the JSON response field "type" should be "authorization"
    And the latest analytics event for path "${CTX:mcpContext}" should have response status 403
    And the latest analytics event for path "${CTX:mcpContext}" should have metadata field "error.type" with value "authorization"
    And the latest analytics event for path "${CTX:mcpContext}" should have metadata field "error.wso2ErrorCode" with value "900908"
    And the latest analytics event for path "${CTX:mcpContext}" should have metadata field "error.policy" with value "mcp-rewrite"
    And the analytics events for path "${CTX:mcpContext}" should contain "-32602"

    # A 400 to a body that is not valid JSON.
    When I wait for the analytics collector to settle
    And I reset the analytics collector
    And I use the MCP Client to send this request to "${CTX:mcpContext}/mcp":
      """
      {"jsonrpc":"2.0","id":2,"method":"tools/call","params":
      """
    Then the response status code should be 400
    And the JSON response field "code" should be "960001"
    And the JSON response field "type" should be "validation"
    And the latest analytics event for path "${CTX:mcpContext}" should have response status 400
    And the latest analytics event for path "${CTX:mcpContext}" should have metadata field "error.type" with value "validation"
    And the latest analytics event for path "${CTX:mcpContext}" should have metadata field "error.wso2ErrorCode" with value "960001"
    And the latest analytics event for path "${CTX:mcpContext}" should have metadata field "error.policy" with value "mcp-rewrite"
    And the analytics events for path "${CTX:mcpContext}" should contain "-32700"

    # A 400 to a 2026-07-28 call whose Mcp-Name names another tool than the body.
    When I wait for the analytics collector to settle
    And I reset the analytics collector
    And I set header "Mcp-Name" to "add"
    And I use the MCP Client to send a "tools/call" request for "sum" to "${CTX:mcpContext}/mcp" declaring MCP version "2026-07-28"
    Then the response status code should be 400
    And the JSON response field "code" should be "960004"
    And the JSON response field "type" should be "validation"
    And the latest analytics event for path "${CTX:mcpContext}" should have response status 400
    And the latest analytics event for path "${CTX:mcpContext}" should have metadata field "error.type" with value "validation"
    And the latest analytics event for path "${CTX:mcpContext}" should have metadata field "error.wso2ErrorCode" with value "960004"
    And the latest analytics event for path "${CTX:mcpContext}" should have metadata field "error.policy" with value "mcp-rewrite"
    And the analytics events for path "${CTX:mcpContext}" should contain "-32020"

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the MCP proxy "${CTX:mcpName}"
    Then the response should be successful
