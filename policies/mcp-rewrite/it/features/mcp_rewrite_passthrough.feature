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

@mcp-rewrite-passthrough
Feature: mcp-rewrite pass-through traffic and event streams
  As an API developer
  I want mcp-rewrite to change only the calls and lists it is configured for
  So that the rest of the MCP traffic reaches the server and the client as it was sent

  # Every MCP proxy scenario sends handshake-era requests to a proxy with specVersion 2025-06-18
  # and builds its upstream URL with ${CTX:gatewayMCPUpstreamPath}, so it runs on gateways 1.1.0,
  # 1.2.0 and latest. The REST API scenario sends no MCP-Protocol-Version, so it runs on all three.
  # The gateway adds x-envoy-upstream-service-time only to an answer that came from the server, so
  # its presence shows a request was forwarded rather than answered by the policy.

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"

  # MR30: tools and resources are both configured, and none of these methods is one the policy
  # rewrites, so each reaches the server. readme is not a configured resource, so the subscribe
  # would be refused with 403 if the policy checked it.
  Scenario: mcp-rewrite forwards methods it does not rewrite
    Given I generate a unique resource name from "mcp-rw-pass" and store it as "mcpName"
    And I generate a unique value from "mcp-rw-pass" and store it as "mcpDisplayName"
    And I generate a unique API version from "mcp-rw-pass" and store it as "mcpVersion"
    And I generate a unique API context from "/mcp-rw-pass" and store it as "mcpContext"
    When I create MCP proxy from "resources/templates/mcp.yaml" with values:
      | apiVersion        | ${CTX:gatewaySpecVersion} |
      | name              | ${CTX:mcpName} |
      | displayName       | ${CTX:mcpDisplayName} |
      | version           | ${CTX:mcpVersion} |
      | context           | ${CTX:mcpContext} |
      | specVersion       | 2025-06-18 |
      | spec.upstream.url | http://testbench:3009${CTX:gatewayMCPUpstreamPath} |
      | spec.policies     | [{"name":"mcp-rewrite","version":"v1","params":{"tools":[{"name":"sum","description":"Adds","inputSchema":"{\"type\":\"object\"}","target":"add"}],"resources":[{"name":"about","uri":"file:///docs/about.txt","target":"file:///docs/readme.txt"}]}}] |
    Then the resource creation response should indicate successful deployment

    When I use the MCP Client to send an initialize request to "${CTX:mcpContext}/mcp" until successful
    Then the JSON response field "result.serverInfo.name" should be "everything"
    And the response header "x-envoy-upstream-service-time" should exist

    When I use the MCP Client to send this request to "${CTX:mcpContext}/mcp":
      """
      {"jsonrpc":"2.0","id":51,"method":"ping"}
      """
    Then the response should be successful
    And the JSON response should have field "result"
    And the response header "x-envoy-upstream-service-time" should exist

    When I use the MCP Client to send a notifications/initialized notification to "${CTX:mcpContext}/mcp"
    Then the response status code should be 202
    And the response header "x-envoy-upstream-service-time" should exist

    When I use the MCP Client to send this request to "${CTX:mcpContext}/mcp":
      """
      {"jsonrpc":"2.0","id":52,"method":"resources/subscribe","params":{"uri":"file:///docs/readme.txt"}}
      """
    Then the response header "x-envoy-upstream-service-time" should exist
    And the response body should not contain "is not allowed"

    When I use the MCP Client to send this request to "${CTX:mcpContext}/mcp":
      """
      {"jsonrpc":"2.0","id":53,"method":"resources/templates/list","params":{}}
      """
    Then the response should be successful
    And the response header "x-envoy-upstream-service-time" should exist
    And the response body should not contain "is not allowed"

    When I delete the MCP proxy "${CTX:mcpName}"
    Then the response should be successful

  # MR31: a GET (event stream) and a DELETE (end session) on /mcp are not POSTs, so the policy lets
  # them through. The SDK server runs stateless and answers both itself.
  Scenario: mcp-rewrite forwards a GET and a DELETE on the MCP endpoint
    Given I generate a unique resource name from "mcp-rw-get-del" and store it as "mcpName"
    And I generate a unique value from "mcp-rw-get-del" and store it as "mcpDisplayName"
    And I generate a unique API version from "mcp-rw-get-del" and store it as "mcpVersion"
    And I generate a unique API context from "/mcp-rw-get-del" and store it as "mcpContext"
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

    When I set header "Accept" to "text/event-stream"
    And I send a "GET" request to "${CTX:mcpContext}/mcp"
    Then the response header "x-envoy-upstream-service-time" should exist
    And the response body should not contain "is not allowed"

    When I send a "DELETE" request to "${CTX:mcpContext}/mcp"
    Then the response header "x-envoy-upstream-service-time" should exist
    And the response body should not contain "is not allowed"

    When I delete the MCP proxy "${CTX:mcpName}"
    Then the response should be successful

  # MR31: mcp-rewrite rewrites only a POST whose path is /mcp or under /mcp/ (isMcpPostRequest).
  # An MCP proxy routes no other POST path (the router answers 404 before any policy), so this
  # scenario attaches mcp-rewrite to three POST operations of a REST API on the testbench echo
  # backend. A call to echo, which is not a configured tool, is refused on /mcp; the same body to
  # /mcpx and /resource/mcp reaches the backend, which reports the path and the body it received,
  # and a call to sum there keeps its name instead of being renamed to add.
  Scenario: mcp-rewrite forwards a POST to a path that is not the MCP endpoint unchanged
    Given I generate a unique value from "mcp-rw-rest" and store it as "apiName"
    And I generate a unique API version from "mcp-rw-rest" and store it as "apiVersion"
    And I generate a unique API context from "/mcp-rw-rest" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000 |
      | spec.operations        | [{"method":"POST","path":"/mcp","policies":[{"name":"mcp-rewrite","version":"v1","params":{"tools":[{"name":"sum","description":"Adds","inputSchema":"{\"type\":\"object\"}","target":"add"}]}}]},{"method":"POST","path":"/mcpx","policies":[{"name":"mcp-rewrite","version":"v1","params":{"tools":[{"name":"sum","description":"Adds","inputSchema":"{\"type\":\"object\"}","target":"add"}]}}]},{"method":"POST","path":"/resource/mcp","policies":[{"name":"mcp-rewrite","version":"v1","params":{"tools":[{"name":"sum","description":"Adds","inputSchema":"{\"type\":\"object\"}","target":"add"}]}}]}] |
    Then the resource creation response should indicate successful deployment

    When I clear all headers
    And I set header "Content-Type" to "application/json"
    And I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/mcp" until status 403 with body:
      """
      {"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{"message":"hi"}}}
      """
    Then the JSON response field "error.message" should be "MCP tools 'echo' is not allowed"
    And the response header "x-envoy-upstream-service-time" should not exist

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/mcpx" with body:
      """
      {"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{"message":"hi"}}}
      """
    Then the response status code should be 200
    And the JSON response field "path" should be "/mcpx"
    And the JSON response field "body" should be:
      """
      {"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{"message":"hi"}}}
      """
    And the response header "x-envoy-upstream-service-time" should exist

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/resource/mcp" with body:
      """
      {"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{"message":"hi"}}}
      """
    Then the response status code should be 200
    And the JSON response field "path" should be "/resource/mcp"
    And the JSON response field "body" should be:
      """
      {"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{"message":"hi"}}}
      """
    And the response header "x-envoy-upstream-service-time" should exist

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/mcpx" with body:
      """
      {"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"sum","arguments":{"a":1,"b":2}}}
      """
    Then the response status code should be 200
    And the JSON response field "body" should be:
      """
      {"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"sum","arguments":{"a":1,"b":2}}}
      """

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful

  # MR32: the MCP server implements no resources/list and answers it with a
  # JSON-RPC error. resources is configured, so the policy would filter a list result; the error
  # comes back to the client unchanged.
  Scenario: mcp-rewrite returns a JSON-RPC error from a list call unchanged
    Given I generate a unique resource name from "mcp-rw-list-error" and store it as "mcpName"
    And I generate a unique value from "mcp-rw-list-error" and store it as "mcpDisplayName"
    And I generate a unique API version from "mcp-rw-list-error" and store it as "mcpVersion"
    And I generate a unique API context from "/mcp-rw-list-error" and store it as "mcpContext"
    And I generate a unique resource name from "mcp-rw-list-error" and store it as "partition"
    When I create MCP proxy from "resources/templates/mcp.yaml" with values:
      | apiVersion        | ${CTX:gatewaySpecVersion} |
      | name              | ${CTX:mcpName} |
      | displayName       | ${CTX:mcpDisplayName} |
      | version           | ${CTX:mcpVersion} |
      | context           | ${CTX:mcpContext} |
      | specVersion       | 2025-06-18 |
      | spec.upstream.url | http://testbench:3021/${CTX:partition}${CTX:gatewayMCPUpstreamPath} |
      | spec.policies     | [{"name":"mcp-rewrite","version":"v1","params":{"resources":[{"name":"about","uri":"file:///docs/about.txt"}]}}] |
    Then the resource creation response should indicate successful deployment
    And I use the MCP Client to send an initialize request to "${CTX:mcpContext}/mcp" until successful

    When I use the MCP Client to send this request to "${CTX:mcpContext}/mcp":
      """
      {"jsonrpc":"2.0","id":61,"method":"resources/list","params":{}}
      """
    Then the response should be successful
    And the JSON response field "id" should be 61
    And the JSON response field "error.code" should be "-32601"
    And the JSON response field "error.message" should be "method not found: resources/list"
    And the JSON response field "result" should not exist

    When I delete the MCP proxy "${CTX:mcpName}"
    Then the response should be successful

  # MR33: the SDK server answers in server-sent events. The steps below read the raw response, so
  # they show the event-stream framing is kept while the list is filtered and the call renamed. The
  # list holds the configured description of sum and none of the server's own descriptions of add
  # and echo.
  Scenario: mcp-rewrite rewrites event-stream responses and keeps their framing
    Given I generate a unique resource name from "mcp-rw-sse" and store it as "mcpName"
    And I generate a unique value from "mcp-rw-sse" and store it as "mcpDisplayName"
    And I generate a unique API version from "mcp-rw-sse" and store it as "mcpVersion"
    And I generate a unique API context from "/mcp-rw-sse" and store it as "mcpContext"
    When I create MCP proxy from "resources/templates/mcp.yaml" with values:
      | apiVersion        | ${CTX:gatewaySpecVersion} |
      | name              | ${CTX:mcpName} |
      | displayName       | ${CTX:mcpDisplayName} |
      | version           | ${CTX:mcpVersion} |
      | context           | ${CTX:mcpContext} |
      | specVersion       | 2025-06-18 |
      | spec.upstream.url | http://testbench:3009${CTX:gatewayMCPUpstreamPath} |
      | spec.policies     | [{"name":"mcp-rewrite","version":"v1","params":{"tools":[{"name":"sum","description":"Sum of two numbers","inputSchema":"{\"type\":\"object\"}","target":"add"}]}}] |
    Then the resource creation response should indicate successful deployment
    And I use the MCP Client to send an initialize request to "${CTX:mcpContext}/mcp" until successful

    When I clear all headers
    And I set header "Content-Type" to "application/json"
    And I set header "Accept" to "application/json, text/event-stream"
    And I send a "POST" request to "${CTX:mcpContext}/mcp" with body:
      """
      {"jsonrpc":"2.0","id":71,"method":"tools/list","params":{}}
      """
    Then the response should be successful
    And the response header "Content-Type" should contain "text/event-stream"
    And the response body should contain "data: "
    And the response body should contain "Sum of two numbers"
    And the response body should not contain "Adds two numbers"
    And the response body should not contain "Echoes back the input"

    When I send a "POST" request to "${CTX:mcpContext}/mcp" with body:
      """
      {"jsonrpc":"2.0","id":72,"method":"tools/call","params":{"name":"sum","arguments":{"a":1,"b":2}}}
      """
    Then the response should be successful
    And the response header "Content-Type" should contain "text/event-stream"
    And the response body should contain "data: "
    And the response body should contain "The sum of 1 and 2 is 3."

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the MCP proxy "${CTX:mcpName}"
    Then the response should be successful
