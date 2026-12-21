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

@mcp-rewrite-malformed
Feature: mcp-rewrite rejection of malformed requests
  As an API developer
  I want mcp-rewrite to refuse a request it cannot read, in the shape the client asked for
  So that a malformed request never reaches the MCP server and the client can match the answer to its session

  # Every scenario sends handshake-era requests to a proxy with specVersion 2025-06-18 and builds
  # its upstream URL with ${CTX:gatewayMCPUpstreamPath}, so it runs on gateways 1.1.0, 1.2.0 and
  # latest. The gateway adds x-envoy-upstream-service-time only to an answer that came from the
  # server, so its absence shows the policy answered.

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"

  # tools, resources and prompts are all configured, because the policy checks a request's params
  # only for a capability type that has a section in its configuration.
  Scenario Outline: A malformed request is rejected by mcp-rewrite (<case>)
    Given I generate a unique resource name from "mcp-rw-malformed" and store it as "mcpName"
    And I generate a unique value from "mcp-rw-malformed" and store it as "mcpDisplayName"
    And I generate a unique API version from "mcp-rw-malformed" and store it as "mcpVersion"
    And I generate a unique API context from "/mcp-rw-malformed" and store it as "mcpContext"
    When I create MCP proxy from "resources/templates/mcp.yaml" with values:
      | apiVersion        | ${CTX:gatewaySpecVersion} |
      | name              | ${CTX:mcpName} |
      | displayName       | ${CTX:mcpDisplayName} |
      | version           | ${CTX:mcpVersion} |
      | context           | ${CTX:mcpContext} |
      | specVersion       | 2025-06-18 |
      | spec.upstream.url | http://testbench:3009${CTX:gatewayMCPUpstreamPath} |
      | spec.policies     | [{"name":"mcp-rewrite","version":"v1","params":{"tools":[{"name":"sum","description":"Adds","inputSchema":"{\"type\":\"object\"}","target":"add"}],"resources":[{"name":"about","uri":"file:///docs/about.txt","target":"file:///docs/readme.txt"}],"prompts":[{"name":"welcome","target":"greeting"}]}}] |
    Then the resource creation response should indicate successful deployment
    And I use the MCP Client to send an initialize request to "${CTX:mcpContext}/mcp" until successful

    When I use the MCP Client to send this request to "${CTX:mcpContext}/mcp":
      """
      <body>
      """
    Then the response status code should be 400
    And the JSON response field "error.code" should be "<code>"
    And the JSON response field "error.message" should be "<message>"
    And the response header "x-envoy-upstream-service-time" should not exist

    When I delete the MCP proxy "${CTX:mcpName}"
    Then the response should be successful

    Examples: malformed requests
      | case                          | body                                                                                  | code   | message                       |
      # MR34: a body that is not valid JSON.
      | broken JSON                   | {"jsonrpc":"2.0","id":7,"method":"tools/call","params":                               | -32700 | Invalid JSON                  |
      # MR37: tools/call with params missing.
      | tools/call without params     | {"jsonrpc":"2.0","id":41,"method":"tools/call"}                                       | -32602 | Invalid MCP request params    |
      # MR38: tools/call, resources/read or prompts/get without the name or uri.
      | tools/call without a name     | {"jsonrpc":"2.0","id":42,"method":"tools/call","params":{"arguments":{"a":1,"b":2}}}  | -32602 | Missing MCP tools name        |
      | resources/read without a uri  | {"jsonrpc":"2.0","id":43,"method":"resources/read","params":{}}                       | -32602 | Missing MCP resources name    |
      | prompts/get without a name    | {"jsonrpc":"2.0","id":44,"method":"prompts/get","params":{"arguments":{}}}            | -32602 | Missing MCP prompts name      |

  # MR37: params that is not an object. The gateway's request resolver reads the body before the
  # policy on gateways newer than 1.2.0 and refuses this shape itself, so the row is checked on
  # gateways without the resolver.
  Scenario Outline: mcp-rewrite rejects a tools/call whose params is not an object (<case>)
    Given the gateway version satisfies "<=1.2.0"
    And I generate a unique resource name from "mcp-rw-params" and store it as "mcpName"
    And I generate a unique value from "mcp-rw-params" and store it as "mcpDisplayName"
    And I generate a unique API version from "mcp-rw-params" and store it as "mcpVersion"
    And I generate a unique API context from "/mcp-rw-params" and store it as "mcpContext"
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
      <body>
      """
    Then the response status code should be 400
    And the JSON response field "error.code" should be "-32602"
    And the JSON response field "error.message" should be "Invalid MCP request params"
    And the response header "x-envoy-upstream-service-time" should not exist

    When I delete the MCP proxy "${CTX:mcpName}"
    Then the response should be successful

    Examples: params that is not an object
      | case             | body                                                              |
      | params a string  | {"jsonrpc":"2.0","id":45,"method":"tools/call","params":"sum"}    |
      | params an array  | {"jsonrpc":"2.0","id":46,"method":"tools/call","params":["sum"]}  |

  # MR35, MR36: a batch, a method that is not a string, and a body that names the method, the tool
  # name or the resource URI twice, on gateways with and without the MCP request resolver. The
  # resolver (gateways newer than 1.2.0) reads the body before the policy and refuses each one
  # with 400 and -32600.
  Scenario Outline: A body the resolver cannot read one way is refused (<case>)
    Given the gateway version satisfies ">1.2.0"
    And I generate a unique resource name from "mcp-rw-ambiguous" and store it as "mcpName"
    And I generate a unique value from "mcp-rw-ambiguous" and store it as "mcpDisplayName"
    And I generate a unique API version from "mcp-rw-ambiguous" and store it as "mcpVersion"
    And I generate a unique API context from "/mcp-rw-ambiguous" and store it as "mcpContext"
    When I create MCP proxy from "resources/templates/mcp.yaml" with values:
      | apiVersion        | ${CTX:gatewaySpecVersion} |
      | name              | ${CTX:mcpName} |
      | displayName       | ${CTX:mcpDisplayName} |
      | version           | ${CTX:mcpVersion} |
      | context           | ${CTX:mcpContext} |
      | specVersion       | 2025-06-18 |
      | spec.upstream.url | http://testbench:3009${CTX:gatewayMCPUpstreamPath} |
      | spec.policies     | [{"name":"mcp-rewrite","version":"v1","params":{"tools":[{"name":"sum","description":"Sum tool","inputSchema":"{\"type\":\"object\"}","target":"add"}],"resources":[{"name":"about","uri":"file:///docs/about.txt","target":"file:///docs/readme.txt"}]}}] |
    Then the resource creation response should indicate successful deployment
    And I use the MCP Client to send an initialize request to "${CTX:mcpContext}/mcp" until successful

    When I use the MCP Client to send this request to "${CTX:mcpContext}/mcp":
      """
      <body>
      """
    Then the response status code should be 400
    And the JSON response field "error.code" should be "-32600"
    And the JSON response field "error.message" should be "<message>"
    And the response header "x-envoy-upstream-service-time" should not exist

    When I delete the MCP proxy "${CTX:mcpName}"
    Then the response should be successful

    Examples: bodies the gateway cannot read one way
      | case                        | body                                                                                                                            | message                                                   |
      # MR35: a batch, and a method sent as a number.
      | a batch of requests         | [{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"sum"}},{"jsonrpc":"2.0","id":2,"method":"tools/list"}]         | Request body is not a single JSON-RPC request object      |
      | method sent as a number     | {"jsonrpc":"2.0","id":3,"method":5,"params":{}}                                                                                 | Request body has a member of the wrong type               |
      # MR36: the method, the tool name or the resource URI named twice.
      | method named twice          | {"jsonrpc":"2.0","id":4,"method":"tools/list","method":"tools/call","params":{"name":"sum","arguments":{"a":1,"b":2}}}          | Ambiguous MCP request: body names a member more than once |
      | method in two casings       | {"jsonrpc":"2.0","id":5,"method":"tools/list","Method":"tools/call","params":{"name":"sum","arguments":{"a":1,"b":2}}}          | Ambiguous MCP request: body names a member more than once |
      | tool name named twice       | {"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"sum","name":"echo","arguments":{"a":1,"b":2}}}                  | Ambiguous MCP request: body names a member more than once |
      | tool name in two casings    | {"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"sum","Name":"echo","arguments":{"a":1,"b":2}}}                  | Ambiguous MCP request: body names a member more than once |
      | resource uri in two casings | {"jsonrpc":"2.0","id":8,"method":"resources/read","params":{"uri":"file:///docs/about.txt","URI":"file:///docs/changelog.txt"}} | Ambiguous MCP request: body names a member more than once |

  # MR35, MR36: the same bodies on gateways without the resolver (1.2.0 and older). The policy and
  # the MCP server read the same method, tool name and uri from each body, so the answer is the one
  # that method and name get.
  Scenario Outline: A body with a repeated or malformed member gets one answer (<case>)
    Given the gateway version satisfies "<=1.2.0"
    And I generate a unique resource name from "mcp-rw-ambiguous" and store it as "mcpName"
    And I generate a unique value from "mcp-rw-ambiguous" and store it as "mcpDisplayName"
    And I generate a unique API version from "mcp-rw-ambiguous" and store it as "mcpVersion"
    And I generate a unique API context from "/mcp-rw-ambiguous" and store it as "mcpContext"
    When I create MCP proxy from "resources/templates/mcp.yaml" with values:
      | apiVersion        | ${CTX:gatewaySpecVersion} |
      | name              | ${CTX:mcpName} |
      | displayName       | ${CTX:mcpDisplayName} |
      | version           | ${CTX:mcpVersion} |
      | context           | ${CTX:mcpContext} |
      | specVersion       | 2025-06-18 |
      | spec.upstream.url | http://testbench:3009${CTX:gatewayMCPUpstreamPath} |
      | spec.policies     | [{"name":"mcp-rewrite","version":"v1","params":{"tools":[{"name":"sum","description":"Sum tool","inputSchema":"{\"type\":\"object\"}","target":"add"}],"resources":[{"name":"about","uri":"file:///docs/about.txt","target":"file:///docs/readme.txt"}]}}] |
    Then the resource creation response should indicate successful deployment
    And I use the MCP Client to send an initialize request to "${CTX:mcpContext}/mcp" until successful

    When I use the MCP Client to send this request to "${CTX:mcpContext}/mcp":
      """
      <body>
      """
    Then the response status code should be <status>
    And the response body should contain "<text>"
    And the response header "x-envoy-upstream-service-time" should <upstream>

    When I delete the MCP proxy "${CTX:mcpName}"
    Then the response should be successful

    Examples: bodies read the same way by the policy and the server
      | case                        | body                                                                                                                            | status | upstream  | text                            |
      # MR35: the policy cannot read a batch; the server refuses a method that is not a string.
      | a batch of requests         | [{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"sum"}},{"jsonrpc":"2.0","id":2,"method":"tools/list"}]         | 400    | not exist | Invalid JSON                    |
      | method sent as a number     | {"jsonrpc":"2.0","id":3,"method":5,"params":{}}                                                                                 | 400    | exist     | malformed payload               |
      # MR36: both read the last method; the call runs as add.
      | method named twice          | {"jsonrpc":"2.0","id":4,"method":"tools/list","method":"tools/call","params":{"name":"sum","arguments":{"a":1,"b":2}}}          | 200    | exist     | The sum of 1 and 2 is 3.        |
      # MR36: both read the lowercase method; the list runs and is filtered.
      | method in two casings       | {"jsonrpc":"2.0","id":5,"method":"tools/list","Method":"tools/call","params":{"name":"sum","arguments":{"a":1,"b":2}}}          | 200    | exist     | Sum tool                        |
      # MR36: both read the last name, which is not a configured tool.
      | tool name named twice       | {"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"sum","name":"echo","arguments":{"a":1,"b":2}}}                  | 403    | not exist | MCP tools 'echo' is not allowed |
      # MR36: both read the lowercase name and uri, which the policy rewrites.
      | tool name in two casings    | {"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"sum","Name":"echo","arguments":{"a":1,"b":2}}}                  | 200    | exist     | The sum of 1 and 2 is 3.        |
      | resource uri in two casings | {"jsonrpc":"2.0","id":8,"method":"resources/read","params":{"uri":"file:///docs/about.txt","URI":"file:///docs/changelog.txt"}} | 200    | exist     | This is the readme.             |

  # MR44: a rejection sent with an Mcp-Session-Id header carries the same session id back, both
  # for a 403 and for a 400; a rejection of a request posted as an event stream is itself an
  # event stream. The event-stream request holds a call cut short, which every gateway refuses
  # the same way.
  Scenario: mcp-rewrite rejections keep the session id and the event-stream framing
    Given I generate a unique resource name from "mcp-rw-session" and store it as "mcpName"
    And I generate a unique value from "mcp-rw-session" and store it as "mcpDisplayName"
    And I generate a unique API version from "mcp-rw-session" and store it as "mcpVersion"
    And I generate a unique API context from "/mcp-rw-session" and store it as "mcpContext"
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

    When I set header "Mcp-Session-Id" to "mcp-rw-session-1"
    And I use the MCP Client to send "echo" tools/call request to "${CTX:mcpContext}/mcp"
    Then the response status code should be 403
    And the JSON response field "error.message" should be "MCP tools 'echo' is not allowed"
    And the response header "Mcp-Session-Id" should be "mcp-rw-session-1"

    When I use the MCP Client to send this request to "${CTX:mcpContext}/mcp":
      """
      {"jsonrpc":"2.0","id":7,"method":"tools/call","params":
      """
    Then the response status code should be 400
    And the JSON response field "error.code" should be "-32700"
    And the response header "Mcp-Session-Id" should be "mcp-rw-session-1"

    When I clear all headers
    And I set header "Content-Type" to "text/event-stream"
    And I set header "Accept" to "application/json, text/event-stream"
    # The body is one event, "event: message" and a data line holding a tools/call cut short,
    # written in base64 so its line breaks travel as they are.
    And I send a "POST" request to "${CTX:mcpContext}/mcp" with the base64 body "ZXZlbnQ6IG1lc3NhZ2UKZGF0YTogeyJqc29ucnBjIjoiMi4wIiwiaWQiOjgxLCJtZXRob2QiOiJ0b29scy9jYWxsIiwicGFyYW1zIjoKCg=="
    Then the response status code should be 400
    And the response header "Content-Type" should contain "text/event-stream"
    And the response body should contain "data: "
    And the response body should contain "Invalid JSON"
    And the response header "x-envoy-upstream-service-time" should not exist

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the MCP proxy "${CTX:mcpName}"
    Then the response should be successful
