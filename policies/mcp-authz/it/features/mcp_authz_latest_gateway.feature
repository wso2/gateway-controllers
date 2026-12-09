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

@mcp-authz-latest-gateway
Feature: mcp-authz on gateways newer than 1.2.0: mirrored headers, analytics and fault policies
  As an API developer
  I want mcp-authz to decide a 2026-07-28 request by the capability its headers name, and its rejections reported as faults
  So that modern MCP clients are authorized per capability, and every rejection reaches analytics and my fault policies

  # The runner of this file is gated to gateways newer than 1.2.0 in it-suite.yaml. Gateways 1.1.0
  # and 1.2.0 refuse an MCP proxy with specVersion 2026-07-28, have no MCP resolver, and neither run
  # an API's fault policies nor record a policy's fault in analytics. How gateways without the
  # resolver decide such a request is in mcp_authz_without_resolver.feature.
  #
  # A 2026-07-28 request mirrors its JSON-RPC method into the Mcp-Method header and, for tools/call,
  # resources/read and prompts/get, the tool name or resource URI into Mcp-Name. On such a request
  # mcp-authz decides from these headers and does not read the body. Mcp-Name may be sent in
  # base64, as =?base64?<value>?=. A step that says "declaring MCP version" sends a 2026-07-28
  # request; the fault-policy scenario at the end sends handshake-era requests.
  #
  # A "# MAZ #N" line above a scenario or an Examples row names the MAZ sheet row it covers.

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"

  # The rule targets a tool by name, and on a modern request that name comes from the header.
  # Both halves matter: refusing without the scope shows the rule was found, and allowing with
  # it shows the request still completes at the upstream.
  # MAZ #45: a tool named by a plain Mcp-Name header; the base64 form is a separate row.
  Scenario: mcp-authz governs a tool named by the mirrored header
    Given I generate a unique resource name from "mcp-authz-modern" and store it as "mcpName"
    And I generate a unique value from "mcp-authz-modern" and store it as "mcpDisplayName"
    And I generate a unique API version from "mcp-authz-modern" and store it as "mcpVersion"
    And I generate a unique API context from "/mcp-authz-modern" and store it as "mcpContext"
    When I create MCP proxy from "resources/templates/mcp.yaml" with values:
      | apiVersion        | ${CTX:gatewaySpecVersion} |
      | name              | ${CTX:mcpName}            |
      | displayName       | ${CTX:mcpDisplayName}     |
      | version           | ${CTX:mcpVersion}         |
      | context           | ${CTX:mcpContext}         |
      | specVersion       | 2026-07-28                |
      | spec.upstream.url | http://testbench:3009${CTX:gatewayMCPUpstreamPath} |
      | spec.policies     | [{"name":"mcp-auth","version":"v1","params":{"issuers":["mock-jwks"]}},{"name":"mcp-authz","version":"v1","params":{"tools":[{"name":"add","requiredScopes":["add-scope"]}]}}] |
    Then the response should be successful

    And I set header "Content-Type" to "application/json"
    And I set header "Accept" to "application/json, text/event-stream"
    And I set header "MCP-Protocol-Version" to "2026-07-28"
    And I set header "Mcp-Method" to "tools/call"
    And I set header "Mcp-Name" to "add"
    And I send a "POST" request to "${CTX:mcpContext}/mcp" until status 401 with body:
      """
      {"jsonrpc":"2.0","id":0,"method":"tools/call","params":{"name":"add","arguments":{"a":1,"b":2},"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientInfo":{"name":"warmup","version":"1.0.0"},"io.modelcontextprotocol/clientCapabilities":{}}}}
      """
    And I clear all headers

    When I get a JWT token from the mock JWKS server with issuer "http://testbench:3001/token" and store it as "plainToken"
    And I set header "Authorization" to "Bearer ${CTX:plainToken}"
    And I use the MCP Client to send a "tools/call" request for "add" to "${CTX:mcpContext}/mcp" declaring MCP version "2026-07-28"
    Then the response status code should be 403

    When I get a JWT token from the mock JWKS server with issuer "http://testbench:3001/token" and scope "add-scope" and store it as "scopedToken"
    And I set header "Authorization" to "Bearer ${CTX:scopedToken}"
    And I use the MCP Client to send a "tools/call" request for "add" to "${CTX:mcpContext}/mcp" declaring MCP version "2026-07-28"
    Then the response should be successful
    And the JSON response should have field "result"

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the MCP proxy "${CTX:mcpName}"
    Then the response should be successful

  # On gateway latest, mcp-authz decides a 2026-07-28 request from its Mcp-Method and Mcp-Name
  # headers and does not read the body. The upstream is the scripted MCP server: it ignores the
  # headers, answers every tool and records the tool each call ran, so a row can show whether the
  # body's tool (always add) really ran. The MCP client mirrors add into Mcp-Name itself; a row's
  # own Mcp-Name header replaces that value.
  Scenario Outline: mcp-authz decides a 2026-07-28 tool call by its Mcp-Name header (<case>)
    Given I generate a unique resource name from "mcp-authz-mirrored" and store it as "mcpName"
    And I generate a unique value from "mcp-authz-mirrored" and store it as "mcpDisplayName"
    And I generate a unique API version from "mcp-authz-mirrored" and store it as "mcpVersion"
    And I generate a unique API context from "/mcp-authz-mirrored" and store it as "mcpContext"
    And I generate a unique resource name from "mcp-authz-mirrored" and store it as "partition"
    When I create MCP proxy from "resources/templates/mcp.yaml" with values:
      | apiVersion        | ${CTX:gatewaySpecVersion}                                                                                                                                                      |
      | name              | ${CTX:mcpName}                                                                                                                                                                 |
      | displayName       | ${CTX:mcpDisplayName}                                                                                                                                                          |
      | version           | ${CTX:mcpVersion}                                                                                                                                                              |
      | context           | ${CTX:mcpContext}                                                                                                                                                              |
      | specVersion       | 2026-07-28                                                                                                                                                                     |
      | spec.upstream.url | http://testbench:3021/${CTX:partition}${CTX:gatewayMCPUpstreamPath}                                                                                                            |
      | spec.policies     | [{"name":"mcp-auth","version":"v1","params":{"issuers":["mock-jwks"]}},{"name":"mcp-authz","version":"v1","params":{"tools":[{"name":"add","scopes":{"allOf":["maz-all"]}}]}}] |
    Then the resource creation response should indicate successful deployment

    When I clear all headers
    And I send a "POST" request to "${CTX:mcpContext}/mcp" until status 401
    And I wait until the router can forward "${CTX:mcpContext}/mcp" to its upstream

    When I get a JWT token from the mock JWKS server with issuer "http://testbench:3001/token" and scope "<token scopes>" and store it as "token"
    And I set header "Authorization" to "Bearer ${CTX:token}"
    And I set header "Mcp-Name" to "<mcp name>"
    And I use the MCP Client to send a "tools/call" request for "add" to "${CTX:mcpContext}/mcp" declaring MCP version "2026-07-28"
    Then the response status code should be <status>

    When I clear all headers
    And I send a "GET" request to the "mcp-scripted" service at "/${CTX:partition}/test/requests"
    Then the response should be successful
    And the JSON response array "requests" should <add ran> an item with "tool" equal to "add"

    When I authenticate using basic auth as "admin"
    And I delete the MCP proxy "${CTX:mcpName}"
    Then the response should be successful

    Examples: the tool named in Mcp-Name decides
      | case                                       | mcp name        | token scopes | status | add ran     |
      # MAZ #45: add in the base64 form is still the protected tool; without the scope it is refused.
      | base64 add without the scope               | =?base64?YWRk?= | maz-none     | 403    | not contain |
      # MAZ #45: add in the base64 form with the scope runs.
      | base64 add with the scope                  | =?base64?YWRk?= | maz-all      | 200    | contain     |
      # MAZ #48: the header names echo, which no rule protects, so the body's add runs without the scope.
      | header names echo while the body calls add | echo            | maz-none     | 200    | contain     |
      # MAZ #48 (control): the same call with the header naming add is refused.
      | header names add                           | add             | maz-none     | 403    | not contain |

  # A 2026-07-28 request must mirror its method into Mcp-Method, and a tools/call, resources/read
  # or prompts/get must also mirror its name into Mcp-Name. Without them mcp-authz cannot tell
  # what is called, so it answers 400 before any rule or identity is looked at. mcp-authz runs
  # alone here: with mcp-auth in front, mcp-auth refuses the same requests first. mcp-authz does
  # not read the body of a 2026-07-28 request, so the bodies are kept short. No step removes a
  # header, so a row that leaves a mirrored header out sets the harmless X-Maz-Unused instead.
  Scenario Outline: A 2026-07-28 request without a usable Mcp-Method or Mcp-Name is refused (<case>)
    Given I generate a unique resource name from "mcp-authz-mirror-missing" and store it as "mcpName"
    And I generate a unique value from "mcp-authz-mirror-missing" and store it as "mcpDisplayName"
    And I generate a unique API version from "mcp-authz-mirror-missing" and store it as "mcpVersion"
    And I generate a unique API context from "/mcp-authz-mirror-missing" and store it as "mcpContext"
    When I create MCP proxy from "resources/templates/mcp.yaml" with values:
      | apiVersion        | ${CTX:gatewaySpecVersion}                                                                                                                                                                                                |
      | name              | ${CTX:mcpName}                                                                                                                                                                                                           |
      | displayName       | ${CTX:mcpDisplayName}                                                                                                                                                                                                    |
      | version           | ${CTX:mcpVersion}                                                                                                                                                                                                        |
      | context           | ${CTX:mcpContext}                                                                                                                                                                                                        |
      | specVersion       | 2026-07-28                                                                                                                                                                                                               |
      | spec.upstream.url | http://testbench:3009${CTX:gatewayMCPUpstreamPath}                                                                                                                                                                       |
      | spec.policies     | [{"name":"mcp-authz","version":"v1","params":{"tools":[{"name":"*","scopes":{"allOf":["maz-all"]}}],"resources":[{"name":"*","scopes":{"allOf":["maz-all"]}}],"prompts":[{"name":"*","scopes":{"allOf":["maz-all"]}}]}}] |
    Then the resource creation response should indicate successful deployment

    When I clear all headers
    And I set header "Content-Type" to "application/json"
    And I set header "Accept" to "application/json, text/event-stream"
    And I send a "POST" request to "${CTX:mcpContext}/mcp" until status 200 with body:
      """
      {"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"warmup","version":"1.0.0"}}}
      """

    When I set header "MCP-Protocol-Version" to "2026-07-28"
    And I set header "<header 1>" to "<value 1>"
    And I set header "<header 2>" to "<value 2>"
    And I use the MCP Client to send this request to "${CTX:mcpContext}/mcp":
      """
      <body>
      """
    Then the response status code should be <status>
    And the response body should contain "<message>"
    And the response header "WWW-Authenticate" should match pattern "error=\x22<error>\x22"
    And the response header "x-envoy-upstream-service-time" should not exist

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the MCP proxy "${CTX:mcpName}"
    Then the response should be successful

    Examples: mirrored headers
      | case                                 | header 1   | value 1        | header 2     | value 2        | body                                                                                          | status | error           | message                                                       |
      # MAZ #46, #47 (control): with both headers the rules apply, so the caller with no identity gets 401.
      | both headers                         | Mcp-Method | tools/call     | Mcp-Name     | add            | {"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"add"}}                        | 401    | invalid_token   | Unauthorized: authentication required for this MCP capability |
      # MAZ #46: no Mcp-Method.
      | no Mcp-Method                        | Mcp-Name   | add            | X-Maz-Unused | 1              | {"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"add"}}                        | 400    | invalid_request | Mcp-Method header is required                                 |
      # MAZ #47: a tools/call with no Mcp-Name.
      | tools/call with no Mcp-Name          | Mcp-Method | tools/call     | X-Maz-Unused | 1              | {"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"add"}}                        | 400    | invalid_request | Mcp-Name header is required for tools/call                    |
      # MAZ #47: an Mcp-Name in the base64 form whose content is not base64.
      | tools/call with an undecodable name  | Mcp-Method | tools/call     | Mcp-Name     | =?base64?***?= | {"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"add"}}                        | 400    | invalid_request | Mcp-Name header is required for tools/call                    |
      # MAZ #47: an Mcp-Name in the base64 form with nothing inside.
      | tools/call with an empty base64 name | Mcp-Method | tools/call     | Mcp-Name     | =?base64?=     | {"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"add"}}                        | 400    | invalid_request | Mcp-Name header is required for tools/call                    |
      # MAZ #47: a resources/read with no Mcp-Name.
      | resources/read with no Mcp-Name      | Mcp-Method | resources/read | X-Maz-Unused | 1              | {"jsonrpc":"2.0","id":1,"method":"resources/read","params":{"uri":"file:///docs/readme.txt"}} | 400    | invalid_request | Mcp-Name header is required for resources/read                |
      # MAZ #47: a prompts/get with no Mcp-Name.
      | prompts/get with no Mcp-Name         | Mcp-Method | prompts/get    | X-Maz-Unused | 1              | {"jsonrpc":"2.0","id":1,"method":"prompts/get","params":{"name":"greeting"}}                  | 400    | invalid_request | Mcp-Name header is required for prompts/get                   |

  # On gateway latest, an mcp-authz rejection carries a fault (a type and a code), which the gateway
  # records in analytics and hands to the API's fault policies. The fault policy here is
  # error-response-formatter with the canonical preset, which rewrites the client's body into the
  # fault's code and type, so the body shows the fault policy ran. Analytics records a rejected
  # request under the API's context, without /mcp. Every row sends a token with maz-none: mcp-auth
  # skips echo, so the echo row reaches mcp-authz with no identity, and the unreadable-body row runs
  # mcp-authz alone, because mcp-auth would refuse that body first.
  Scenario Outline: An mcp-authz rejection reaches analytics and the API's fault policies (<case>)
    Given I generate a unique resource name from "mcp-authz-fault" and store it as "mcpName"
    And I generate a unique value from "mcp-authz-fault" and store it as "mcpDisplayName"
    And I generate a unique API version from "mcp-authz-fault" and store it as "mcpVersion"
    And I generate a unique API context from "/mcp-authz-fault" and store it as "mcpContext"
    When I create MCP proxy from "resources/templates/mcp.yaml" with values:
      | apiVersion         | ${CTX:gatewaySpecVersion}                                                            |
      | name               | ${CTX:mcpName}                                                                       |
      | displayName        | ${CTX:mcpDisplayName}                                                                |
      | version            | ${CTX:mcpVersion}                                                                    |
      | context            | ${CTX:mcpContext}                                                                    |
      | specVersion        | 2025-06-18                                                                           |
      | spec.upstream.url  | http://testbench:3009${CTX:gatewayMCPUpstreamPath}                                   |
      | spec.policies      | <policies>                                                                           |
      | spec.faultPolicies | [{"name":"error-response-formatter","version":"v1","params":{"preset":"canonical"}}] |
    Then the resource creation response should indicate successful deployment

    When I clear all headers
    And I set header "Content-Type" to "application/json"
    And I set header "Accept" to "application/json, text/event-stream"
    And I send a "POST" request to "${CTX:mcpContext}/mcp" until status <ready> with body:
      """
      {"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"warmup","version":"1.0.0"}}}
      """
    And I wait until the router can forward "${CTX:mcpContext}/mcp" to its upstream
    # The warm-up's own event is recorded under the same path, so it is cleared first.
    And I wait for the analytics collector to settle
    And I reset the analytics collector

    When I clear all headers
    And I get a JWT token from the mock JWKS server with issuer "http://testbench:3001/token" and scope "maz-none" and store it as "token"
    And I set header "Authorization" to "Bearer ${CTX:token}"
    And I use the MCP Client to send this request to "${CTX:mcpContext}/mcp":
      """
      <request>
      """
    Then the response status code should be <status>
    And the JSON response field "code" should be "<code>"
    And the JSON response field "type" should be "<type>"
    And the latest analytics event for path "${CTX:mcpContext}" should have response status <status>
    And the latest analytics event for path "${CTX:mcpContext}" should have metadata field "error.type" with value "<type>"
    And the latest analytics event for path "${CTX:mcpContext}" should have metadata field "error.wso2ErrorCode" with value "<code>"
    And the latest analytics event for path "${CTX:mcpContext}" should have metadata field "error.policy" with value "mcp-authz"

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the MCP proxy "${CTX:mcpName}"
    Then the response should be successful

    Examples: one rejection of each kind
      | case            | policies                                                                                                                                                                                                     | ready | request                                                                                              | status | type           | code   |
      # MAZ #50: no identity reaches mcp-authz, an authentication failure.
      | no identity     | [{"name":"mcp-auth","version":"v1","params":{"issuers":["mock-jwks"],"tools":{"exceptions":["echo"]}}},{"name":"mcp-authz","version":"v1","params":{"tools":[{"name":"*","scopes":{"allOf":["maz-all"]}}]}}] | 401   | {"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{"message":"hi"}}} | 401    | authentication | 900902 |
      # MAZ #50: the token lacks the scope, an authorization failure.
      | scope missing   | [{"name":"mcp-auth","version":"v1","params":{"issuers":["mock-jwks"],"tools":{"exceptions":["echo"]}}},{"name":"mcp-authz","version":"v1","params":{"tools":[{"name":"*","scopes":{"allOf":["maz-all"]}}]}}] | 401   | {"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"add","arguments":{"a":40,"b":60}}}   | 403    | authorization  | 900910 |
      # MAZ #50: a body mcp-authz cannot read, a validation failure.
      | unreadable body | [{"name":"mcp-authz","version":"v1","params":{"tools":[{"name":"*","scopes":{"allOf":["maz-all"]}}]}}]                                                                                                       | 200   | {"jsonrpc":"2.0","id":1,"method":                                                                    | 400    | validation     | 960001 |
