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

@mcp-auth-latest-gateway
Feature: mcp-auth on gateways newer than 1.2.0
  As an API developer
  I want mcp-auth to decide a 2026-07-28 request by the capability its headers name, and to serve its protected-resource route for the spec versions a proxy declares
  So that modern MCP clients are protected per capability, and the route exists only where a declared version needs it

  # The runner of this file is gated to gateways newer than 1.2.0 in it-suite.yaml. Gateways 1.1.0
  # and 1.2.0 refuse an MCP proxy with specVersion 2026-07-28 and have no MCP resolver. A step that
  # says "declaring MCP version" sends a 2026-07-28 request, which mirrors the method and capability
  # name into the Mcp-Method and Mcp-Name headers. Gateways 1.1.0 and 1.2.0 also have no
  # specVersions list, which the protected-resource route scenario at the end declares.

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"

  # The exception list matches on the capability the request names, and on a modern request that
  # name arrives in a header rather than in the body the policy parses.
  Scenario: mcp-auth exempts a capability named by the mirrored header
    Given I generate a unique resource name from "mcp-auth-modern" and store it as "mcpName"
    And I generate a unique value from "mcp-auth-modern" and store it as "mcpDisplayName"
    And I generate a unique API version from "mcp-auth-modern" and store it as "mcpVersion"
    And I generate a unique API context from "/mcp-auth-modern" and store it as "mcpContext"
    When I create MCP proxy from "resources/templates/mcp.yaml" with values:
      | apiVersion        | ${CTX:gatewaySpecVersion} |
      | name              | ${CTX:mcpName}            |
      | displayName       | ${CTX:mcpDisplayName}     |
      | version           | ${CTX:mcpVersion}         |
      | context           | ${CTX:mcpContext}         |
      | specVersion       | 2026-07-28                |
      | spec.upstream.url | http://testbench:3009/mcp |
      | spec.policies     | [{"name":"mcp-auth","version":"v1","params":{"issuers":["mock-jwks"],"methods":{"enabled":false},"tools":{"exceptions":["echo"]}}}] |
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
    # The 401 is answered before the upstream, so also wait until the upstream is warm; this
    # reads only the router's state and sends nothing to the backend.
    And I wait until the router can forward "${CTX:mcpContext}/mcp" to its upstream
    # No basic-auth header is restored here: this route authenticates with mcp-auth, and a
    # Basic credential on the data path would be read as a bearer token and rejected, making
    # the exempt call below fail for a reason that has nothing to do with the exception list.
    And I clear all headers

    When I use the MCP Client to send a "tools/call" request for "echo" to "${CTX:mcpContext}/mcp" declaring MCP version "2026-07-28"
    Then the response should be successful
    And the JSON response should have field "result"

    When I use the MCP Client to send a "tools/call" request for "add" to "${CTX:mcpContext}/mcp" declaring MCP version "2026-07-28"
    Then the response status code should be 401

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the MCP proxy "${CTX:mcpName}"
    Then the response should be successful

  # An absent Mcp-Name would leave the policy matching its exception list against an empty
  # string, which matches nothing - and under methods.enabled false a non-match is an exemption.
  # So the request is refused rather than allowed through on a name nobody stated.
  Scenario: mcp-auth refuses a modern request that mirrors no capability name
    Given I generate a unique resource name from "mcp-auth-noname" and store it as "mcpName"
    And I generate a unique value from "mcp-auth-noname" and store it as "mcpDisplayName"
    And I generate a unique API version from "mcp-auth-noname" and store it as "mcpVersion"
    And I generate a unique API context from "/mcp-auth-noname" and store it as "mcpContext"
    When I create MCP proxy from "resources/templates/mcp.yaml" with values:
      | apiVersion        | ${CTX:gatewaySpecVersion} |
      | name              | ${CTX:mcpName}            |
      | displayName       | ${CTX:mcpDisplayName}     |
      | version           | ${CTX:mcpVersion}         |
      | context           | ${CTX:mcpContext}         |
      | specVersion       | 2026-07-28                |
      | spec.upstream.url | http://testbench:3009/mcp |
      | spec.policies     | [{"name":"mcp-auth","version":"v1","params":{"issuers":["mock-jwks"],"methods":{"enabled":false},"tools":{"exceptions":["echo"]}}}] |
    Then the response should be successful

    And I set header "Content-Type" to "application/json"
    And I set header "Accept" to "application/json, text/event-stream"
    And I set header "MCP-Protocol-Version" to "2026-07-28"
    And I set header "Mcp-Method" to "tools/call"
    # No Mcp-Name, which a conformant client would always send for tools/call.
    And I send a "POST" request to "${CTX:mcpContext}/mcp" until status 400 with body:
      """
      {"jsonrpc":"2.0","id":0,"method":"tools/call","params":{"name":"echo","arguments":{"message":"hi"},"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientInfo":{"name":"warmup","version":"1.0.0"},"io.modelcontextprotocol/clientCapabilities":{}}}}
      """
    Then the JSON response field "error.code" should be "-32020"
    # The gateway's own wording, and it names the policy's reason rather than the upstream's.
    And the response body should contain "Mcp-Name header is required for tools/call"

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the MCP proxy "${CTX:mcpName}"
    Then the response should be successful

  # The list is otherwise inert - the gateway stores it and validates its shape - except here:
  # the OAuth protected-resource route is synthesised when ANY declared revision is 2025-06-18
  # or later. So this is the one scenario where declaring a second version changes what the
  # data plane serves, and it is asserted by asking for the route rather than by reading config.
  #
  # It lives in this file because the route means nothing without mcp-auth: that policy is what
  # answers it, and this block is where a key manager is configured for it.
  Scenario Outline: The protected-resource route follows the declared spec versions (<reason>)
    Given I generate a unique resource name from "mcp-prm-<slug>" and store it as "mcpName"
    And I generate a unique value from "mcp-prm-<slug>" and store it as "mcpDisplayName"
    And I generate a unique API version from "mcp-prm-<slug>" and store it as "mcpVersion"
    And I generate a unique API context from "/mcp-prm-<slug>" and store it as "mcpContext"
    # A whole-spec override, because the canonical template carries the deprecated scalar and
    # declaring both forms is itself an error.
    When I create MCP proxy from "resources/templates/mcp.yaml" with values:
      | apiVersion  | ${CTX:gatewaySpecVersion} |
      | name        | ${CTX:mcpName}            |
      | displayName | Replaced                  |
      | version     | v1.0                      |
      | context     | /replaced                 |
      | specVersion | 2025-06-18                |
      | spec        | {"displayName":"${CTX:mcpDisplayName}","version":"${CTX:mcpVersion}","context":"${CTX:mcpContext}","specVersions":<versions>,"upstream":{"url":"http://testbench:3009/mcp"},"tools":[],"resources":[],"prompts":[],"policies":[{"name":"mcp-auth","version":"v1","params":{"issuers":["mock-jwks"]}}]} |
    Then the response should be successful

    # The proxy has to be live before an absent route means anything: a 404 is also what a
    # deployment that has not landed yet looks like. The /mcp route answering 401 - mcp-auth
    # challenging an unauthenticated call - is the proof that this proxy's routes are in place.
    And I set header "Content-Type" to "application/json"
    And I set header "Accept" to "application/json, text/event-stream"
    And I send a "POST" request to "${CTX:mcpContext}/mcp" until status 401 with body:
      """
      {"jsonrpc":"2.0","id":0,"method":"tools/list","params":{}}
      """
    And I clear all headers

    When I send a "GET" request to "${CTX:mcpContext}/.well-known/oauth-protected-resource" until status <status>
    Then the response status code should be <status>

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the MCP proxy "${CTX:mcpName}"
    Then the response should be successful

    Examples:
      | slug   | versions                       | status | reason                                     |
      | absent | ["2025-03-26"]                 | 404    | every declared revision predates the model |
      | one    | ["2025-03-26","2026-07-28"]    | 200    | one declared revision implements it        |
