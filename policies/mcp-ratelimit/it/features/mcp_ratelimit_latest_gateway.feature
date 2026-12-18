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

@mcp-ratelimit-latest-gateway
Feature: mcp-ratelimit on gateways newer than 1.2.0: mirrored headers, analytics and fault policies
  As an API developer
  I want mcp-ratelimit to count a 2026-07-28 request by the operation its headers name, and its rejections reported as faults
  So that modern MCP clients are limited per capability, and every rejection reaches analytics and my fault policies

  # The runner of this file is gated to gateways newer than 1.2.0 in it-suite.yaml. Gateway 1.2.0
  # refuses to deploy an MCP proxy with specVersion 2026-07-28, has no operation resolver, and
  # neither runs an API's fault policies nor records a policy's fault in analytics.
  #
  # A 2026-07-28 request mirrors its JSON-RPC method into the Mcp-Method header and, for tools/call,
  # resources/read and prompts/get, the tool name or resource URI into Mcp-Name. On such a request
  # mcp-ratelimit decides from these headers and does not read the body. Mcp-Name may be sent in
  # base64, as =?base64?<value>?=. A step that says "declaring MCP version" sends a 2026-07-28
  # request; the fault-policy scenario at the end sends handshake-era requests as well.
  #
  # A "# MRL #N" line above a scenario or an Examples row names the MRL sheet row it covers.

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"

  # The limit is per capability, so the policy has to know which one was invoked before it can
  # count. Counting is engine state carried across requests, which is why the third call is the
  # assertion rather than the first.
  # MRL #46 (plain Mcp-Name): a limited tool named in the mirrored headers is rejected past the limit.
  Scenario: mcp-ratelimit counts a tool named by the mirrored header
    Given I generate a unique resource name from "mcp-rl-modern" and store it as "mcpName"
    And I generate a unique value from "mcp-rl-modern" and store it as "mcpDisplayName"
    And I generate a unique API version from "mcp-rl-modern" and store it as "mcpVersion"
    And I generate a unique API context from "/mcp-rl-modern" and store it as "mcpContext"
    When I create MCP proxy from "resources/templates/mcp.yaml" with values:
      | apiVersion        | ${CTX:gatewaySpecVersion} |
      | name              | ${CTX:mcpName}            |
      | displayName       | ${CTX:mcpDisplayName}     |
      | version           | ${CTX:mcpVersion}         |
      | context           | ${CTX:mcpContext}         |
      | specVersion       | 2026-07-28                |
      | spec.upstream.url | http://testbench:3009${CTX:gatewayMCPUpstreamPath} |
      | spec.policies     | [{"name":"mcp-ratelimit","version":"v1","params":{"tools":[{"name":"add","limits":[{"limit":2,"duration":"1h"}]}]}}] |
    Then the response should be successful

    # The warm-up is an echo call, which no rule targets, so waiting for the route to come live
    # does not spend the add quota the scenario is about to measure.
    And I set header "Content-Type" to "application/json"
    And I set header "Accept" to "application/json, text/event-stream"
    And I set header "MCP-Protocol-Version" to "2026-07-28"
    And I set header "Mcp-Method" to "tools/call"
    And I set header "Mcp-Name" to "echo"
    And I send a "POST" request to "${CTX:mcpContext}/mcp" until status 200 with body:
      """
      {"jsonrpc":"2.0","id":0,"method":"tools/call","params":{"name":"echo","arguments":{"message":"warmup"},"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientInfo":{"name":"warmup","version":"1.0.0"},"io.modelcontextprotocol/clientCapabilities":{}}}}
      """
    And I clear all headers
    And I authenticate using basic auth as "admin"

    When I use the MCP Client to send a "tools/call" request for "add" to "${CTX:mcpContext}/mcp" declaring MCP version "2026-07-28"
    Then the response should be successful
    When I use the MCP Client to send a "tools/call" request for "add" to "${CTX:mcpContext}/mcp" declaring MCP version "2026-07-28"
    Then the response should be successful
    When I use the MCP Client to send a "tools/call" request for "add" to "${CTX:mcpContext}/mcp" declaring MCP version "2026-07-28"
    Then the response status code should be 429

    # A rule naming one tool must not count another, or the limit would be the route's rather
    # than the capability's.
    When I use the MCP Client to send a "tools/call" request for "echo" to "${CTX:mcpContext}/mcp" declaring MCP version "2026-07-28"
    Then the response should be successful

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the MCP proxy "${CTX:mcpName}"
    Then the response should be successful

  # The upstream is the scripted MCP server (testbench port 3021). It answers "ok" to a call for any
  # tool, never reads the mirrored headers, and records the tool each request's body names under
  # the scenario's own partition. The MCP server on port 3009 would not do: it refuses a request
  # whose Mcp-Name differs from its body, and it compares the base64 form without decoding it.
  # The GET that waits for the route is not counted, and the scripted server does not record it.
  # Every call's body names echo, which no rule limits, while its Mcp-Name names add; a header set
  # with "I set header" overrides the name the MCP Client step would mirror from the body. The rule
  # counts the first two calls under add (X-RateLimit-Remaining 1, then 0) and rejects the third
  # before it reaches the server (X-RateLimit-Quota names the add counter; the server's log holds
  # two echo calls). A last call turns this round: its body names add, whose counter is spent, and
  # its Mcp-Name names echo. It is allowed and carries no X-RateLimit headers, so the body's name is
  # not counted at all: the headers alone decide. Checking that the headers match the body is
  # mcp-spec-validation's job, not this policy's.
  Scenario Outline: mcp-ratelimit counts the tool the Mcp-Name header names (<case>)
    Given I generate a unique resource name from "mcp-rl-mirrored" and store it as "mcpName"
    And I generate a unique value from "mcp-rl-mirrored" and store it as "mcpDisplayName"
    And I generate a unique API version from "mcp-rl-mirrored" and store it as "mcpVersion"
    And I generate a unique API context from "/mcp-rl-mirrored" and store it as "mcpContext"
    And I generate a unique resource name from "mcp-rl-mirrored" and store it as "partition"
    When I create MCP proxy from "resources/templates/mcp.yaml" with values:
      | apiVersion        | ${CTX:gatewaySpecVersion} |
      | name              | ${CTX:mcpName}            |
      | displayName       | ${CTX:mcpDisplayName}     |
      | version           | ${CTX:mcpVersion}         |
      | context           | ${CTX:mcpContext}         |
      | specVersion       | 2026-07-28                |
      | spec.upstream.url | http://testbench:3021/${CTX:partition}${CTX:gatewayMCPUpstreamPath} |
      | spec.policies     | [{"name":"mcp-ratelimit","version":"v1","params":{"tools":[{"name":"add","limits":[{"limit":2,"duration":"1h"}]}]}}] |
    Then the response should be successful
    And I send a "GET" request to "${CTX:mcpContext}/mcp" until status 405

    When I set header "Mcp-Name" to "<header name>"
    And I use the MCP Client to send a "tools/call" request for "echo" to "${CTX:mcpContext}/mcp" declaring MCP version "2026-07-28"
    Then the response should be successful
    And the JSON response field "result.content[0].text" should be "ok"
    And the response header "X-RateLimit-Remaining" should be "1"
    When I use the MCP Client to send a "tools/call" request for "echo" to "${CTX:mcpContext}/mcp" declaring MCP version "2026-07-28"
    Then the response should be successful
    And the response header "X-RateLimit-Remaining" should be "0"
    When I use the MCP Client to send a "tools/call" request for "echo" to "${CTX:mcpContext}/mcp" declaring MCP version "2026-07-28"
    Then the response status code should be 429
    And the response header "X-RateLimit-Quota" should be "mcp-tools-0-add"
    And the response header "x-envoy-upstream-service-time" should not exist

    When I clear all headers
    And I send a "GET" request to the "mcp-scripted" service at "/${CTX:partition}/test/requests"
    Then the response should be successful
    And the JSON response array field "requests" should have 2 items
    And the JSON response array "requests" should contain an item with "tool" equal to "echo"
    And the JSON response array "requests" should not contain an item with "tool" equal to "add"

    # The other way round: the body names add, whose counter is spent, and Mcp-Name names echo.
    When I set header "Mcp-Name" to "echo"
    And I use the MCP Client to send a "tools/call" request for "add" to "${CTX:mcpContext}/mcp" declaring MCP version "2026-07-28"
    Then the response should be successful
    And the JSON response field "result.content[0].text" should be "ok"
    And the response header "X-RateLimit-Remaining" should not exist

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the MCP proxy "${CTX:mcpName}"
    Then the response should be successful

    Examples: the name in Mcp-Name decides
      | case              | header name     |
      # MRL #46: add named in base64 in Mcp-Name is counted as add, whatever the body names; the
      # third call is rejected with 429.
      | add in base64     | =?base64?YWRk?= |
      # MRL #46: add named in plain text in Mcp-Name is counted as add, whatever the body names; the
      # third call is rejected with 429.
      | add in plain text | add             |

  # MRL #47: a 2026-07-28 request without Mcp-Method, or a tools/call, resources/read or prompts/get
  # without a usable Mcp-Name, is refused by the policy with 400 and JSON-RPC error -32020, whose
  # message names the missing header. The request never reaches the MCP server. Each request sets
  # its headers itself and sends its body as written, so a header can be left out. The rule allows
  # one add call per 1h; the add call at the end is still allowed and leaves 0 calls, so none of the
  # refused requests was counted.
  Scenario: mcp-ratelimit refuses a 2026-07-28 request whose mirrored headers do not name the operation
    Given I generate a unique resource name from "mcp-rl-headers" and store it as "mcpName"
    And I generate a unique value from "mcp-rl-headers" and store it as "mcpDisplayName"
    And I generate a unique API version from "mcp-rl-headers" and store it as "mcpVersion"
    And I generate a unique API context from "/mcp-rl-headers" and store it as "mcpContext"
    When I create MCP proxy from "resources/templates/mcp.yaml" with values:
      | apiVersion        | ${CTX:gatewaySpecVersion} |
      | name              | ${CTX:mcpName}            |
      | displayName       | ${CTX:mcpDisplayName}     |
      | version           | ${CTX:mcpVersion}         |
      | context           | ${CTX:mcpContext}         |
      | specVersion       | 2026-07-28                |
      | spec.upstream.url | http://testbench:3009${CTX:gatewayMCPUpstreamPath} |
      | spec.policies     | [{"name":"mcp-ratelimit","version":"v1","params":{"tools":[{"name":"add","limits":[{"limit":1,"duration":"1h"}]}]}}] |
    Then the response should be successful
    And I send a "GET" request to "${CTX:mcpContext}/mcp" until status 405

    # No Mcp-Method.
    When I clear all headers
    And I set header "MCP-Protocol-Version" to "2026-07-28"
    And I set header "Mcp-Name" to "add"
    And I use the MCP Client to send this request to "${CTX:mcpContext}/mcp":
      """
      {"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"add","arguments":{"a":40,"b":60},"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientInfo":{"name":"framework-client","version":"1.0.0"},"io.modelcontextprotocol/clientCapabilities":{}}}}
      """
    Then the response status code should be 400
    And the response header "x-envoy-upstream-service-time" should not exist
    And the response should match the expected error response "mcp-ratelimit-missing-mcp-method"

    # A tools/call without Mcp-Name.
    When I clear all headers
    And I set header "MCP-Protocol-Version" to "2026-07-28"
    And I set header "Mcp-Method" to "tools/call"
    And I use the MCP Client to send this request to "${CTX:mcpContext}/mcp":
      """
      {"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"add","arguments":{"a":40,"b":60},"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientInfo":{"name":"framework-client","version":"1.0.0"},"io.modelcontextprotocol/clientCapabilities":{}}}}
      """
    Then the response status code should be 400
    And the response header "x-envoy-upstream-service-time" should not exist
    And the response should match the expected error response "mcp-ratelimit-missing-mcp-name-tools-call"

    # A tools/call whose Mcp-Name has the base64 form but will not decode: the policy treats it
    # as missing, so the answer is the same as above.
    When I set header "Mcp-Name" to "=?base64?not-valid-base64!?="
    And I use the MCP Client to send this request to "${CTX:mcpContext}/mcp":
      """
      {"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"add","arguments":{"a":40,"b":60},"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientInfo":{"name":"framework-client","version":"1.0.0"},"io.modelcontextprotocol/clientCapabilities":{}}}}
      """
    Then the response status code should be 400
    And the response header "x-envoy-upstream-service-time" should not exist
    And the response should match the expected error response "mcp-ratelimit-missing-mcp-name-tools-call"

    # A resources/read without Mcp-Name.
    When I clear all headers
    And I set header "MCP-Protocol-Version" to "2026-07-28"
    And I set header "Mcp-Method" to "resources/read"
    And I use the MCP Client to send this request to "${CTX:mcpContext}/mcp":
      """
      {"jsonrpc":"2.0","id":6,"method":"resources/read","params":{"uri":"test://static/resource/1","_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientInfo":{"name":"framework-client","version":"1.0.0"},"io.modelcontextprotocol/clientCapabilities":{}}}}
      """
    Then the response status code should be 400
    And the response header "x-envoy-upstream-service-time" should not exist
    And the response should match the expected error response "mcp-ratelimit-missing-mcp-name-resources-read"

    # A prompts/get without Mcp-Name.
    When I set header "Mcp-Method" to "prompts/get"
    And I use the MCP Client to send this request to "${CTX:mcpContext}/mcp":
      """
      {"jsonrpc":"2.0","id":6,"method":"prompts/get","params":{"name":"simple_prompt","_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientInfo":{"name":"framework-client","version":"1.0.0"},"io.modelcontextprotocol/clientCapabilities":{}}}}
      """
    Then the response status code should be 400
    And the response header "x-envoy-upstream-service-time" should not exist
    And the response should match the expected error response "mcp-ratelimit-missing-mcp-name-prompts-get"

    # The add call with both headers is counted and allowed: none of the requests above was counted.
    When I clear all headers
    And I use the MCP Client to send a "tools/call" request for "add" to "${CTX:mcpContext}/mcp" declaring MCP version "2026-07-28"
    Then the response should be successful
    And the response header "X-RateLimit-Remaining" should be "0"

    When I authenticate using basic auth as "admin"
    And I delete the MCP proxy "${CTX:mcpName}"
    Then the response should be successful

  # MRL #48: each rejection carries a fault, which gateway latest records in analytics and hands to
  # the API's fault policies. The fault policy here is error-response-formatter with the canonical
  # preset, which rewrites the client's body into the fault's code, message and type; a body with
  # the fault's code and type shows that the fault policy ran for that rejection. The 429s are
  # throttling faults (900800) and the 400s validation faults: 960001 for a body that is not JSON,
  # 960004 for a mirrored header. Analytics records every request here under the API's context,
  # without /mcp, so the collector is emptied before each rejection and then holds only its event.
  # The limit is 1 call per 24h, not per 1h: the waits for the collector put several seconds between
  # the first call and the last 429, and a window that follows the clock resets at every full hour,
  # while a 24h window resets only at midnight UTC.
  # Differs from the sheet, which says every rejection above: this test sends six, one of each cause.
  # Left out, each with the same fault code and type as a rejection here (lab, gateway latest): a 429
  # for a name sent in base64; the 429s that onRateLimitExceeded reshapes (sheet rows 33-35); a
  # resources/read or prompts/get without Mcp-Name. The rejections of sheet rows 44 and 45 wait for
  # the team's decision on those rows.
  Scenario: mcp-ratelimit rejections reach analytics and the API's fault policies
    Given I generate a unique resource name from "mcp-rl-fault" and store it as "mcpName"
    And I generate a unique value from "mcp-rl-fault" and store it as "mcpDisplayName"
    And I generate a unique API version from "mcp-rl-fault" and store it as "mcpVersion"
    And I generate a unique API context from "/mcp-rl-fault" and store it as "mcpContext"
    When I create MCP proxy from "resources/templates/mcp.yaml" with values:
      | apiVersion         | ${CTX:gatewaySpecVersion}                                                            |
      | name               | ${CTX:mcpName}                                                                       |
      | displayName        | ${CTX:mcpDisplayName}                                                                |
      | version            | ${CTX:mcpVersion}                                                                    |
      | context            | ${CTX:mcpContext}                                                                    |
      | specVersion        | 2026-07-28                                                                           |
      | spec.upstream.url  | http://testbench:3009${CTX:gatewayMCPUpstreamPath}                                   |
      | spec.policies      | [{"name":"mcp-ratelimit","version":"v1","params":{"tools":[{"name":"add","limits":[{"limit":1,"duration":"24h"}]}]}}] |
      | spec.faultPolicies | [{"name":"error-response-formatter","version":"v1","params":{"preset":"canonical"}}] |
    Then the response should be successful
    And I send a "GET" request to "${CTX:mcpContext}/mcp" until status 405

    # The one add call the rule allows.
    When I clear all headers
    And I use the MCP Client to send "add" tools/call request to "${CTX:mcpContext}/mcp"
    Then the response should be successful

    # A 429 to a handshake-style call.
    When I wait for the analytics collector to settle
    And I reset the analytics collector
    And I use the MCP Client to send "add" tools/call request to "${CTX:mcpContext}/mcp"
    Then the response status code should be 429
    And the JSON response field "code" should be "900800"
    And the JSON response field "type" should be "throttling"
    And the latest analytics event for path "${CTX:mcpContext}" should have response status 429
    And the latest analytics event for path "${CTX:mcpContext}" should have metadata field "error.type" with value "throttling"
    And the latest analytics event for path "${CTX:mcpContext}" should have metadata field "error.wso2ErrorCode" with value "900800"
    And the latest analytics event for path "${CTX:mcpContext}" should have metadata field "error.policy" with value "mcp-ratelimit"

    # A 429 to a call that names add in its mirrored headers (MRL #46).
    When I wait for the analytics collector to settle
    And I reset the analytics collector
    And I use the MCP Client to send a "tools/call" request for "add" to "${CTX:mcpContext}/mcp" declaring MCP version "2026-07-28"
    Then the response status code should be 429
    And the JSON response field "code" should be "900800"
    And the JSON response field "type" should be "throttling"
    And the latest analytics event for path "${CTX:mcpContext}" should have response status 429
    And the latest analytics event for path "${CTX:mcpContext}" should have metadata field "error.type" with value "throttling"
    And the latest analytics event for path "${CTX:mcpContext}" should have metadata field "error.wso2ErrorCode" with value "900800"
    And the latest analytics event for path "${CTX:mcpContext}" should have metadata field "error.policy" with value "mcp-ratelimit"

    # A 400 to a handshake-style body that is not valid JSON (MRL #43).
    When I wait for the analytics collector to settle
    And I reset the analytics collector
    And I use the MCP Client to send this request to "${CTX:mcpContext}/mcp":
      """
      {"jsonrpc":"2.0","id":7,"method":"tools/call","params":
      """
    Then the response status code should be 400
    And the JSON response field "code" should be "960001"
    And the JSON response field "type" should be "validation"
    And the latest analytics event for path "${CTX:mcpContext}" should have response status 400
    And the latest analytics event for path "${CTX:mcpContext}" should have metadata field "error.type" with value "validation"
    And the latest analytics event for path "${CTX:mcpContext}" should have metadata field "error.wso2ErrorCode" with value "960001"
    And the latest analytics event for path "${CTX:mcpContext}" should have metadata field "error.policy" with value "mcp-ratelimit"

    # A 400 to a 2026-07-28 request without Mcp-Method (MRL #47).
    When I wait for the analytics collector to settle
    And I reset the analytics collector
    And I set header "MCP-Protocol-Version" to "2026-07-28"
    And I set header "Mcp-Name" to "add"
    And I use the MCP Client to send this request to "${CTX:mcpContext}/mcp":
      """
      {"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"add","arguments":{"a":40,"b":60},"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientInfo":{"name":"framework-client","version":"1.0.0"},"io.modelcontextprotocol/clientCapabilities":{}}}}
      """
    Then the response status code should be 400
    And the JSON response field "code" should be "960004"
    And the JSON response field "type" should be "validation"
    And the latest analytics event for path "${CTX:mcpContext}" should have response status 400
    And the latest analytics event for path "${CTX:mcpContext}" should have metadata field "error.type" with value "validation"
    And the latest analytics event for path "${CTX:mcpContext}" should have metadata field "error.wso2ErrorCode" with value "960004"
    And the latest analytics event for path "${CTX:mcpContext}" should have metadata field "error.policy" with value "mcp-ratelimit"

    # A 400 to a 2026-07-28 tools/call without Mcp-Name (MRL #47).
    When I wait for the analytics collector to settle
    And I reset the analytics collector
    And I clear all headers
    And I set header "MCP-Protocol-Version" to "2026-07-28"
    And I set header "Mcp-Method" to "tools/call"
    And I use the MCP Client to send this request to "${CTX:mcpContext}/mcp":
      """
      {"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"add","arguments":{"a":40,"b":60},"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientInfo":{"name":"framework-client","version":"1.0.0"},"io.modelcontextprotocol/clientCapabilities":{}}}}
      """
    Then the response status code should be 400
    And the JSON response field "code" should be "960004"
    And the JSON response field "type" should be "validation"
    And the latest analytics event for path "${CTX:mcpContext}" should have response status 400
    And the latest analytics event for path "${CTX:mcpContext}" should have metadata field "error.type" with value "validation"
    And the latest analytics event for path "${CTX:mcpContext}" should have metadata field "error.wso2ErrorCode" with value "960004"
    And the latest analytics event for path "${CTX:mcpContext}" should have metadata field "error.policy" with value "mcp-ratelimit"

    # A 400 to a 2026-07-28 tools/call whose Mcp-Name will not decode (MRL #47).
    When I wait for the analytics collector to settle
    And I reset the analytics collector
    And I set header "Mcp-Name" to "=?base64?not-valid-base64!?="
    And I use the MCP Client to send this request to "${CTX:mcpContext}/mcp":
      """
      {"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"add","arguments":{"a":40,"b":60},"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientInfo":{"name":"framework-client","version":"1.0.0"},"io.modelcontextprotocol/clientCapabilities":{}}}}
      """
    Then the response status code should be 400
    And the JSON response field "code" should be "960004"
    And the JSON response field "type" should be "validation"
    And the latest analytics event for path "${CTX:mcpContext}" should have response status 400
    And the latest analytics event for path "${CTX:mcpContext}" should have metadata field "error.type" with value "validation"
    And the latest analytics event for path "${CTX:mcpContext}" should have metadata field "error.wso2ErrorCode" with value "960004"
    And the latest analytics event for path "${CTX:mcpContext}" should have metadata field "error.policy" with value "mcp-ratelimit"

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the MCP proxy "${CTX:mcpName}"
    Then the response should be successful
