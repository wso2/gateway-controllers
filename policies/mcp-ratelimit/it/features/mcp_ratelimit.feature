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

@mcp-ratelimit-policy
Feature: MCP proxies throttled by mcp-ratelimit
  As an API developer
  I want mcp-ratelimit to count calls per capability rather than per route
  So that one heavily used tool cannot exhaust the quota of every other one

  # Both protocol eras are here, and deliberately so: this policy's whole behaviour should be
  # readable in one place. A scenario whose steps say "declaring MCP version" sends a 2026-07-28
  # request, which mirrors the method and capability name into headers; the others send
  # handshake-era requests, which mirror nothing.
  #
  # The handshake-era scenarios run on gateways 1.1.0, 1.2.0 and latest: they build their upstream
  # URL with ${CTX:gatewayMCPUpstreamPath}. The modern scenario needs the operation resolver, which
  # no released 1.2.0 carries, so it starts with a gateway-version step and runs on latest only.
  #
  # A "# MRL #N" line above a scenario or an Examples row names the MRL sheet row it covers.

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"

  # MRL #1: a tool rule with a name, a limit and a duration deploys.
  # MRL #7: the calls within the limit reach the MCP server; the next one is rejected with 429.
  # MRL #10: an allowed call carries the limit and the number of calls left.
  # MRL #13: a tool without a rule is still allowed after another tool's limit is reached.
  @gateway-v1.2
  Scenario: An MCP proxy with mcp-ratelimit throttles a specific tool
    Given I generate a unique resource name from "mcp-ratelimit-tool" and store it as "mcpName"
    And I generate a unique value from "mcp-ratelimit-tool" and store it as "mcpDisplayName"
    And I generate a unique API version from "mcp-ratelimit-tool" and store it as "mcpVersion"
    And I generate a unique API context from "/mcp-ratelimit-tool" and store it as "mcpContext"
    When I create MCP proxy from "resources/templates/mcp.yaml" with values:
      | apiVersion        | ${CTX:gatewaySpecVersion} |
      | name              | ${CTX:mcpName}                    |
      | displayName       | ${CTX:mcpDisplayName}             |
      | version           | ${CTX:mcpVersion}                 |
      | context           | ${CTX:mcpContext}                 |
      | specVersion       | 2025-06-18                         |
      | spec.upstream.url | http://testbench:3009${CTX:gatewayMCPUpstreamPath} |
      | spec.policies     | [{"name":"mcp-ratelimit","version":"v1","params":{"tools":[{"name":"add","limits":[{"limit":2,"duration":"1h"}]}]}}] |
    Then the response should be successful

    And I set header "Content-Type" to "application/json"
    And I set header "Accept" to "application/json, text/event-stream"
    And I send a "POST" request to "${CTX:mcpContext}/mcp" until status 200 with body:
      """
      {"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"warmup","version":"1.0.0"}}}
      """

    # First two "add" calls are within the limit and carry rate-limit headers
    When I use the MCP Client to send "add" tools/call request to "${CTX:mcpContext}/mcp"
    Then the response should be successful
    And the JSON response field "result.content[0].text" should contain "The sum of 40 and 60 is 100."
    And the response header "X-RateLimit-Limit" should be "2"
    And the response header "X-RateLimit-Remaining" should be "1"
    And the response header "RateLimit-Policy" should exist
    And the response header "Retry-After" should not exist

    When I use the MCP Client to send "add" tools/call request to "${CTX:mcpContext}/mcp"
    Then the response should be successful
    And the JSON response field "result.content[0].text" should contain "The sum of 40 and 60 is 100."

    # Third "add" call exceeds the limit and is throttled
    When I use the MCP Client to send "add" tools/call request to "${CTX:mcpContext}/mcp"
    Then the response status code should be 429
    And the response should be valid JSON
    And the JSON response field "error.code" should be "-32000"
    And the response header "X-RateLimit-Limit" should be "2"
    And the response header "X-RateLimit-Remaining" should be "0"
    And the response header "Retry-After" should exist

    # A different tool ("echo") has its own counter and is not affected
    When I use the MCP Client to send "echo" tools/call request to "${CTX:mcpContext}/mcp"
    Then the response should be successful
    And the JSON response field "result.content[0].text" should contain "Hello, World!"

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the MCP proxy "${CTX:mcpName}"
    Then the response should be successful

  # MRL #24: a method rule on tools/list rejects the call past its limit with 429.
  @gateway-v1.2
  Scenario: An MCP proxy with mcp-ratelimit throttles a JSON-RPC method
    Given I generate a unique resource name from "mcp-ratelimit-method" and store it as "mcpName"
    And I generate a unique value from "mcp-ratelimit-method" and store it as "mcpDisplayName"
    And I generate a unique API version from "mcp-ratelimit-method" and store it as "mcpVersion"
    And I generate a unique API context from "/mcp-ratelimit-method" and store it as "mcpContext"
    When I create MCP proxy from "resources/templates/mcp.yaml" with values:
      | apiVersion        | ${CTX:gatewaySpecVersion} |
      | name              | ${CTX:mcpName}                    |
      | displayName       | ${CTX:mcpDisplayName}             |
      | version           | ${CTX:mcpVersion}                 |
      | context           | ${CTX:mcpContext}                 |
      | specVersion       | 2025-06-18                         |
      | spec.upstream.url | http://testbench:3009${CTX:gatewayMCPUpstreamPath} |
      | spec.policies     | [{"name":"mcp-ratelimit","version":"v1","params":{"methods":[{"name":"tools/list","limits":[{"limit":2,"duration":"1h"}]}]}}] |
    Then the response should be successful

    And I set header "Content-Type" to "application/json"
    And I set header "Accept" to "application/json, text/event-stream"
    And I send a "POST" request to "${CTX:mcpContext}/mcp" until status 200 with body:
      """
      {"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"warmup","version":"1.0.0"}}}
      """

    # First two tools/list calls are within the limit and carry rate-limit headers
    When I use the MCP Client to send a tools/list request to "${CTX:mcpContext}/mcp"
    Then the response should be successful
    And the JSON response should have field "result"
    And the response header "X-RateLimit-Limit" should be "2"
    And the response header "X-RateLimit-Remaining" should be "1"
    And the response header "RateLimit-Policy" should exist
    And the response header "Retry-After" should not exist

    When I use the MCP Client to send a tools/list request to "${CTX:mcpContext}/mcp"
    Then the response should be successful
    And the JSON response should have field "result"

    # Third tools/list call exceeds the limit and is throttled
    When I use the MCP Client to send a tools/list request to "${CTX:mcpContext}/mcp"
    Then the response status code should be 429
    And the response should be valid JSON
    And the JSON response field "error.code" should be "-32000"
    And the response header "X-RateLimit-Limit" should be "2"
    And the response header "X-RateLimit-Remaining" should be "0"
    And the response header "Retry-After" should exist

    # A different method (tools/call) is not affected by the tools/list limit
    When I use the MCP Client to send "add" tools/call request to "${CTX:mcpContext}/mcp"
    Then the response should be successful
    And the JSON response field "result.content[0].text" should contain "The sum of 40 and 60 is 100."

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the MCP proxy "${CTX:mcpName}"
    Then the response should be successful

  # The limit is per capability, so the policy has to know which one was invoked before it can
  # count. Counting is engine state carried across requests, which is why the third call is the
  # assertion rather than the first.
  # MRL #46 (plain Mcp-Name): a limited tool named in the mirrored headers is rejected past the limit.
  Scenario: mcp-ratelimit counts a tool named by the mirrored header
    Given the gateway version satisfies ">1.2.0"
    And I generate a unique resource name from "mcp-rl-modern" and store it as "mcpName"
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

  # ---- What a rule counts ---------------------------------------------------------------------
  #
  # The scenarios below run on every gateway. Each one waits for its route with tools/list, which
  # none of their rules counts on the counter under test, so the wait never spends that counter.
  # Every limit uses a 1h window. Windows follow the clock, so a 1h one resets only at the top of a
  # UTC hour, which a scenario's counted calls are very unlikely to cross. A call that reached the
  # MCP server carries Envoy's x-envoy-upstream-service-time header; a rejected call does not.

  # The first two calls reach the MCP server and spend the rule's counter (Remaining 1, then 0);
  # the third is rejected before the server sees it. The 429 echoes the client's id (null for a
  # notification, which has none), and X-RateLimit-Quota names the counter that rejected it.
  Scenario Outline: A <section> rule rejects the call past its limit (<case>)
    Given I generate a unique resource name from "mcp-rl-counted" and store it as "mcpName"
    And I generate a unique value from "mcp-rl-counted" and store it as "mcpDisplayName"
    And I generate a unique API version from "mcp-rl-counted" and store it as "mcpVersion"
    And I generate a unique API context from "/mcp-rl-counted" and store it as "mcpContext"
    When I create MCP proxy from "resources/templates/mcp.yaml" with values:
      | apiVersion        | ${CTX:gatewaySpecVersion} |
      | name              | ${CTX:mcpName}            |
      | displayName       | ${CTX:mcpDisplayName}     |
      | version           | ${CTX:mcpVersion}         |
      | context           | ${CTX:mcpContext}         |
      | specVersion       | 2025-06-18                |
      | spec.upstream.url | http://testbench:3009${CTX:gatewayMCPUpstreamPath} |
      | spec.policies     | [{"name":"mcp-ratelimit","version":"v1","params":{"<section>":[{"name":"<rule>","limits":[{"limit":2,"duration":"1h"}]}]}}] |
    Then the response should be successful

    And I set header "Content-Type" to "application/json"
    And I set header "Accept" to "application/json, text/event-stream"
    And I send a "POST" request to "${CTX:mcpContext}/mcp" until status 200 with body:
      """
      {"jsonrpc":"2.0","id":0,"method":"tools/list","params":{}}
      """

    When I use the MCP Client to send this request to "${CTX:mcpContext}/mcp":
      """
      <request>
      """
    Then the response status code should be <allowed status>
    And the response header "x-envoy-upstream-service-time" should exist
    And the response header "X-RateLimit-Remaining" should be "1"

    When I use the MCP Client to send this request to "${CTX:mcpContext}/mcp":
      """
      <request>
      """
    Then the response status code should be <allowed status>
    And the response header "x-envoy-upstream-service-time" should exist
    And the response header "X-RateLimit-Remaining" should be "0"

    When I use the MCP Client to send this request to "${CTX:mcpContext}/mcp":
      """
      <request>
      """
    Then the response status code should be 429
    And the response header "x-envoy-upstream-service-time" should not exist
    And the JSON response field "error.code" should be "-32000"
    And the JSON response field "id" should be "<rejected id>"
    And the response header "X-RateLimit-Quota" should be "<quota>"

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the MCP proxy "${CTX:mcpName}"
    Then the response should be successful

    Examples: a rule and a call it counts
      | case                       | section   | rule                    | request                                                                                                                                                  | allowed status | rejected id | quota                                   |
      # MRL #20: a resource rule on one URI; the third read of that URI is rejected with 429.
      | resource URI               | resources | file:///docs/readme.txt | {"jsonrpc":"2.0","id":7,"method":"resources/read","params":{"uri":"file:///docs/readme.txt"}}                                                            | 200            | 7           | mcp-resources-0-file:///docs/readme.txt |
      # MRL #21: a prompt rule on one prompt; the third get of that prompt is rejected with 429.
      | prompt name                | prompts   | greeting                | {"jsonrpc":"2.0","id":7,"method":"prompts/get","params":{"name":"greeting","arguments":{"name":"Ada"}}}                                                  | 200            | 7           | mcp-prompts-0-greeting                  |
      # MRL #26: a method rule on initialize counts initialize like any other method.
      | initialize                 | methods   | initialize              | {"jsonrpc":"2.0","id":7,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"mrl","version":"1.0.0"}}} | 200            | 7           | mcp-methods-0-initialize                |
      # MRL #26: a method rule on ping counts ping.
      | ping                       | methods   | ping                    | {"jsonrpc":"2.0","id":7,"method":"ping"}                                                                                                                 | 200            | 7           | mcp-methods-0-ping                      |
      # MRL #26: a "*" method rule counts notifications too, each method on its own counter.
      | every method, notification | methods   | *                       | {"jsonrpc":"2.0","method":"notifications/initialized"}                                                                                                   | 202            | null        | mcp-methods-0-notifications/initialized |

  # MRL #23: a methods rule on tools/call counts calls to every tool on one counter.
  # A per-tool counter would let the fourth call through, because it goes to echo, which has been
  # called only once.
  Scenario: A methods rule on tools/call counts calls to every tool together
    Given I generate a unique resource name from "mcp-rl-tools-call" and store it as "mcpName"
    And I generate a unique value from "mcp-rl-tools-call" and store it as "mcpDisplayName"
    And I generate a unique API version from "mcp-rl-tools-call" and store it as "mcpVersion"
    And I generate a unique API context from "/mcp-rl-tools-call" and store it as "mcpContext"
    When I create MCP proxy from "resources/templates/mcp.yaml" with values:
      | apiVersion        | ${CTX:gatewaySpecVersion} |
      | name              | ${CTX:mcpName}            |
      | displayName       | ${CTX:mcpDisplayName}     |
      | version           | ${CTX:mcpVersion}         |
      | context           | ${CTX:mcpContext}         |
      | specVersion       | 2025-06-18                |
      | spec.upstream.url | http://testbench:3009${CTX:gatewayMCPUpstreamPath} |
      | spec.policies     | [{"name":"mcp-ratelimit","version":"v1","params":{"methods":[{"name":"tools/call","limits":[{"limit":3,"duration":"1h"}]}]}}] |
    Then the response should be successful

    And I set header "Content-Type" to "application/json"
    And I set header "Accept" to "application/json, text/event-stream"
    And I send a "POST" request to "${CTX:mcpContext}/mcp" until status 200 with body:
      """
      {"jsonrpc":"2.0","id":0,"method":"tools/list","params":{}}
      """

    # Three different tools, one counter: Remaining falls 2, 1, 0.
    When I use the MCP Client to send "add" tools/call request to "${CTX:mcpContext}/mcp"
    Then the response should be successful
    And the JSON response field "result.content[0].text" should contain "The sum of 40 and 60 is 100."
    And the response header "X-RateLimit-Remaining" should be "2"

    When I use the MCP Client to send "echo" tools/call request to "${CTX:mcpContext}/mcp"
    Then the response should be successful
    And the JSON response field "result.content[0].text" should contain "Hello, World!"
    And the response header "X-RateLimit-Remaining" should be "1"

    When I use the MCP Client to send "headers" tools/call request to "${CTX:mcpContext}/mcp"
    Then the response should be successful
    And the response header "x-envoy-upstream-service-time" should exist
    And the response header "X-RateLimit-Remaining" should be "0"

    When I use the MCP Client to send "echo" tools/call request to "${CTX:mcpContext}/mcp"
    Then the response status code should be 429
    And the JSON response field "error.code" should be "-32000"
    And the response header "X-RateLimit-Quota" should be "mcp-methods-0-tools/call"

    # The rule names tools/call only, so another method still passes.
    When I use the MCP Client to send a tools/list request to "${CTX:mcpContext}/mcp"
    Then the response should be successful
    And the response header "X-RateLimit-Limit" should not exist

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the MCP proxy "${CTX:mcpName}"
    Then the response should be successful

  # The "control" call is one the rule does name. Its first attempt spends the limit of 1, which
  # shows the rule is in force before the other calls. The "uncounted" call then reaches the MCP
  # server three times with no X-RateLimit headers, which the policy adds to every call a rule
  # counts. The control call's second attempt is then rejected: the rule was in force throughout.
  Scenario Outline: A rule does not count a call it does not name (<case>)
    Given I generate a unique resource name from "mcp-rl-not-counted" and store it as "mcpName"
    And I generate a unique value from "mcp-rl-not-counted" and store it as "mcpDisplayName"
    And I generate a unique API version from "mcp-rl-not-counted" and store it as "mcpVersion"
    And I generate a unique API context from "/mcp-rl-not-counted" and store it as "mcpContext"
    When I create MCP proxy from "resources/templates/mcp.yaml" with values:
      | apiVersion        | ${CTX:gatewaySpecVersion} |
      | name              | ${CTX:mcpName}            |
      | displayName       | ${CTX:mcpDisplayName}     |
      | version           | ${CTX:mcpVersion}         |
      | context           | ${CTX:mcpContext}         |
      | specVersion       | 2025-06-18                |
      | spec.upstream.url | http://testbench:3009${CTX:gatewayMCPUpstreamPath} |
      | spec.policies     | [{"name":"mcp-ratelimit","version":"v1","params":{"<section>":[{"name":"<rule>","limits":[{"limit":1,"duration":"1h"}]}]}}] |
    Then the response should be successful

    And I set header "Content-Type" to "application/json"
    And I set header "Accept" to "application/json, text/event-stream"
    And I send a "POST" request to "${CTX:mcpContext}/mcp" until status 200 with body:
      """
      {"jsonrpc":"2.0","id":0,"method":"tools/list","params":{}}
      """

    When I use the MCP Client to send this request to "${CTX:mcpContext}/mcp":
      """
      <control>
      """
    Then the response status code should be 200
    And the response header "X-RateLimit-Remaining" should be "0"

    When I use the MCP Client to send this request to "${CTX:mcpContext}/mcp":
      """
      <uncounted>
      """
    Then the response status code should be 200
    And the response header "x-envoy-upstream-service-time" should exist
    And the response header "X-RateLimit-Limit" should not exist

    When I use the MCP Client to send this request to "${CTX:mcpContext}/mcp":
      """
      <uncounted>
      """
    Then the response status code should be 200
    And the response header "x-envoy-upstream-service-time" should exist
    And the response header "X-RateLimit-Limit" should not exist

    When I use the MCP Client to send this request to "${CTX:mcpContext}/mcp":
      """
      <uncounted>
      """
    Then the response status code should be 200
    And the response header "x-envoy-upstream-service-time" should exist
    And the response header "X-RateLimit-Limit" should not exist

    When I use the MCP Client to send this request to "${CTX:mcpContext}/mcp":
      """
      <control>
      """
    Then the response status code should be 429
    And the JSON response field "error.code" should be "-32000"
    And the response header "X-RateLimit-Quota" should be "<quota>"

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the MCP proxy "${CTX:mcpName}"
    Then the response should be successful

    Examples: a rule and a call it does not count
      | case                         | section   | rule           | uncounted                                                                                               | control                                                                                                 | quota                                   |
      # MRL #18: the rule names Add; calls to add are not counted (names are case-sensitive).
      | a name in another case       | tools     | Add            | {"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"add","arguments":{"a":40,"b":60}}}      | {"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"Add","arguments":{"a":40,"b":60}}}      | mcp-tools-0-Add                         |
      # MRL #18: the rule names file:///docs/*; reading file:///docs/readme.txt is not counted (no patterns).
      | a URI ending in *            | resources | file:///docs/* | {"jsonrpc":"2.0","id":7,"method":"resources/read","params":{"uri":"file:///docs/readme.txt"}}           | {"jsonrpc":"2.0","id":7,"method":"resources/read","params":{"uri":"file:///docs/*"}}                    | mcp-resources-0-file:///docs/*          |
      # MRL #19: a tool rule named greeting does not count the prompt named greeting.
      | a prompt named like the tool | tools     | greeting       | {"jsonrpc":"2.0","id":7,"method":"prompts/get","params":{"name":"greeting","arguments":{"name":"Ada"}}} | {"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"greeting","arguments":{}}}              | mcp-tools-0-greeting                    |
      # MRL #22: a "*" tools rule does not count tools/list.
      | tools/list                   | tools     | *              | {"jsonrpc":"2.0","id":7,"method":"tools/list","params":{}}                                              | {"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"add","arguments":{"a":40,"b":60}}}      | mcp-tools-0-add                         |
      # MRL #22: a "*" resources rule does not count resources/list.
      | resources/list               | resources | *              | {"jsonrpc":"2.0","id":7,"method":"resources/list","params":{}}                                          | {"jsonrpc":"2.0","id":7,"method":"resources/read","params":{"uri":"file:///docs/readme.txt"}}           | mcp-resources-0-file:///docs/readme.txt |
      # MRL #22: a "*" prompts rule does not count prompts/list.
      | prompts/list                 | prompts   | *              | {"jsonrpc":"2.0","id":7,"method":"prompts/list","params":{}}                                            | {"jsonrpc":"2.0","id":7,"method":"prompts/get","params":{"name":"greeting","arguments":{"name":"Ada"}}} | mcp-prompts-0-greeting                  |
      # MRL #22: a "*" resources rule does not count resources/subscribe (the server answers it with its own error).
      | resources/subscribe          | resources | *              | {"jsonrpc":"2.0","id":7,"method":"resources/subscribe","params":{"uri":"file:///docs/readme.txt"}}      | {"jsonrpc":"2.0","id":7,"method":"resources/read","params":{"uri":"file:///docs/readme.txt"}}           | mcp-resources-0-file:///docs/readme.txt |
