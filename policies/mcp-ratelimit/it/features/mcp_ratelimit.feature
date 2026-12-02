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
  # Differs from the sheet, which says 3 calls per minute and rejects the 4th: this test allows 2 calls
  # per hour and rejects the 3rd. The number of calls does not change what is tested. Windows follow
  # the clock, so a new minute starting between two calls would reset a per-minute counter and let
  # the last call through at random.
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
  # The scenarios in this section run on every gateway. Each one waits for its route with a call
  # that spends no counter: the first outline, whose "*" methods row counts every POST, waits with a
  # GET, which the policy never counts (the MCP server answers it with 405); the others wait with
  # tools/list, which none of their rules counts.
  # Every limit in this section uses a 1h window. Windows follow the clock, so a 1h one resets only
  # at the top of a UTC hour, which a scenario's counted calls are very unlikely to cross. A call
  # that reached the MCP server carries Envoy's x-envoy-upstream-service-time header; a rejected call
  # does not.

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
    And I send a "GET" request to "${CTX:mcpContext}/mcp" until status 405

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
      # MRL #15: a "*" tool rule with limit 2; the third call to add in a row is rejected with 429.
      | a * tool rule              | tools     | *                       | {"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"add","arguments":{"a":40,"b":60}}}                                                       | 200            | 7           | mcp-tools-0-add                         |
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
      # Differs from the sheet, which uses file:///finance/* and file:///finance/q1: the test MCP
      # server has no file:///finance/ resources; file:///docs/readme.txt is one it serves.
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

  # ---- Several rules, several limits ---------------------------------------------------------
  #
  # An allowed call is counted by every rule that matches it: first the rules that name it
  # exactly, then the "*" rules. The first rule whose limit is used up rejects the call, so the
  # strictest rule decides. On an allowed call the X-RateLimit headers come from the last rule that
  # counted it, which need not be the strictest, so these scenarios read those headers only on a
  # 429, which describes the rule that rejected the call, or on a call that only one rule counts.
  # These scenarios also run on every gateway, and their limits use 1h windows, except the 1s limit
  # in the two-limits row. Each scenario's comment says how it waits for its route.

  # The first two calls reach the MCP server; the third is rejected by the rule or limit of 2, which
  # X-RateLimit-Limit and X-RateLimit-Quota name. A policy that enforced only the first matching
  # rule would let the third call through in the exact-and-"*" and two-rules rows; one that enforced
  # only the first limit of a rule would let it through in the two-limits row.
  Scenario Outline: The strictest of the rules and limits that match a call rejects it (<case>)
    Given I generate a unique resource name from "mcp-rl-strictest" and store it as "mcpName"
    And I generate a unique value from "mcp-rl-strictest" and store it as "mcpDisplayName"
    And I generate a unique API version from "mcp-rl-strictest" and store it as "mcpVersion"
    And I generate a unique API context from "/mcp-rl-strictest" and store it as "mcpContext"
    When I create MCP proxy from "resources/templates/mcp.yaml" with values:
      | apiVersion        | ${CTX:gatewaySpecVersion} |
      | name              | ${CTX:mcpName}            |
      | displayName       | ${CTX:mcpDisplayName}     |
      | version           | ${CTX:mcpVersion}         |
      | context           | ${CTX:mcpContext}         |
      | specVersion       | 2025-06-18                |
      | spec.upstream.url | http://testbench:3009${CTX:gatewayMCPUpstreamPath} |
      | spec.policies     | [{"name":"mcp-ratelimit","version":"v1","params":<rules>}] |
    Then the response should be successful

    # No rule below counts tools/list, so waiting for the route spends none of the limits.
    And I set header "Content-Type" to "application/json"
    And I set header "Accept" to "application/json, text/event-stream"
    And I send a "POST" request to "${CTX:mcpContext}/mcp" until status 200 with body:
      """
      {"jsonrpc":"2.0","id":0,"method":"tools/list","params":{}}
      """

    When I use the MCP Client to send "add" tools/call request to "${CTX:mcpContext}/mcp"
    Then the response should be successful
    And the JSON response field "result.content[0].text" should contain "The sum of 40 and 60 is 100."

    When I use the MCP Client to send "add" tools/call request to "${CTX:mcpContext}/mcp"
    Then the response should be successful
    And the JSON response field "result.content[0].text" should contain "The sum of 40 and 60 is 100."

    When I use the MCP Client to send "add" tools/call request to "${CTX:mcpContext}/mcp"
    Then the response status code should be 429
    And the response header "x-envoy-upstream-service-time" should not exist
    And the JSON response field "error.code" should be "-32000"
    And the response header "X-RateLimit-Limit" should be "2"
    And the response header "X-RateLimit-Quota" should be "<quota>"

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the MCP proxy "${CTX:mcpName}"
    Then the response should be successful

    Examples: rules and limits that all match the call
      | case                       | rules                                                                                                                   | quota           |
      # MRL #16: an exact rule for add (limit 5) and a "*" rule (limit 2); the "*" rule rejects the
      # third call, although the exact rule matched first.
      | an exact rule and a * rule | {"tools":[{"name":"add","limits":[{"limit":5,"duration":"1h"}]},{"name":"*","limits":[{"limit":2,"duration":"1h"}]}]}   | mcp-tools-1-add |
      # MRL #17: two rules for add, with limits 4 and 2; the lower limit rejects the third call.
      | two rules for one tool     | {"tools":[{"name":"add","limits":[{"limit":4,"duration":"1h"}]},{"name":"add","limits":[{"limit":2,"duration":"1h"}]}]} | mcp-tools-1-add |
      # MRL #12: one rule with two limits, 5 per second and 2 per hour; the hourly limit rejects the
      # third call.
      # Differs from the sheet, which says 20 per minute: windows follow the clock, so a new minute
      # starting between two calls would reset a per-minute counter and let the third call through
      # at random. Three calls stay under 5 per second however fast they are sent, so only the
      # hourly limit can reject one.
      | one rule with two limits   | {"tools":[{"name":"add","limits":[{"limit":5,"duration":"1s"},{"limit":2,"duration":"1h"}]}]}                           | mcp-tools-0-add |

  # MRL #27: a methods rule on tools/call (limit 10) and a tool rule on add (limit 2); the third call
  # to add is rejected.
  # Differs from the sheet, which calls add three times in a row: an echo call between the second and
  # third call to add shows that the methods rule counted the add calls too.
  # Only the methods rule counts echo, so the echo call's X-RateLimit-Remaining comes from that rule
  # alone: 7 means it counted both add calls and the echo call. A policy that enforced only the
  # strictest rule would leave it at 9. The tool rule then rejects the third call to add, which a
  # policy that enforced only the last matching rule (the methods rule) would let through.
  Scenario: A methods rule and a tool rule both count a call to the tool, and the lower limit rejects it
    Given I generate a unique resource name from "mcp-rl-method-and-tool" and store it as "mcpName"
    And I generate a unique value from "mcp-rl-method-and-tool" and store it as "mcpDisplayName"
    And I generate a unique API version from "mcp-rl-method-and-tool" and store it as "mcpVersion"
    And I generate a unique API context from "/mcp-rl-method-and-tool" and store it as "mcpContext"
    When I create MCP proxy from "resources/templates/mcp.yaml" with values:
      | apiVersion        | ${CTX:gatewaySpecVersion} |
      | name              | ${CTX:mcpName}            |
      | displayName       | ${CTX:mcpDisplayName}     |
      | version           | ${CTX:mcpVersion}         |
      | context           | ${CTX:mcpContext}         |
      | specVersion       | 2025-06-18                |
      | spec.upstream.url | http://testbench:3009${CTX:gatewayMCPUpstreamPath} |
      | spec.policies     | [{"name":"mcp-ratelimit","version":"v1","params":{"methods":[{"name":"tools/call","limits":[{"limit":10,"duration":"1h"}]}],"tools":[{"name":"add","limits":[{"limit":2,"duration":"1h"}]}]}}] |
    Then the response should be successful

    # Neither rule counts tools/list, so waiting for the route spends none of the limits.
    And I set header "Content-Type" to "application/json"
    And I set header "Accept" to "application/json, text/event-stream"
    And I send a "POST" request to "${CTX:mcpContext}/mcp" until status 200 with body:
      """
      {"jsonrpc":"2.0","id":0,"method":"tools/list","params":{}}
      """

    When I use the MCP Client to send "add" tools/call request to "${CTX:mcpContext}/mcp"
    Then the response should be successful
    And the JSON response field "result.content[0].text" should contain "The sum of 40 and 60 is 100."

    When I use the MCP Client to send "add" tools/call request to "${CTX:mcpContext}/mcp"
    Then the response should be successful
    And the JSON response field "result.content[0].text" should contain "The sum of 40 and 60 is 100."

    When I use the MCP Client to send "echo" tools/call request to "${CTX:mcpContext}/mcp"
    Then the response should be successful
    And the JSON response field "result.content[0].text" should contain "Hello, World!"
    And the response header "X-RateLimit-Limit" should be "10"
    And the response header "X-RateLimit-Remaining" should be "7"

    # The quota name numbers rules by section (tools, resources, prompts, then methods), not by
    # their order in the JSON, so the tool rule is number 0 although the methods rule comes first.
    When I use the MCP Client to send "add" tools/call request to "${CTX:mcpContext}/mcp"
    Then the response status code should be 429
    And the response header "x-envoy-upstream-service-time" should not exist
    And the JSON response field "error.code" should be "-32000"
    And the response header "X-RateLimit-Limit" should be "2"
    And the response header "X-RateLimit-Quota" should be "mcp-tools-0-add"

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the MCP proxy "${CTX:mcpName}"
    Then the response should be successful

  # Under a "*" rule every tool, or every method, has its own counter with the rule's limit. The
  # second name starts from a full counter (Remaining 1) after the first name's counter is used up;
  # one counter shared by both would reject it. The last call goes back to the first name and is
  # rejected, because its counter is still used up. A "*" methods rule counts every POST, so the
  # route wait uses a GET, which the policy never counts; the MCP server answers it with 405.
  Scenario Outline: Each name keeps its own counter under a * rule (<case>)
    Given I generate a unique resource name from "mcp-rl-own-counter" and store it as "mcpName"
    And I generate a unique value from "mcp-rl-own-counter" and store it as "mcpDisplayName"
    And I generate a unique API version from "mcp-rl-own-counter" and store it as "mcpVersion"
    And I generate a unique API context from "/mcp-rl-own-counter" and store it as "mcpContext"
    When I create MCP proxy from "resources/templates/mcp.yaml" with values:
      | apiVersion        | ${CTX:gatewaySpecVersion} |
      | name              | ${CTX:mcpName}            |
      | displayName       | ${CTX:mcpDisplayName}     |
      | version           | ${CTX:mcpVersion}         |
      | context           | ${CTX:mcpContext}         |
      | specVersion       | 2025-06-18                |
      | spec.upstream.url | http://testbench:3009${CTX:gatewayMCPUpstreamPath} |
      | spec.policies     | [{"name":"mcp-ratelimit","version":"v1","params":{"<section>":[{"name":"*","limits":[{"limit":2,"duration":"1h"}]}]}}] |
    Then the response should be successful

    And I set header "Content-Type" to "application/json"
    And I set header "Accept" to "application/json, text/event-stream"
    And I send a "GET" request to "${CTX:mcpContext}/mcp" until status 405

    When I use the MCP Client to send this request to "${CTX:mcpContext}/mcp":
      """
      <first>
      """
    Then the response status code should be 200
    And the response header "x-envoy-upstream-service-time" should exist
    And the response header "X-RateLimit-Remaining" should be "1"

    When I use the MCP Client to send this request to "${CTX:mcpContext}/mcp":
      """
      <first>
      """
    Then the response status code should be 200
    And the response header "x-envoy-upstream-service-time" should exist
    And the response header "X-RateLimit-Remaining" should be "0"

    When I use the MCP Client to send this request to "${CTX:mcpContext}/mcp":
      """
      <second>
      """
    Then the response status code should be 200
    And the response header "x-envoy-upstream-service-time" should exist
    And the response header "X-RateLimit-Remaining" should be "1"

    When I use the MCP Client to send this request to "${CTX:mcpContext}/mcp":
      """
      <second>
      """
    Then the response status code should be 200
    And the response header "x-envoy-upstream-service-time" should exist
    And the response header "X-RateLimit-Remaining" should be "0"

    When I use the MCP Client to send this request to "${CTX:mcpContext}/mcp":
      """
      <first>
      """
    Then the response status code should be 429
    And the response header "x-envoy-upstream-service-time" should not exist
    And the JSON response field "error.code" should be "-32000"
    And the response header "X-RateLimit-Quota" should be "<quota>"

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the MCP proxy "${CTX:mcpName}"
    Then the response should be successful

    Examples: a * rule and two names it counts
      | case                                | section | first                                                                                              | second                                                                                               | quota                    |
      # MRL #14: a "*" tool rule with limit 2; add twice, then echo twice: all four calls are allowed.
      | tools add and echo                  | tools   | {"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"add","arguments":{"a":40,"b":60}}} | {"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"echo","arguments":{"message":"hi"}}} | mcp-tools-0-add          |
      # MRL #25: a "*" method rule with limit 2; tools/list twice, then prompts/list twice: all four
      # calls are allowed.
      | methods tools/list and prompts/list | methods | {"jsonrpc":"2.0","id":7,"method":"tools/list","params":{}}                                         | {"jsonrpc":"2.0","id":7,"method":"prompts/list","params":{}}                                         | mcp-methods-0-tools/list |

  # ---- Who shares a counter ------------------------------------------------------------------
  #
  # A counter's key is the rule's own keyExtraction, else the global keyExtraction, else the
  # route; the policy then adds the rule and the call's name. Two callers, alice and bob, differ
  # only in their X-Client-Id header. Every limit in this section is 2 calls per 1h window. Each
  # scenario waits for its route with a GET, which the policy never counts; the MCP server answers
  # it with 405.

  # Alice uses up the add rule's counter with two calls, and her third call is rejected. Without
  # key extraction the key is the route, so bob shares alice's counter and his first call is
  # rejected too. With a key on X-Client-Id each caller has a counter of its own, so bob starts from
  # a full one.
  Scenario Outline: Who shares a tool rule's counter depends on the key extraction (<case>)
    Given I generate a unique resource name from "mcp-rl-keys" and store it as "mcpName"
    And I generate a unique value from "mcp-rl-keys" and store it as "mcpDisplayName"
    And I generate a unique API version from "mcp-rl-keys" and store it as "mcpVersion"
    And I generate a unique API context from "/mcp-rl-keys" and store it as "mcpContext"
    When I create MCP proxy from "resources/templates/mcp.yaml" with values:
      | apiVersion        | ${CTX:gatewaySpecVersion} |
      | name              | ${CTX:mcpName}            |
      | displayName       | ${CTX:mcpDisplayName}     |
      | version           | ${CTX:mcpVersion}         |
      | context           | ${CTX:mcpContext}         |
      | specVersion       | 2025-06-18                |
      | spec.upstream.url | http://testbench:3009${CTX:gatewayMCPUpstreamPath} |
      | spec.policies     | [{"name":"mcp-ratelimit","version":"v1","params":<params>}] |
    Then the response should be successful

    When I set header "Content-Type" to "application/json"
    And I set header "Accept" to "application/json, text/event-stream"
    And I send a "GET" request to "${CTX:mcpContext}/mcp" until status 405

    When I set header "X-Client-Id" to "alice"
    And I use the MCP Client to send "add" tools/call request to "${CTX:mcpContext}/mcp"
    Then the response should be successful
    And the response header "X-RateLimit-Remaining" should be "1"

    When I use the MCP Client to send "add" tools/call request to "${CTX:mcpContext}/mcp"
    Then the response should be successful
    And the response header "X-RateLimit-Remaining" should be "0"

    When I use the MCP Client to send "add" tools/call request to "${CTX:mcpContext}/mcp"
    Then the response status code should be 429
    And the response header "x-envoy-upstream-service-time" should not exist
    And the JSON response field "error.code" should be "-32000"
    And the response header "X-RateLimit-Quota" should be "mcp-tools-0-add"

    When I set header "X-Client-Id" to "bob"
    And I use the MCP Client to send "add" tools/call request to "${CTX:mcpContext}/mcp"
    Then the response status code should be <bob status>
    And the response header "X-RateLimit-Remaining" should be "<bob remaining>"

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the MCP proxy "${CTX:mcpName}"
    Then the response should be successful

    Examples: key extractions
      | case                 | params                                                                                                                    | bob status | bob remaining |
      # MRL #28: no key extraction; after alice is rejected, bob's first call is rejected too.
      # Differs from the sheet, which says two different clients: both callers come from the same
      # test container and differ only in their X-Client-Id header, which no rule reads here, so the
      # row does not show that callers from different addresses share the counter.
      | no key extraction    | {"tools":[{"name":"add","limits":[{"limit":2,"duration":"1h"}]}]}                                                         | 429        | 0             |
      # MRL #29: a global key extraction on X-Client-Id; after alice is rejected, bob starts from a
      # full counter.
      | a key on X-Client-Id | {"keyExtraction":[{"type":"header","key":"X-Client-Id"}],"tools":[{"name":"add","limits":[{"limit":2,"duration":"1h"}]}]} | 200        | 1             |

  # MRL #30: a global key extraction on X-Client-Id, and an add rule with its own key extraction on
  # X-Team. Alice and bob are both in team red. The add rule's own key replaces the global one, so
  # add counts per team: bob's first add is rejected after alice's two, and a call from team blue
  # starts from a full counter. The echo rule has no key of its own, so it uses the global one: bob's
  # first echo starts from a full counter after alice's two.
  Scenario: A rule's own key extraction replaces the global one for that rule only
    Given I generate a unique resource name from "mcp-rl-own-key" and store it as "mcpName"
    And I generate a unique value from "mcp-rl-own-key" and store it as "mcpDisplayName"
    And I generate a unique API version from "mcp-rl-own-key" and store it as "mcpVersion"
    And I generate a unique API context from "/mcp-rl-own-key" and store it as "mcpContext"
    When I create MCP proxy from "resources/templates/mcp.yaml" with values:
      | apiVersion        | ${CTX:gatewaySpecVersion} |
      | name              | ${CTX:mcpName}            |
      | displayName       | ${CTX:mcpDisplayName}     |
      | version           | ${CTX:mcpVersion}         |
      | context           | ${CTX:mcpContext}         |
      | specVersion       | 2025-06-18                |
      | spec.upstream.url | http://testbench:3009${CTX:gatewayMCPUpstreamPath} |
      | spec.policies     | [{"name":"mcp-ratelimit","version":"v1","params":{"keyExtraction":[{"type":"header","key":"X-Client-Id"}],"tools":[{"name":"add","limits":[{"limit":2,"duration":"1h"}],"keyExtraction":[{"type":"header","key":"X-Team"}]},{"name":"echo","limits":[{"limit":2,"duration":"1h"}]}]}}] |
    Then the response should be successful

    When I set header "Content-Type" to "application/json"
    And I set header "Accept" to "application/json, text/event-stream"
    And I send a "GET" request to "${CTX:mcpContext}/mcp" until status 405

    When I set header "X-Client-Id" to "alice"
    And I set header "X-Team" to "red"
    And I use the MCP Client to send "add" tools/call request to "${CTX:mcpContext}/mcp"
    Then the response should be successful
    And the response header "X-RateLimit-Remaining" should be "1"

    When I use the MCP Client to send "add" tools/call request to "${CTX:mcpContext}/mcp"
    Then the response should be successful
    And the response header "X-RateLimit-Remaining" should be "0"

    # Same team, another caller: add's counter is the team's, so the global key is not used.
    When I set header "X-Client-Id" to "bob"
    And I use the MCP Client to send "add" tools/call request to "${CTX:mcpContext}/mcp"
    Then the response status code should be 429
    And the response header "x-envoy-upstream-service-time" should not exist
    And the JSON response field "error.code" should be "-32000"
    And the response header "X-RateLimit-Quota" should be "mcp-tools-0-add"

    When I set header "X-Client-Id" to "alice"
    And I use the MCP Client to send "echo" tools/call request to "${CTX:mcpContext}/mcp"
    Then the response should be successful
    And the response header "X-RateLimit-Remaining" should be "1"

    When I use the MCP Client to send "echo" tools/call request to "${CTX:mcpContext}/mcp"
    Then the response should be successful
    And the response header "X-RateLimit-Remaining" should be "0"

    # echo's counter is per caller, so it does not use add's key.
    When I set header "X-Client-Id" to "bob"
    And I use the MCP Client to send "echo" tools/call request to "${CTX:mcpContext}/mcp"
    Then the response should be successful
    And the response header "X-RateLimit-Remaining" should be "1"

    # Another team: add's counter splits on X-Team, so its key is neither the route nor a constant.
    When I set header "X-Team" to "blue"
    And I use the MCP Client to send "add" tools/call request to "${CTX:mcpContext}/mcp"
    Then the response should be successful
    And the response header "X-RateLimit-Remaining" should be "1"

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the MCP proxy "${CTX:mcpName}"
    Then the response should be successful

  # MRL #32: two MCP proxies with the same rule on add. Using up the first API's limit leaves the
  # second API's counter full. With the memory backend each route has its own limiter, so this holds
  # whatever the counter's key is.
  Scenario: Two MCP proxies with the same tool rule count calls separately
    Given I generate a unique resource name from "mcp-rl-api-one" and store it as "mcpName1"
    And I generate a unique value from "mcp-rl-api-one" and store it as "mcpDisplayName1"
    And I generate a unique API version from "mcp-rl-api-one" and store it as "mcpVersion1"
    And I generate a unique API context from "/mcp-rl-api-one" and store it as "mcpContext1"
    When I create MCP proxy from "resources/templates/mcp.yaml" with values:
      | apiVersion        | ${CTX:gatewaySpecVersion} |
      | name              | ${CTX:mcpName1}           |
      | displayName       | ${CTX:mcpDisplayName1}    |
      | version           | ${CTX:mcpVersion1}        |
      | context           | ${CTX:mcpContext1}        |
      | specVersion       | 2025-06-18                |
      | spec.upstream.url | http://testbench:3009${CTX:gatewayMCPUpstreamPath} |
      | spec.policies     | [{"name":"mcp-ratelimit","version":"v1","params":{"tools":[{"name":"add","limits":[{"limit":2,"duration":"1h"}]}]}}] |
    Then the response should be successful

    And I generate a unique resource name from "mcp-rl-api-two" and store it as "mcpName2"
    And I generate a unique value from "mcp-rl-api-two" and store it as "mcpDisplayName2"
    And I generate a unique API version from "mcp-rl-api-two" and store it as "mcpVersion2"
    And I generate a unique API context from "/mcp-rl-api-two" and store it as "mcpContext2"
    When I create MCP proxy from "resources/templates/mcp.yaml" with values:
      | apiVersion        | ${CTX:gatewaySpecVersion} |
      | name              | ${CTX:mcpName2}           |
      | displayName       | ${CTX:mcpDisplayName2}    |
      | version           | ${CTX:mcpVersion2}        |
      | context           | ${CTX:mcpContext2}        |
      | specVersion       | 2025-06-18                |
      | spec.upstream.url | http://testbench:3009${CTX:gatewayMCPUpstreamPath} |
      | spec.policies     | [{"name":"mcp-ratelimit","version":"v1","params":{"tools":[{"name":"add","limits":[{"limit":2,"duration":"1h"}]}]}}] |
    Then the response should be successful

    When I set header "Content-Type" to "application/json"
    And I set header "Accept" to "application/json, text/event-stream"
    And I send a "GET" request to "${CTX:mcpContext1}/mcp" until status 405
    And I send a "GET" request to "${CTX:mcpContext2}/mcp" until status 405

    When I use the MCP Client to send "add" tools/call request to "${CTX:mcpContext1}/mcp"
    Then the response should be successful
    And the response header "X-RateLimit-Remaining" should be "1"

    When I use the MCP Client to send "add" tools/call request to "${CTX:mcpContext1}/mcp"
    Then the response should be successful
    And the response header "X-RateLimit-Remaining" should be "0"

    When I use the MCP Client to send "add" tools/call request to "${CTX:mcpContext1}/mcp"
    Then the response status code should be 429
    And the response header "x-envoy-upstream-service-time" should not exist
    And the JSON response field "error.code" should be "-32000"
    And the response header "X-RateLimit-Quota" should be "mcp-tools-0-add"

    When I use the MCP Client to send "add" tools/call request to "${CTX:mcpContext2}/mcp"
    Then the response should be successful
    And the response header "X-RateLimit-Remaining" should be "1"

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the MCP proxy "${CTX:mcpName1}"
    Then the response should be successful
    And I delete the MCP proxy "${CTX:mcpName2}"
    Then the response should be successful
