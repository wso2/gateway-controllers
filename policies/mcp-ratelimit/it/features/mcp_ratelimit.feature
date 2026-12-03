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

  # Every scenario here sends handshake-era requests, which mirror nothing into headers, and builds
  # its upstream URL with ${CTX:gatewayMCPUpstreamPath}, so the file runs on gateways 1.1.0, 1.2.0
  # and latest. The scenarios that need a newer gateway, for a 2026-07-28 request or for an API's
  # fault policies, are in mcp_ratelimit_latest_gateway.feature.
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
  # notification, which has none), and X-RateLimit-Quota names the counter that rejected it. The
  # field check reads null and the string "null" alike, so the body is also matched for the id
  # written without quotes ("id":7 or "id":null): a string id fails the row.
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
    And the response body should match pattern "\x22id\x22:<rejected id>[,}]"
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
      # MRL #12: one rule with two limits, 2 per hour and 5 per 24 hours; the first limit, the hourly
      # one, rejects the third call. With the row above, it shows that either limit of a rule rejects.
      # Differs from the sheet, which says to exceed only the per-minute limit: here the shorter of the
      # two limits is exceeded. A one-second limit cannot be the one that rejects: windows follow the
      # clock, so three calls in a row can fall into two one-second windows and the third would pass.
      | two limits, first rejects  | {"tools":[{"name":"add","limits":[{"limit":2,"duration":"1h"},{"limit":5,"duration":"24h"}]}]}                          | mcp-tools-0-add |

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

  # ---- The rejection answer ------------------------------------------------------------------
  #
  # A call past its limit is rejected before it reaches the MCP server. By default the rejection
  # is a 429 whose body is a JSON-RPC error with code -32000 and the client's id, with Retry-After
  # and the rate-limit headers. onRateLimitExceeded can set another status and another body. Every
  # limit in this section is 1 call per 1h window on the add tool, so the second call to add (id 42)
  # is the one rejected. A recorded error response (resources/expected-error-responses) pins the
  # rejection's status, content type, rate-limit headers and body.

  # MRL #9: the 429 to a call on an MCP session echoes the client's Mcp-Session-Id. The rest of the
  # 429 must match the same recorded 429 as mcp_ratelimit_error_compatibility.feature: Retry-After,
  # X-RateLimit-*, RateLimit, RateLimit-Policy and the body. That file does not hold
  # Mcp-Session-Id, so the echo is checked on its own line.
  # The upstream is the session-keeping MCP mock (testbench port 3014). Its initialize answer names
  # a new session in Mcp-Session-Id, and the scenario's own partition keeps its sessions apart from
  # other scenarios'. The tools rule counts neither initialize nor the notification, so the
  # handshake spends none of the limit.
  Scenario: A rejection on an MCP session echoes its Mcp-Session-Id
    Given I generate a unique resource name from "mcp-rl-session" and store it as "mcpName"
    And I generate a unique value from "mcp-rl-session" and store it as "mcpDisplayName"
    And I generate a unique API version from "mcp-rl-session" and store it as "mcpVersion"
    And I generate a unique API context from "/mcp-rl-session" and store it as "mcpContext"
    And I generate a unique resource name from "mcp-rl-session" and store it as "partition"
    When I create MCP proxy from "resources/templates/mcp.yaml" with values:
      | apiVersion        | ${CTX:gatewaySpecVersion} |
      | name              | ${CTX:mcpName}            |
      | displayName       | ${CTX:mcpDisplayName}     |
      | version           | ${CTX:mcpVersion}         |
      | context           | ${CTX:mcpContext}         |
      | specVersion       | 2025-06-18                |
      | spec.upstream.url | http://testbench:3014/${CTX:partition}${CTX:gatewayMCPUpstreamPath} |
      | spec.policies     | [{"name":"mcp-ratelimit","version":"v1","params":{"tools":[{"name":"add","limits":[{"limit":1,"duration":"1h"}]}]}}] |
    Then the response should be successful

    # Handshake: the mock opens a session, and every request after this one carries its id.
    When I use the MCP Client to send an initialize request to "${CTX:mcpContext}/mcp" until successful
    Then the response should be successful
    And I store the response header "Mcp-Session-Id" as "mcpSession"
    When I set header "Mcp-Session-Id" to "${CTX:mcpSession}"
    And I use the MCP Client to send a notifications/initialized notification to "${CTX:mcpContext}/mcp"
    Then the response status code should be 202

    When I use the MCP Client to send this request to "${CTX:mcpContext}/mcp":
      """
      {"jsonrpc":"2.0","id":41,"method":"tools/call","params":{"name":"add","arguments":{"a":40,"b":60}}}
      """
    Then the response should be successful
    And the JSON response field "result.content[0].text" should contain "The sum of 40 and 60 is 100."
    And the response header "X-RateLimit-Remaining" should be "0"

    When I use the MCP Client to send this request to "${CTX:mcpContext}/mcp":
      """
      {"jsonrpc":"2.0","id":42,"method":"tools/call","params":{"name":"add","arguments":{"a":40,"b":60}}}
      """
    Then the response status code should be 429
    And the response header "x-envoy-upstream-service-time" should not exist
    And the response should match the expected error response "mcp-ratelimit-exceeded"
    And the response header "Mcp-Session-Id" should be "${CTX:mcpSession}"

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the MCP proxy "${CTX:mcpName}"
    Then the response should be successful

  # onRateLimitExceeded changes the rejection. Each rejection's recorded error response pins its
  # status, its content type, the rate-limit headers it keeps, and its body. The rejected call goes
  # out as a plain POST. No Mcp-Session-Id is sent, so none must come back.

  # MRL #33: a status of its own keeps the JSON-RPC error body and the client's id. The recorded
  # error response compares that body as JSON, so it does not depend on the order of its members.
  Scenario: onRateLimitExceeded with only a status keeps the JSON-RPC body
    Given I generate a unique resource name from "mcp-rl-rejection" and store it as "mcpName"
    And I generate a unique value from "mcp-rl-rejection" and store it as "mcpDisplayName"
    And I generate a unique API version from "mcp-rl-rejection" and store it as "mcpVersion"
    And I generate a unique API context from "/mcp-rl-rejection" and store it as "mcpContext"
    When I create MCP proxy from "resources/templates/mcp.yaml" with values:
      | apiVersion        | ${CTX:gatewaySpecVersion} |
      | name              | ${CTX:mcpName}            |
      | displayName       | ${CTX:mcpDisplayName}     |
      | version           | ${CTX:mcpVersion}         |
      | context           | ${CTX:mcpContext}         |
      | specVersion       | 2025-06-18                |
      | spec.upstream.url | http://testbench:3009${CTX:gatewayMCPUpstreamPath} |
      | spec.policies     | [{"name":"mcp-ratelimit","version":"v1","params":{"tools":[{"name":"add","limits":[{"limit":1,"duration":"1h"}]}],"onRateLimitExceeded":{"statusCode":503}}}] |
    Then the response should be successful

    # The policy never counts a GET, so waiting for the route spends none of the limit.
    When I set header "Content-Type" to "application/json"
    And I set header "Accept" to "application/json, text/event-stream"
    And I send a "GET" request to "${CTX:mcpContext}/mcp" until status 405

    When I use the MCP Client to send this request to "${CTX:mcpContext}/mcp":
      """
      {"jsonrpc":"2.0","id":41,"method":"tools/call","params":{"name":"add","arguments":{"a":40,"b":60}}}
      """
    Then the response should be successful
    And the response header "X-RateLimit-Remaining" should be "0"

    When I send a "POST" request to "${CTX:mcpContext}/mcp" with body:
      """
      {"jsonrpc":"2.0","id":42,"method":"tools/call","params":{"name":"add","arguments":{"a":40,"b":60}}}
      """
    Then the response status code should be 503
    And the response header "x-envoy-upstream-service-time" should not exist
    And the response should match the expected error response "mcp-ratelimit-exceeded-status-503"
    And the response header "Mcp-Session-Id" should not exist

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the MCP proxy "${CTX:mcpName}"
    Then the response should be successful

  # A body of its own replaces the JSON-RPC body, sent as JSON or, with bodyFormat plain, as text.
  # The body is also compared byte for byte, because a recorded JSON body is compared only after
  # its keys are sorted, and a configured body must come back exactly as written. The call goes out
  # as a plain POST, so the body is compared as it arrives, not after the MCP Client step takes it
  # out of an event-stream frame.
  Scenario Outline: onRateLimitExceeded with a body of its own replaces the rejection's body (<case>)
    Given I generate a unique resource name from "mcp-rl-rejection" and store it as "mcpName"
    And I generate a unique value from "mcp-rl-rejection" and store it as "mcpDisplayName"
    And I generate a unique API version from "mcp-rl-rejection" and store it as "mcpVersion"
    And I generate a unique API context from "/mcp-rl-rejection" and store it as "mcpContext"
    When I create MCP proxy from "resources/templates/mcp.yaml" with values:
      | apiVersion        | ${CTX:gatewaySpecVersion} |
      | name              | ${CTX:mcpName}            |
      | displayName       | ${CTX:mcpDisplayName}     |
      | version           | ${CTX:mcpVersion}         |
      | context           | ${CTX:mcpContext}         |
      | specVersion       | 2025-06-18                |
      | spec.upstream.url | http://testbench:3009${CTX:gatewayMCPUpstreamPath} |
      | spec.policies     | [{"name":"mcp-ratelimit","version":"v1","params":{"tools":[{"name":"add","limits":[{"limit":1,"duration":"1h"}]}],"onRateLimitExceeded":<onRateLimitExceeded>}}] |
    Then the response should be successful

    # The policy never counts a GET, so waiting for the route spends none of the limit.
    When I set header "Content-Type" to "application/json"
    And I set header "Accept" to "application/json, text/event-stream"
    And I send a "GET" request to "${CTX:mcpContext}/mcp" until status 405

    When I use the MCP Client to send this request to "${CTX:mcpContext}/mcp":
      """
      {"jsonrpc":"2.0","id":41,"method":"tools/call","params":{"name":"add","arguments":{"a":40,"b":60}}}
      """
    Then the response should be successful
    And the response header "X-RateLimit-Remaining" should be "0"

    When I send a "POST" request to "${CTX:mcpContext}/mcp" with body:
      """
      {"jsonrpc":"2.0","id":42,"method":"tools/call","params":{"name":"add","arguments":{"a":40,"b":60}}}
      """
    Then the response status code should be 429
    And the response header "x-envoy-upstream-service-time" should not exist
    And the response should match the expected error response "<expected error>"
    And the response header "Mcp-Session-Id" should not exist
    And the response body should be:
      """
      <body>
      """

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the MCP proxy "${CTX:mcpName}"
    Then the response should be successful

    Examples: onRateLimitExceeded bodies
      | case              | onRateLimitExceeded                                                   | expected error                   | body                                               |
      # MRL #34: a JSON body, sent exactly as configured in place of the JSON-RPC error. Its keys are
      # out of order and spaced, so a body the policy parsed and wrote out again would differ.
      | a JSON body       | {"body":"{\"retryAfter\": \"later\", \"error\": \"too many calls\"}"} | mcp-ratelimit-exceeded-json-body | {"retryAfter": "later", "error": "too many calls"} |
      # MRL #35: a plain-text body with bodyFormat plain, sent as text/plain.
      | a plain-text body | {"body":"Slow down, please.","bodyFormat":"plain"}                    | mcp-ratelimit-exceeded-text-body | Slow down, please.                                 |

  # ---- Requests the policy does not count or cannot read ---------------------------------------
  #
  # mcp-ratelimit counts only a POST to /mcp that names a JSON-RPC method: in its body, or, for a
  # 2026-07-28 request on gateway latest, in its Mcp-Method header. The requests in this section
  # send no 2026-07-28 headers. Those that are not such a POST reach the MCP server uncounted; a
  # body that is not valid JSON is refused by the policy itself.

  # The rules are a "*" methods rule and a "*" tools rule, each with a limit of 1 call per 1h
  # window. Each method and each tool has its own counter, so the policy would reject the second of
  # two identical requests it counted. The control call, tools/list, spends the methods rule's
  # limit first and carries the X-RateLimit headers, which shows the rules are in force. The request
  # under test then reaches the MCP server twice with no X-RateLimit headers, which the policy adds
  # to every call a rule counts. The control call is then rejected: the rules were in force
  # throughout.
  Scenario Outline: A request mcp-ratelimit does not count reaches the MCP server (<case>)
    Given I generate a unique resource name from "mcp-rl-uncounted" and store it as "mcpName"
    And I generate a unique value from "mcp-rl-uncounted" and store it as "mcpDisplayName"
    And I generate a unique API version from "mcp-rl-uncounted" and store it as "mcpVersion"
    And I generate a unique API context from "/mcp-rl-uncounted" and store it as "mcpContext"
    When I create MCP proxy from "resources/templates/mcp.yaml" with values:
      | apiVersion        | ${CTX:gatewaySpecVersion} |
      | name              | ${CTX:mcpName}            |
      | displayName       | ${CTX:mcpDisplayName}     |
      | version           | ${CTX:mcpVersion}         |
      | context           | ${CTX:mcpContext}         |
      | specVersion       | 2025-06-18                |
      | spec.upstream.url | http://testbench:3009${CTX:gatewayMCPUpstreamPath} |
      | spec.policies     | [{"name":"mcp-ratelimit","version":"v1","params":{"methods":[{"name":"*","limits":[{"limit":1,"duration":"1h"}]}],"tools":[{"name":"*","limits":[{"limit":1,"duration":"1h"}]}]}}] |
    Then the response should be successful

    # The policy never counts a GET, so waiting for the route spends none of the limits.
    When I set header "Content-Type" to "application/json"
    And I set header "Accept" to "application/json, text/event-stream"
    And I send a "GET" request to "${CTX:mcpContext}/mcp" until status 405

    When I use the MCP Client to send this request to "${CTX:mcpContext}/mcp":
      """
      {"jsonrpc":"2.0","id":7,"method":"tools/list","params":{}}
      """
    Then the response status code should be 200
    And the response header "X-RateLimit-Limit" should be "1"
    And the response header "X-RateLimit-Remaining" should be "0"

    When I send a "<method>" request to "${CTX:mcpContext}/mcp" with body:
      """
      <body>
      """
    Then the response status code should be <status>
    And the response header "x-envoy-upstream-service-time" should exist
    And the response header "X-RateLimit-Limit" should not exist

    When I send a "<method>" request to "${CTX:mcpContext}/mcp" with body:
      """
      <body>
      """
    Then the response status code should be <status>
    And the response header "x-envoy-upstream-service-time" should exist
    And the response header "X-RateLimit-Limit" should not exist

    When I use the MCP Client to send this request to "${CTX:mcpContext}/mcp":
      """
      {"jsonrpc":"2.0","id":7,"method":"tools/list","params":{}}
      """
    Then the response status code should be 429
    And the JSON response field "error.code" should be "-32000"
    And the response header "X-RateLimit-Quota" should be "mcp-methods-1-tools/list"

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the MCP proxy "${CTX:mcpName}"
    Then the response should be successful

    Examples: requests that are not counted
      | case                | method | body                                 | status |
      # MRL #40: a GET, the request that opens an event stream; the MCP server answers 405.
      # Differs from the sheet, which says the GET opens an event stream: no shared step can open an
      # event stream that sends no events and then stop reading it (the plain request steps read to
      # the end of the body, and the session-keeping mock's stream never ends), so the GET goes to
      # the MCP server without sessions, which answers 405. The row shows that a GET passes through
      # uncounted, not that a stream opens.
      | a GET               | GET    |                                      | 405    |
      # MRL #42: a POST with an empty body; the MCP server answers 400.
      | an empty POST       | POST   |                                      | 400    |
      # MRL #42: a JSON-RPC response, which names no method; the MCP server accepts it with 202.
      | a JSON-RPC response | POST   | {"jsonrpc":"2.0","id":0,"result":{}} | 202    |

  # MRL #40: a DELETE that ends an MCP session reaches the MCP server uncounted. The upstream is the
  # session-keeping MCP mock (testbench port 3014), with the same rules as the outline above. The
  # route wait is a GET without a session, which the mock answers with 400 and the policy never
  # counts. The initialize call opens the session and is counted (X-RateLimit-Remaining 0), which
  # shows the rules are in force. The first DELETE ends the session (204); the second gets the
  # mock's 404 "session not found", which shows the session really ended. Neither DELETE carries
  # X-RateLimit headers. A second initialize is then rejected: the rules were in force throughout.
  Scenario: A DELETE that ends an MCP session reaches the MCP server uncounted
    Given I generate a unique resource name from "mcp-rl-delete" and store it as "mcpName"
    And I generate a unique value from "mcp-rl-delete" and store it as "mcpDisplayName"
    And I generate a unique API version from "mcp-rl-delete" and store it as "mcpVersion"
    And I generate a unique API context from "/mcp-rl-delete" and store it as "mcpContext"
    And I generate a unique resource name from "mcp-rl-delete" and store it as "partition"
    When I create MCP proxy from "resources/templates/mcp.yaml" with values:
      | apiVersion        | ${CTX:gatewaySpecVersion} |
      | name              | ${CTX:mcpName}            |
      | displayName       | ${CTX:mcpDisplayName}     |
      | version           | ${CTX:mcpVersion}         |
      | context           | ${CTX:mcpContext}         |
      | specVersion       | 2025-06-18                |
      | spec.upstream.url | http://testbench:3014/${CTX:partition}${CTX:gatewayMCPUpstreamPath} |
      | spec.policies     | [{"name":"mcp-ratelimit","version":"v1","params":{"methods":[{"name":"*","limits":[{"limit":1,"duration":"1h"}]}],"tools":[{"name":"*","limits":[{"limit":1,"duration":"1h"}]}]}}] |
    Then the response should be successful

    When I set header "Content-Type" to "application/json"
    And I set header "Accept" to "application/json, text/event-stream"
    And I send a "GET" request to "${CTX:mcpContext}/mcp" until status 400

    When I use the MCP Client to send an initialize request to "${CTX:mcpContext}/mcp"
    Then the response should be successful
    And the response header "X-RateLimit-Limit" should be "1"
    And the response header "X-RateLimit-Remaining" should be "0"
    And I store the response header "Mcp-Session-Id" as "mcpSession"

    When I set header "Mcp-Session-Id" to "${CTX:mcpSession}"
    And I send a "DELETE" request to "${CTX:mcpContext}/mcp"
    Then the response status code should be 204
    And the response header "x-envoy-upstream-service-time" should exist
    And the response header "X-RateLimit-Limit" should not exist

    When I send a "DELETE" request to "${CTX:mcpContext}/mcp"
    Then the response status code should be 404
    And the response body should contain "session not found"
    And the response header "x-envoy-upstream-service-time" should exist
    And the response header "X-RateLimit-Limit" should not exist

    When I use the MCP Client to send an initialize request to "${CTX:mcpContext}/mcp"
    Then the response status code should be 429
    And the JSON response field "error.code" should be "-32000"
    And the response header "X-RateLimit-Quota" should be "mcp-methods-1-initialize"

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the MCP proxy "${CTX:mcpName}"
    Then the response should be successful

  # MRL #43: a body that is not valid JSON is refused by the policy itself with 400; the call never
  # reaches the MCP server. The recorded error response holds the body
  # {"error":{"code":-32700,"message":"Request body is not valid JSON"},"id":null,"jsonrpc":"2.0"}:
  # the id is null because the policy could not read the client's id.
  Scenario: mcp-ratelimit refuses a request body that is not valid JSON
    Given I generate a unique resource name from "mcp-rl-broken-json" and store it as "mcpName"
    And I generate a unique value from "mcp-rl-broken-json" and store it as "mcpDisplayName"
    And I generate a unique API version from "mcp-rl-broken-json" and store it as "mcpVersion"
    And I generate a unique API context from "/mcp-rl-broken-json" and store it as "mcpContext"
    When I create MCP proxy from "resources/templates/mcp.yaml" with values:
      | apiVersion        | ${CTX:gatewaySpecVersion} |
      | name              | ${CTX:mcpName}            |
      | displayName       | ${CTX:mcpDisplayName}     |
      | version           | ${CTX:mcpVersion}         |
      | context           | ${CTX:mcpContext}         |
      | specVersion       | 2025-06-18                |
      | spec.upstream.url | http://testbench:3009${CTX:gatewayMCPUpstreamPath} |
      | spec.policies     | [{"name":"mcp-ratelimit","version":"v1","params":{"tools":[{"name":"add","limits":[{"limit":1,"duration":"1h"}]}]}}] |
    Then the response should be successful

    When I set header "Content-Type" to "application/json"
    And I set header "Accept" to "application/json, text/event-stream"
    And I send a "GET" request to "${CTX:mcpContext}/mcp" until status 405

    When I send a "POST" request to "${CTX:mcpContext}/mcp" with body:
      """
      {"jsonrpc":"2.0","id":7,"method":"tools/call","params":
      """
    Then the response status code should be 400
    And the response header "x-envoy-upstream-service-time" should not exist
    And the response should match the expected error response "mcp-ratelimit-invalid-json"

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the MCP proxy "${CTX:mcpName}"
    Then the response should be successful

  # ---- The algorithm ---------------------------------------------------------------------------
  #
  # The algorithm is gateway configuration: mcp-ratelimit's system parameter "algorithm". This file
  # runs on the default, the fixed window. mcp_ratelimit_gcra.feature runs the same limit on gcra.

  # MRL #37: the limit is 3 add calls per 15s on the fixed window. Windows follow the clock, so the
  # scenario first uses up the current window (it polls until a call is rejected), then waits for the
  # next one (it polls until a call is allowed). That first allowed call is the first one in the new
  # window, and it shows X-RateLimit-Remaining 2: the whole quota came back at once. The next two
  # calls are allowed too, and the fourth is rejected. The polls run every 750 ms, so the new window
  # has about 14 seconds left when the last four calls are sent.
  Scenario: A fixed window gives the whole quota back at the start of the next window
    Given I generate a unique resource name from "mcp-rl-fixed-window" and store it as "mcpName"
    And I generate a unique value from "mcp-rl-fixed-window" and store it as "mcpDisplayName"
    And I generate a unique API version from "mcp-rl-fixed-window" and store it as "mcpVersion"
    And I generate a unique API context from "/mcp-rl-fixed-window" and store it as "mcpContext"
    When I create MCP proxy from "resources/templates/mcp.yaml" with values:
      | apiVersion        | ${CTX:gatewaySpecVersion} |
      | name              | ${CTX:mcpName}            |
      | displayName       | ${CTX:mcpDisplayName}     |
      | version           | ${CTX:mcpVersion}         |
      | context           | ${CTX:mcpContext}         |
      | specVersion       | 2025-06-18                |
      | spec.upstream.url | http://testbench:3009${CTX:gatewayMCPUpstreamPath} |
      | spec.policies     | [{"name":"mcp-ratelimit","version":"v1","params":{"tools":[{"name":"add","limits":[{"limit":3,"duration":"15s"}]}]}}] |
    Then the response should be successful
    And I send a "GET" request to "${CTX:mcpContext}/mcp" until status 405

    When I set header "Content-Type" to "application/json"
    And I set header "Accept" to "application/json, text/event-stream"
    And I send a "POST" request to "${CTX:mcpContext}/mcp" until status 429 with body:
      """
      {"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"add","arguments":{"a":40,"b":60}}}
      """
    And I send a "POST" request to "${CTX:mcpContext}/mcp" until status 200 with body:
      """
      {"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"add","arguments":{"a":40,"b":60}}}
      """
    Then the response header "X-RateLimit-Remaining" should be "2"
    When I use the MCP Client to send "add" tools/call request to "${CTX:mcpContext}/mcp"
    Then the response should be successful
    And the response header "X-RateLimit-Remaining" should be "1"
    When I use the MCP Client to send "add" tools/call request to "${CTX:mcpContext}/mcp"
    Then the response should be successful
    And the response header "X-RateLimit-Remaining" should be "0"
    When I use the MCP Client to send "add" tools/call request to "${CTX:mcpContext}/mcp"
    Then the response status code should be 429

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the MCP proxy "${CTX:mcpName}"
    Then the response should be successful
