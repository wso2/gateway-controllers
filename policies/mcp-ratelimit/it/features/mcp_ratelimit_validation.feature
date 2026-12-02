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

@mcp-ratelimit-validation
Feature: mcp-ratelimit configurations checked at deploy time, and the duration forms it accepts
  As an API developer
  I want an invalid mcp-ratelimit configuration refused when I deploy it, and every valid duration form honoured
  So that a mistake in a limit never reaches traffic, and a limit lasts as long as I wrote

  # Every scenario builds its upstream URL with ${CTX:gatewayMCPUpstreamPath} and sends
  # handshake-style requests, so the file runs on gateways 1.1.0, 1.2.0 and latest.
  #
  # A "# MRL #N" line above an Examples row names the row of the MRL test-scenario sheet it covers.

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"

  # ---- Invalid configurations ---------------------------------------------------------------

  # The gateway controller checks the policy's params against mcp-ratelimit's definition
  # (policy-definition.yaml) before it creates the proxy, so an invalid configuration is refused
  # at deploy time: 400 with status "error" and a message that names what is wrong. Each row
  # checks the part of the message that only its mistake produces. The proxy is then read back
  # and must not exist, so the controller did not create it with the policy left out.
  Scenario Outline: An invalid mcp-ratelimit configuration is refused at deploy time (<case>)
    Given I generate a unique resource name from "mcp-rl-invalid" and store it as "mcpName"
    And I generate a unique value from "mcp-rl-invalid" and store it as "mcpDisplayName"
    And I generate a unique API version from "mcp-rl-invalid" and store it as "mcpVersion"
    And I generate a unique API context from "/mcp-rl-invalid" and store it as "mcpContext"
    When I create MCP proxy from "resources/templates/mcp.yaml" with values:
      | apiVersion        | ${CTX:gatewaySpecVersion} |
      | name              | ${CTX:mcpName} |
      | displayName       | ${CTX:mcpDisplayName} |
      | version           | ${CTX:mcpVersion} |
      | context           | ${CTX:mcpContext} |
      | specVersion       | 2025-06-18 |
      | spec.upstream.url | http://testbench:3009${CTX:gatewayMCPUpstreamPath} |
      | spec.policies     | [{"name":"mcp-ratelimit","version":"v1","params":<params>}] |
    Then the response status code should be 400
    And the JSON response field "status" should be "error"
    And the response body should contain "<message>"

    When I get the MCP proxy "${CTX:mcpName}"
    Then the response status code should be 404

    Examples: invalid configurations
      | case                           | params                                                                        | message                                                                            |
      # MRL #2: no tools, resources, prompts or methods section. The definition requires at least one of
      # them (an anyOf), so a policy that would limit nothing cannot be attached. The gateway also
      # reports "tools is required"; that part is left unchecked, because any one of the four would do.
      | no rule section                | {}                                                                            | spec.policies[0].params: Must validate at least one schema (anyOf)                 |
      # MRL #2: a top-level parameter the definition does not know; it allows no other keys.
      | an unknown top-level parameter | {"tools":[{"name":"add","limits":[{"limit":1,"duration":"1h"}]}],"foo":"bar"} | spec.policies[0].params: Additional property foo is not allowed                    |
      # MRL #3: a rule without limits.
      | a rule without limits          | {"tools":[{"name":"add"}]}                                                    | spec.policies[0].params.tools.0: limits is required                                |
      # MRL #3: an empty limits list.
      | an empty limits list           | {"tools":[{"name":"add","limits":[]}]}                                        | spec.policies[0].params.tools.0.limits: Array must have at least 1 items           |
      # MRL #3: a limit of 0; the smallest limit is 1.
      | a limit of 0                   | {"tools":[{"name":"add","limits":[{"limit":0,"duration":"1h"}]}]}             | spec.policies[0].params.tools.0.limits.0.limit: Must be greater than or equal to 1 |
      # MRL #3: a duration that is not a time. The definition accepts only numbers with a unit (ns, us,
      # ms, s, m, h), so "1 minute" fails its pattern; the message goes on to quote the pattern.
      | a duration that is not a time  | {"tools":[{"name":"add","limits":[{"limit":1,"duration":"1 minute"}]}]}       | spec.policies[0].params.tools.0.limits.0.duration: Does not match pattern          |

  # A key extraction decides whose calls share a counter. Types header, metadata and constant read
  # their value from key, and type cel from expression, so each row leaves out the field its type
  # needs; the definition requires it for that type (an if/then rule). The rest of the
  # configuration is valid, so the key extraction is the only mistake.
  Scenario Outline: A key extraction without the field its type needs is refused at deploy time (<case>)
    Given I generate a unique resource name from "mcp-rl-invalid-key" and store it as "mcpName"
    And I generate a unique value from "mcp-rl-invalid-key" and store it as "mcpDisplayName"
    And I generate a unique API version from "mcp-rl-invalid-key" and store it as "mcpVersion"
    And I generate a unique API context from "/mcp-rl-invalid-key" and store it as "mcpContext"
    When I create MCP proxy from "resources/templates/mcp.yaml" with values:
      | apiVersion        | ${CTX:gatewaySpecVersion} |
      | name              | ${CTX:mcpName} |
      | displayName       | ${CTX:mcpDisplayName} |
      | version           | ${CTX:mcpVersion} |
      | context           | ${CTX:mcpContext} |
      | specVersion       | 2025-06-18 |
      | spec.upstream.url | http://testbench:3009${CTX:gatewayMCPUpstreamPath} |
      | spec.policies     | [{"name":"mcp-ratelimit","version":"v1","params":{"tools":[{"name":"add","limits":[{"limit":1,"duration":"1h"}]}],"keyExtraction":[<keyExtraction>]}}] |
    Then the response status code should be 400
    And the JSON response field "status" should be "error"
    And the response body should contain "<message>"

    When I get the MCP proxy "${CTX:mcpName}"
    Then the response status code should be 404

    Examples: key extractions
      | case                      | keyExtraction       | message                                                         |
      # MRL #5: type header names the header to read, in key.
      | header without a key      | {"type":"header"}   | spec.policies[0].params.keyExtraction.0: key is required        |
      # MRL #5: type metadata names the metadata entry to read, in key.
      | metadata without a key    | {"type":"metadata"} | spec.policies[0].params.keyExtraction.0: key is required        |
      # MRL #5: type constant gives the constant itself, in key.
      | constant without a key    | {"type":"constant"} | spec.policies[0].params.keyExtraction.0: key is required        |
      # MRL #5: type cel computes the key, so it needs an expression.
      | cel without an expression | {"type":"cel"}      | spec.policies[0].params.keyExtraction.0: expression is required |

  # ---- Accepted duration forms --------------------------------------------------------------

  # Differs from the sheet, which says each window is honored: a window this long cannot be waited
  # out in a test, so each row reads the window the policy applied from RateLimit-Policy, which
  # gives the limit (q) and the window in seconds (w), and shows the limit holds inside the window:
  # the first call reaches the MCP server and the second is rejected. A duration is a number and a
  # unit (ns, us, ms, s, m, h), and units can be combined, as in 1m30s. Windows start on the clock,
  # so a window could end between the two calls, but only in a few milliseconds out of 90 seconds
  # or a day.
  Scenario Outline: A window written as <duration> is applied as <seconds> seconds
    Given I generate a unique resource name from "mcp-rl-long-window" and store it as "mcpName"
    And I generate a unique value from "mcp-rl-long-window" and store it as "mcpDisplayName"
    And I generate a unique API version from "mcp-rl-long-window" and store it as "mcpVersion"
    And I generate a unique API context from "/mcp-rl-long-window" and store it as "mcpContext"
    When I create MCP proxy from "resources/templates/mcp.yaml" with values:
      | apiVersion        | ${CTX:gatewaySpecVersion} |
      | name              | ${CTX:mcpName} |
      | displayName       | ${CTX:mcpDisplayName} |
      | version           | ${CTX:mcpVersion} |
      | context           | ${CTX:mcpContext} |
      | specVersion       | 2025-06-18 |
      | spec.upstream.url | http://testbench:3009${CTX:gatewayMCPUpstreamPath} |
      | spec.policies     | [{"name":"mcp-ratelimit","version":"v1","params":{"tools":[{"name":"add","limits":[{"limit":1,"duration":"<duration>"}]}]}}] |
    Then the resource creation response should indicate successful deployment

    # A tools rule does not count initialize, so waiting for the route with it spends none of the limit.
    When I set header "Content-Type" to "application/json"
    And I set header "Accept" to "application/json, text/event-stream"
    And I send a "POST" request to "${CTX:mcpContext}/mcp" until status 200 with body:
      """
      {"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"warmup","version":"1.0.0"}}}
      """

    When I use the MCP Client to send "add" tools/call request to "${CTX:mcpContext}/mcp"
    Then the response should be successful
    And the JSON response field "result.content[0].text" should contain "The sum of 40 and 60 is 100."
    And the response header "RateLimit-Policy" should match pattern ";q=1;w=<seconds>$"

    When I use the MCP Client to send "add" tools/call request to "${CTX:mcpContext}/mcp"
    Then the response status code should be 429
    And the JSON response field "error.code" should be "-32000"

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the MCP proxy "${CTX:mcpName}"
    Then the response should be successful

    Examples: long windows
      | duration | seconds |
      # MRL #4: minutes and seconds combined.
      | 1m30s    | 90      |
      # MRL #4: a day.
      | 24h      | 86400   |

  # Differs from the sheet, which says each window is honored: the final poll waits up to 60
  # seconds, so the rows show that the form is accepted and the limit applies, not the exact window
  # length. Each row sends five identical calls at the same moment. With a limit of 1, the first
  # call of a window reaches the MCP server and the others get 429. A window can end in the middle
  # of the five, so the step requires only that some calls pass and the rest get 429. Polling is
  # too slow for the 500 ms window (the until steps wait 750 ms between calls); the 1.5s row uses
  # the same burst so both rows share this outline.
  Scenario Outline: A window written as <duration> limits a burst of calls and then lets calls through again
    Given I generate a unique resource name from "mcp-rl-short-window" and store it as "mcpName"
    And I generate a unique value from "mcp-rl-short-window" and store it as "mcpDisplayName"
    And I generate a unique API version from "mcp-rl-short-window" and store it as "mcpVersion"
    And I generate a unique API context from "/mcp-rl-short-window" and store it as "mcpContext"
    When I create MCP proxy from "resources/templates/mcp.yaml" with values:
      | apiVersion        | ${CTX:gatewaySpecVersion} |
      | name              | ${CTX:mcpName} |
      | displayName       | ${CTX:mcpDisplayName} |
      | version           | ${CTX:mcpVersion} |
      | context           | ${CTX:mcpContext} |
      | specVersion       | 2025-06-18 |
      | spec.upstream.url | http://testbench:3009${CTX:gatewayMCPUpstreamPath} |
      | spec.policies     | [{"name":"mcp-ratelimit","version":"v1","params":{"tools":[{"name":"add","limits":[{"limit":1,"duration":"<duration>"}]}]}}] |
    Then the resource creation response should indicate successful deployment

    # A tools rule does not count initialize, so waiting for the route with it spends none of the limit.
    When I set header "Content-Type" to "application/json"
    And I set header "Accept" to "application/json, text/event-stream"
    And I send a "POST" request to "${CTX:mcpContext}/mcp" until status 200 with body:
      """
      {"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"warmup","version":"1.0.0"}}}
      """

    When I send 5 concurrent "POST" requests to "${CTX:mcpContext}/mcp" with the body below, and some should return 200 while the rest return 429:
      """
      {"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"add","arguments":{"a":40,"b":60}}}
      """
    And I send a "POST" request to "${CTX:mcpContext}/mcp" until status 200 with body:
      """
      {"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"add","arguments":{"a":40,"b":60}}}
      """
    Then the response body should contain "The sum of 40 and 60 is 100."
    And the response header "X-RateLimit-Remaining" should be "0"

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the MCP proxy "${CTX:mcpName}"
    Then the response should be successful

    Examples: short windows
      | duration |
      # MRL #4: a decimal number of seconds.
      # MRL #11: the burst uses up the limit; once the window has passed, the next call is allowed
      # again.
      # Differs from the sheet, which says to wait for the window to pass and then call once: the repo
      # allows no sleeps, so this row keeps calling (each poll is a call) until one is allowed, and
      # does not show the moment the window ends.
      | 1.5s     |
      # MRL #4: milliseconds.
      | 500ms    |
