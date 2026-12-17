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

@subscription-tool-ratelimit
Feature: Subscription tool-call rate limit policy
  As an MCP server owner
  I want the subscription-tool-ratelimit policy to enforce a subscription plan's tool-call limit
  So that each subscription gets the tool calls its plan allows, and is told how many remain

  # The plan's tool-call-count condition is recorded by subscription-validation v2. Plans with
  # conditions need a gateway controller that takes them (wso2/api-platform#4095). Windows are an
  # hour long, so a sequence can't cross a boundary.

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"

  Scenario: Tool calls within the plan's limit pass with rate-limit headers, and the next is rejected as JSON-RPC
    Given I generate a unique resource name from "sub-tool-reject" and store it as "mcpName"
    And I generate a unique value from "sub-tool-reject" and store it as "mcpDisplayName"
    And I generate a unique API version from "sub-tool-reject" and store it as "mcpVersion"
    And I generate a unique API context from "/sub-tool-reject" and store it as "mcpContext"
    And I generate a unique value from "sub-tool-reject-plan" and store it as "planName"
    And I generate a unique value from "sub-tool-reject-key" and store it as "subscriptionKey"
    When I send a "POST" request to the "gateway-controller" service at "/subscription-plans" with body:
      """
      {"planName":"${CTX:planName}","conditions":[{"type":"tool-call-count","params":{"limits":[{"count":2,"timeUnit":"HOUR"}],"onExceed":"reject"}}]}
      """
    Then the response status code should be 201
    And I store the JSON response field "id" as "planId"
    When I create MCP proxy from "resources/templates/mcp.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:mcpName} |
      | displayName            | ${CTX:mcpDisplayName} |
      | version                | ${CTX:mcpVersion} |
      | context                | ${CTX:mcpContext} |
      | specVersion            | 2025-06-18 |
      | spec.upstream.url      | http://testbench:3009${CTX:gatewayMCPUpstreamPath} |
      | spec.subscriptionPlans | ["${CTX:planName}"] |
      | spec.policies          | [{"name":"subscription-validation","version":"v2","params":{"subscriptionKeyHeader":"Subscription-Key"}},{"name":"subscription-tool-ratelimit","version":"v1","params":{}}] |
    Then the resource creation response should indicate successful deployment
    When I send a "POST" request to the "gateway-controller" service at "/subscriptions" with body:
      """
      {"apiId":"${CTX:mcpName}","subscriptionPlanId":"${CTX:planId}","subscriptionToken":"${CTX:subscriptionKey}"}
      """
    Then the response status code should be 201
    And I store the JSON response field "id" as "subscriptionId"
    When I clear all headers
    And I set header "Content-Type" to "application/json"
    And I set header "Accept" to "application/json, text/event-stream"
    And I set header "Subscription-Key" to "${CTX:subscriptionKey}"
    # initialize isn't a tool call: it isn't counted. Until the subscription reaches the gateway the
    # request is refused (403).
    And I send a "POST" request to "${CTX:mcpContext}/mcp" until status 200 with body:
      """
      {"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"it","version":"1.0.0"}}}
      """
    When I send a "POST" request to "${CTX:mcpContext}/mcp" with body:
      """
      {"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"add","arguments":{"a":1,"b":2}}}
      """
    Then the response status code should be 200
    And the response header "x-ratelimit-limit" should be "2"
    And the response header "x-ratelimit-remaining" should be "1"
    And the response header "ratelimit-policy" should be "2;w=3600"
    When I send a "POST" request to "${CTX:mcpContext}/mcp" with body:
      """
      {"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"add","arguments":{"a":1,"b":2}}}
      """
    Then the response status code should be 200
    And the response header "x-ratelimit-remaining" should be "0"
    When I send a "POST" request to "${CTX:mcpContext}/mcp" with body:
      """
      {"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"add","arguments":{"a":1,"b":2}}}
      """
    Then the response status code should be 429
    And the JSON response field "jsonrpc" should be "2.0"
    And the JSON response field "id" should be 3
    And the response body should contain "-32000"
    And the JSON response field "error.data.condition" should be "tool-calls"
    And the response body should contain "limit exceeded: 2 tool calls per 1 hour"
    And the response header "x-ratelimit-remaining" should be "0"
    And the response header "retry-after" should exist
    # A request that isn't a tool call is not counted, so it still passes.
    When I send a "POST" request to "${CTX:mcpContext}/mcp" with body:
      """
      {"jsonrpc":"2.0","id":4,"method":"tools/list","params":{}}
      """
    Then the response status code should be 200

    When I clear all headers
    And I send a "DELETE" request to the "gateway-controller" service at "/subscriptions/${CTX:subscriptionId}"
    And I delete the MCP proxy "${CTX:mcpName}"
    And I send a "DELETE" request to the "gateway-controller" service at "/subscription-plans/${CTX:planId}"

  Scenario: With onExceed allow, a tool call over the plan's limit passes
    Given I generate a unique resource name from "sub-tool-allow" and store it as "mcpName"
    And I generate a unique value from "sub-tool-allow" and store it as "mcpDisplayName"
    And I generate a unique API version from "sub-tool-allow" and store it as "mcpVersion"
    And I generate a unique API context from "/sub-tool-allow" and store it as "mcpContext"
    And I generate a unique value from "sub-tool-allow-plan" and store it as "planName"
    And I generate a unique value from "sub-tool-allow-key" and store it as "subscriptionKey"
    When I send a "POST" request to the "gateway-controller" service at "/subscription-plans" with body:
      """
      {"planName":"${CTX:planName}","conditions":[{"type":"tool-call-count","params":{"limits":[{"count":1,"timeUnit":"HOUR"}],"onExceed":"allow"}}]}
      """
    Then the response status code should be 201
    And I store the JSON response field "id" as "planId"
    When I create MCP proxy from "resources/templates/mcp.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:mcpName} |
      | displayName            | ${CTX:mcpDisplayName} |
      | version                | ${CTX:mcpVersion} |
      | context                | ${CTX:mcpContext} |
      | specVersion            | 2025-06-18 |
      | spec.upstream.url      | http://testbench:3009${CTX:gatewayMCPUpstreamPath} |
      | spec.subscriptionPlans | ["${CTX:planName}"] |
      | spec.policies          | [{"name":"subscription-validation","version":"v2","params":{"subscriptionKeyHeader":"Subscription-Key"}},{"name":"subscription-tool-ratelimit","version":"v1","params":{}}] |
    Then the resource creation response should indicate successful deployment
    When I send a "POST" request to the "gateway-controller" service at "/subscriptions" with body:
      """
      {"apiId":"${CTX:mcpName}","subscriptionPlanId":"${CTX:planId}","subscriptionToken":"${CTX:subscriptionKey}"}
      """
    Then the response status code should be 201
    And I store the JSON response field "id" as "subscriptionId"
    When I clear all headers
    And I set header "Content-Type" to "application/json"
    And I set header "Accept" to "application/json, text/event-stream"
    And I set header "Subscription-Key" to "${CTX:subscriptionKey}"
    # initialize isn't a tool call: it isn't counted. Until the subscription reaches the gateway the
    # request is refused (403).
    And I send a "POST" request to "${CTX:mcpContext}/mcp" until status 200 with body:
      """
      {"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"it","version":"1.0.0"}}}
      """
    When I send a "POST" request to "${CTX:mcpContext}/mcp" with body:
      """
      {"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"add","arguments":{"a":1,"b":2}}}
      """
    Then the response status code should be 200
    When I send a "POST" request to "${CTX:mcpContext}/mcp" with body:
      """
      {"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"add","arguments":{"a":1,"b":2}}}
      """
    Then the response status code should be 200
    And the response header "x-ratelimit-limit" should be "1"
    And the response header "x-ratelimit-remaining" should be "0"

    When I clear all headers
    And I send a "DELETE" request to the "gateway-controller" service at "/subscriptions/${CTX:subscriptionId}"
    And I delete the MCP proxy "${CTX:mcpName}"
    And I send a "DELETE" request to the "gateway-controller" service at "/subscription-plans/${CTX:planId}"

  Scenario: A plan without a tool-call limit doesn't limit tool calls
    Given I generate a unique resource name from "sub-tool-none" and store it as "mcpName"
    And I generate a unique value from "sub-tool-none" and store it as "mcpDisplayName"
    And I generate a unique API version from "sub-tool-none" and store it as "mcpVersion"
    And I generate a unique API context from "/sub-tool-none" and store it as "mcpContext"
    And I generate a unique value from "sub-tool-none-plan" and store it as "planName"
    And I generate a unique value from "sub-tool-none-key" and store it as "subscriptionKey"
    When I send a "POST" request to the "gateway-controller" service at "/subscription-plans" with body:
      """
      {"planName":"${CTX:planName}","conditions":[{"type":"request-count","params":{"limits":[{"count":100,"timeUnit":"HOUR"}]}}]}
      """
    Then the response status code should be 201
    And I store the JSON response field "id" as "planId"
    When I create MCP proxy from "resources/templates/mcp.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:mcpName} |
      | displayName            | ${CTX:mcpDisplayName} |
      | version                | ${CTX:mcpVersion} |
      | context                | ${CTX:mcpContext} |
      | specVersion            | 2025-06-18 |
      | spec.upstream.url      | http://testbench:3009${CTX:gatewayMCPUpstreamPath} |
      | spec.subscriptionPlans | ["${CTX:planName}"] |
      | spec.policies          | [{"name":"subscription-validation","version":"v2","params":{"subscriptionKeyHeader":"Subscription-Key"}},{"name":"subscription-tool-ratelimit","version":"v1","params":{}}] |
    Then the resource creation response should indicate successful deployment
    When I send a "POST" request to the "gateway-controller" service at "/subscriptions" with body:
      """
      {"apiId":"${CTX:mcpName}","subscriptionPlanId":"${CTX:planId}","subscriptionToken":"${CTX:subscriptionKey}"}
      """
    Then the response status code should be 201
    And I store the JSON response field "id" as "subscriptionId"
    When I clear all headers
    And I set header "Content-Type" to "application/json"
    And I set header "Accept" to "application/json, text/event-stream"
    And I set header "Subscription-Key" to "${CTX:subscriptionKey}"
    # initialize isn't a tool call: it isn't counted. Until the subscription reaches the gateway the
    # request is refused (403).
    And I send a "POST" request to "${CTX:mcpContext}/mcp" until status 200 with body:
      """
      {"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"it","version":"1.0.0"}}}
      """
    When I send a "POST" request to "${CTX:mcpContext}/mcp" with body:
      """
      {"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"add","arguments":{"a":1,"b":2}}}
      """
    Then the response status code should be 200
    And the response header "x-ratelimit-limit" should not exist
    When I send a "POST" request to "${CTX:mcpContext}/mcp" with body:
      """
      {"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"add","arguments":{"a":1,"b":2}}}
      """
    Then the response status code should be 200

    When I clear all headers
    And I send a "DELETE" request to the "gateway-controller" service at "/subscriptions/${CTX:subscriptionId}"
    And I delete the MCP proxy "${CTX:mcpName}"
    And I send a "DELETE" request to the "gateway-controller" service at "/subscription-plans/${CTX:planId}"

  # A 2026-07-28 request mirrors its method and tool name into the Mcp-Method and Mcp-Name headers;
  # the policy counts it from them. The first call, retried until the subscription has reached the
  # gateway, is itself a counted tool call.
  Scenario: A 2026-07-28 tool call is counted from its headers
    Given I generate a unique resource name from "sub-tool-modern" and store it as "mcpName"
    And I generate a unique value from "sub-tool-modern" and store it as "mcpDisplayName"
    And I generate a unique API version from "sub-tool-modern" and store it as "mcpVersion"
    And I generate a unique API context from "/sub-tool-modern" and store it as "mcpContext"
    And I generate a unique value from "sub-tool-modern-plan" and store it as "planName"
    And I generate a unique value from "sub-tool-modern-key" and store it as "subscriptionKey"
    When I send a "POST" request to the "gateway-controller" service at "/subscription-plans" with body:
      """
      {"planName":"${CTX:planName}","conditions":[{"type":"tool-call-count","params":{"limits":[{"count":2,"timeUnit":"HOUR"}],"onExceed":"reject"}}]}
      """
    Then the response status code should be 201
    And I store the JSON response field "id" as "planId"
    When I create MCP proxy from "resources/templates/mcp.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:mcpName} |
      | displayName            | ${CTX:mcpDisplayName} |
      | version                | ${CTX:mcpVersion} |
      | context                | ${CTX:mcpContext} |
      | specVersion            | 2026-07-28 |
      | spec.upstream.url      | http://testbench:3009${CTX:gatewayMCPUpstreamPath} |
      | spec.subscriptionPlans | ["${CTX:planName}"] |
      | spec.policies          | [{"name":"subscription-validation","version":"v2","params":{"subscriptionKeyHeader":"Subscription-Key"}},{"name":"subscription-tool-ratelimit","version":"v1","params":{}}] |
    Then the resource creation response should indicate successful deployment
    When I send a "POST" request to the "gateway-controller" service at "/subscriptions" with body:
      """
      {"apiId":"${CTX:mcpName}","subscriptionPlanId":"${CTX:planId}","subscriptionToken":"${CTX:subscriptionKey}"}
      """
    Then the response status code should be 201
    And I store the JSON response field "id" as "subscriptionId"
    When I clear all headers
    And I set header "Content-Type" to "application/json"
    And I set header "Accept" to "application/json, text/event-stream"
    And I set header "Subscription-Key" to "${CTX:subscriptionKey}"
    And I set header "MCP-Protocol-Version" to "2026-07-28"
    And I set header "Mcp-Method" to "tools/call"
    And I set header "Mcp-Name" to "add"
    And I send a "POST" request to "${CTX:mcpContext}/mcp" until status 200 with body:
      """
      {"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"add","arguments":{"a":1,"b":2},"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientInfo":{"name":"it","version":"1.0.0"},"io.modelcontextprotocol/clientCapabilities":{}}}}
      """
    Then the response header "x-ratelimit-remaining" should be "1"
    When I send a "POST" request to "${CTX:mcpContext}/mcp" with body:
      """
      {"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"add","arguments":{"a":1,"b":2},"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientInfo":{"name":"it","version":"1.0.0"},"io.modelcontextprotocol/clientCapabilities":{}}}}
      """
    Then the response status code should be 200
    When I send a "POST" request to "${CTX:mcpContext}/mcp" with body:
      """
      {"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"add","arguments":{"a":1,"b":2},"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientInfo":{"name":"it","version":"1.0.0"},"io.modelcontextprotocol/clientCapabilities":{}}}}
      """
    Then the response status code should be 429
    And the response body should contain "limit exceeded: 2 tool calls per 1 hour"

    When I clear all headers
    And I send a "DELETE" request to the "gateway-controller" service at "/subscriptions/${CTX:subscriptionId}"
    And I delete the MCP proxy "${CTX:mcpName}"
    And I send a "DELETE" request to the "gateway-controller" service at "/subscription-plans/${CTX:planId}"

  Scenario Outline: A plan's <unit> tool-call limit is described in the rejection
    Given I generate a unique resource name from "sub-tool-<key>" and store it as "mcpName"
    And I generate a unique value from "sub-tool-<key>" and store it as "mcpDisplayName"
    And I generate a unique API version from "sub-tool-<key>" and store it as "mcpVersion"
    And I generate a unique API context from "/sub-tool-<key>" and store it as "mcpContext"
    And I generate a unique value from "sub-tool-<key>-plan" and store it as "planName"
    And I generate a unique value from "sub-tool-<key>-key" and store it as "subscriptionKey"
    When I send a "POST" request to the "gateway-controller" service at "/subscription-plans" with body:
      """
      {"planName":"${CTX:planName}","conditions":[{"type":"tool-call-count","params":{"limits":[{"count":1,"timeUnit":"<unit>"}],"onExceed":"reject"}}]}
      """
    Then the response status code should be 201
    And I store the JSON response field "id" as "planId"
    When I create MCP proxy from "resources/templates/mcp.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:mcpName} |
      | displayName            | ${CTX:mcpDisplayName} |
      | version                | ${CTX:mcpVersion} |
      | context                | ${CTX:mcpContext} |
      | specVersion            | 2025-06-18 |
      | spec.upstream.url      | http://testbench:3009${CTX:gatewayMCPUpstreamPath} |
      | spec.subscriptionPlans | ["${CTX:planName}"] |
      | spec.policies          | [{"name":"subscription-validation","version":"v2","params":{"subscriptionKeyHeader":"Subscription-Key"}},{"name":"subscription-tool-ratelimit","version":"v1","params":{}}] |
    Then the resource creation response should indicate successful deployment
    When I send a "POST" request to the "gateway-controller" service at "/subscriptions" with body:
      """
      {"apiId":"${CTX:mcpName}","subscriptionPlanId":"${CTX:planId}","subscriptionToken":"${CTX:subscriptionKey}"}
      """
    Then the response status code should be 201
    And I store the JSON response field "id" as "subscriptionId"
    When I clear all headers
    And I set header "Content-Type" to "application/json"
    And I set header "Accept" to "application/json, text/event-stream"
    And I set header "Subscription-Key" to "${CTX:subscriptionKey}"
    And I send a "POST" request to "${CTX:mcpContext}/mcp" until status 200 with body:
      """
      {"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"it","version":"1.0.0"}}}
      """
    When I send a "POST" request to "${CTX:mcpContext}/mcp" with body:
      """
      {"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"add","arguments":{"a":1,"b":2}}}
      """
    Then the response status code should be 200
    And the response header "ratelimit-policy" should be "1;w=<seconds>"
    When I send a "POST" request to "${CTX:mcpContext}/mcp" with body:
      """
      {"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"add","arguments":{"a":1,"b":2}}}
      """
    Then the response status code should be 429
    And the response body should contain "limit exceeded: 1 tool calls per <words>"

    When I clear all headers
    And I send a "DELETE" request to the "gateway-controller" service at "/subscriptions/${CTX:subscriptionId}"
    And I delete the MCP proxy "${CTX:mcpName}"
    And I send a "DELETE" request to the "gateway-controller" service at "/subscription-plans/${CTX:planId}"

    Examples:
      | unit   | key   | seconds | words    |
      | MINUTE | min   | 60      | 1 minute |
      | DAY    | day   | 86400   | 1 day    |
      | MONTH  | month | 2592000 | 1 month  |

  # On an API that isn't an MCP proxy no resolver reads the body, so the policy reads the JSON-RPC
  # method itself; a non-tool request (initialize) isn't counted.
  Scenario: On a REST API in front of an MCP server, tool calls are counted from the request body
    Given I generate a unique value from "sub-tool-rest" and store it as "apiName"
    And I generate a unique API version from "sub-tool-rest" and store it as "apiVersion"
    And I generate a unique API context from "/sub-tool-rest" and store it as "apiContext"
    And I generate a unique value from "sub-tool-rest-plan" and store it as "planName"
    And I generate a unique value from "sub-tool-rest-key" and store it as "subscriptionKey"
    When I send a "POST" request to the "gateway-controller" service at "/subscription-plans" with body:
      """
      {"planName":"${CTX:planName}","conditions":[{"type":"tool-call-count","params":{"limits":[{"count":1,"timeUnit":"HOUR"}],"onExceed":"reject"}}]}
      """
    Then the response status code should be 201
    And I store the JSON response field "id" as "planId"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName}            |
      | spec.displayName       | ${CTX:apiName}            |
      | spec.version           | ${CTX:apiVersion}         |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3009     |
      | spec.subscriptionPlans | ["${CTX:planName}"]        |
      | spec.operations        | [{"method":"POST","path":"/mcp","policies":[{"name":"subscription-validation","version":"v2","params":{"subscriptionKeyHeader":"Subscription-Key"}},{"name":"subscription-tool-ratelimit","version":"v1","params":{}}]}] |
    Then the response should be successful
    When I send a "POST" request to the "gateway-controller" service at "/subscriptions" with body:
      """
      {"apiId":"${CTX:apiName}","subscriptionPlanId":"${CTX:planId}","subscriptionToken":"${CTX:subscriptionKey}"}
      """
    Then the response status code should be 201
    And I store the JSON response field "id" as "subscriptionId"
    When I clear all headers
    And I set header "Content-Type" to "application/json"
    And I set header "Accept" to "application/json, text/event-stream"
    And I set header "Subscription-Key" to "${CTX:subscriptionKey}"
    And I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/mcp" until status 200 with body:
      """
      {"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"it","version":"1.0.0"}}}
      """
    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/mcp" with body:
      """
      {"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"add","arguments":{"a":1,"b":2}}}
      """
    Then the response status code should be 200
    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/mcp" with body:
      """
      {"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"add","arguments":{"a":1,"b":2}}}
      """
    Then the response status code should be 429
    And the JSON response field "id" should be 2
    And the response body should contain "limit exceeded: 1 tool calls per 1 hour"

    When I clear all headers
    And I send a "DELETE" request to the "gateway-controller" service at "/subscriptions/${CTX:subscriptionId}"
    And I delete the API "${CTX:apiName}"
    And I send a "DELETE" request to the "gateway-controller" service at "/subscription-plans/${CTX:planId}"
