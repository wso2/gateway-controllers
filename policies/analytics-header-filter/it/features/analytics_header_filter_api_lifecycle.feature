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

@analytics-header-filter
Feature: Analytics header filter policy API lifecycle
  As an API developer
  I want the analytics header filter to apply wherever it is attached and whenever it changes
  So that analytics follows the filter through the API's lifecycle

  # How the filter applies at the API and operation levels, beside other policies, when it is
  # added, updated or recreated, and under concurrent requests. It behaves the same on every
  # gateway release. Scenarios that check response headers the backend actually returns are in
  # analytics_header_filter_response_headers_api_lifecycle.feature, because Gateway 1.2.0 cannot
  # pass them.

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"

  # Every scenario in this feature uses http://testbench:3000/analytics-headers as its
  # upstream. For every operation path under that prefix, the testbench's backend service
  # returns these fixed response headers:
  #
  #   X-Allowed-Response: allowed   -- usually the header a scenario expects to be kept
  #   X-Denied-Response:  denied    -- usually the header a scenario expects to be filtered out
  #   X-Removed-Response: removed   -- usually the header a scenario removes with remove-headers
  #   X-Multi-Response:   first     -- sent as two separate header lines, so the
  #   X-Multi-Response:   second       header carries multiple values
  #   Content-Type: application/json
  #
  # When the request carries X-Correlation-Id, the backend also returns its value as
  # X-Correlation-Response.
  #
  # It also reflects the request it received as JSON, with the request headers under
  # "headers". The "echoed header" steps read that to check what reached the upstream.

  Scenario Outline: An API-level policy filters analytics headers for every operation (<side> headers)
    Given I generate a unique value from "ahf-api-level-<side>" and store it as "apiName"
    And I generate a unique API version from "ahf-api-level-<side>" and store it as "apiVersion"
    And I generate a unique API context from "/ahf-api-level-<side>" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}         |
      | name                   | ${CTX:apiName}                    |
      | spec.displayName       | ${CTX:apiName}                    |
      | spec.version           | ${CTX:apiVersion}                 |
      | spec.context           | ${CTX:apiContext}/$version        |
      | spec.upstream.main.url | http://testbench:3000/analytics-headers |
      | spec.policies          | [{"name":"analytics-header-filter","version":"v1","params":{"request":{"mode":"deny","headers":["authorization"]},"response":{"mode":"deny","headers":["x-denied-response"]}}}] |
      | spec.operations        | [{"method":"GET","path":"/orders"},{"method":"GET","path":"/customers"}] |
    Then the response should be successful

    When I set header "Authorization" to "Bearer test-token"
    And I set header "X-Client-Id" to "test-client"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/orders" until status 200
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/customers" until status 200
    Then the latest analytics event for path "${CTX:apiContext}/${CTX:apiVersion}/orders" should not contain <side> header "<denied>"
    And the latest analytics event for path "${CTX:apiContext}/${CTX:apiVersion}/orders" should contain <side> header "<kept>"
    And the latest analytics event for path "${CTX:apiContext}/${CTX:apiVersion}/customers" should not contain <side> header "<denied>"
    And the latest analytics event for path "${CTX:apiContext}/${CTX:apiVersion}/customers" should contain <side> header "<kept>"

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/orders" until status 404
    And I wait for the config dump to stop containing a route with base path "${CTX:apiContext}"

    Examples: request headers
      | side    | denied        | kept        |
      | request | authorization | x-client-id |

  # Each operation carries its own filter, so every asserted header comes from a filtered side.
  # This checks operation scoping for response headers, and for request headers on gateway
  # releases that publish headers only for a side with a filter configured, where an operation
  # without the policy has no headers to compare.
  Scenario Outline: Each operation applies only its own operation-level filter (<side> headers)
    Given I generate a unique value from "ahf-op-own-<side>" and store it as "apiName"
    And I generate a unique API version from "ahf-op-own-<side>" and store it as "apiVersion"
    And I generate a unique API context from "/ahf-op-own-<side>" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}         |
      | name                   | ${CTX:apiName}                    |
      | spec.displayName       | ${CTX:apiName}                    |
      | spec.version           | ${CTX:apiVersion}                 |
      | spec.context           | ${CTX:apiContext}/$version        |
      | spec.upstream.main.url | http://testbench:3000/analytics-headers |
      | spec.operations        | [{"method":"GET","path":"/first","policies":[{"name":"analytics-header-filter","version":"v1","params":{"request":{"mode":"deny","headers":["authorization"]},"response":{"mode":"deny","headers":["x-denied-response"]}}}]},{"method":"GET","path":"/second","policies":[{"name":"analytics-header-filter","version":"v1","params":{"request":{"mode":"deny","headers":["x-client-id"]},"response":{"mode":"deny","headers":["x-allowed-response"]}}}]}] |
    Then the response should be successful

    When I set header "Authorization" to "Bearer test-token"
    And I set header "X-Client-Id" to "test-client"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/first" until status 200
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/second" until status 200
    Then the latest analytics event for path "${CTX:apiContext}/${CTX:apiVersion}/first" should not contain <side> header "<firstDenied>"
    And the latest analytics event for path "${CTX:apiContext}/${CTX:apiVersion}/first" should contain <side> header "<secondDenied>" with value "<secondDeniedValue>"
    And the latest analytics event for path "${CTX:apiContext}/${CTX:apiVersion}/second" should contain <side> header "<firstDenied>" with value "<firstDeniedValue>"
    And the latest analytics event for path "${CTX:apiContext}/${CTX:apiVersion}/second" should not contain <side> header "<secondDenied>"

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/first" until status 404
    And I wait for the config dump to stop containing a route with base path "${CTX:apiContext}"

    Examples: request headers
      | side    | firstDenied   | firstDeniedValue  | secondDenied | secondDeniedValue |
      | request | authorization | Bearer test-token | x-client-id  | test-client       |

  # A request rejected by api-key-auth or basic-ratelimit short-circuits before the filter
  # runs, so only the successful request's analytics event is asserted. Any events of the probe
  # are set aside so they cannot be mistaken for the successful request's event.
  Scenario: The filter does not change authentication or rate limiting behaviour
    Given I generate a unique value from "ahf-combined" and store it as "apiName"
    And I generate a unique API version from "ahf-combined" and store it as "apiVersion"
    And I generate a unique API context from "/ahf-combined" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}         |
      | name                   | ${CTX:apiName}                    |
      | spec.displayName       | ${CTX:apiName}                    |
      | spec.version           | ${CTX:apiVersion}                 |
      | spec.context           | ${CTX:apiContext}/$version        |
      | spec.upstream.main.url | http://testbench:3000/analytics-headers |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"GET","path":"/secured","policies":[{"name":"api-key-auth","version":"v1","params":{"key":"API-Key","in":"header"}},{"name":"basic-ratelimit","version":"v1","params":{"limits":[{"requests":3,"duration":"1h"}]}},{"name":"analytics-header-filter","version":"v1","params":{"request":{"mode":"deny","headers":["api-key"]}}}]}] |
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I send a "POST" request to the "gateway-controller" service at "/rest-apis/${CTX:apiName}/api-keys" with body:
      """
      {"name":"ahf-combined-caller"}
      """
    Then the response status should be 201
    And I store the JSON response field "apiKey.apiKey" as "callerKey"

    When I clear all headers
    And I set header "X-Client-Id" to "test-client"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/secured" until status 401
    And I wait for the analytics events for path "${CTX:apiContext}/${CTX:apiVersion}/secured" to settle and set them aside

    When I set header "API-Key" to "${CTX:callerKey}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/secured"
    Then the response status code should be 200
    And the response header "X-RateLimit-Limit" should be "3"
    And the latest analytics event for path "${CTX:apiContext}/${CTX:apiVersion}/secured" should have response status 200
    And the latest analytics event for path "${CTX:apiContext}/${CTX:apiVersion}/secured" should not contain request header "api-key"
    And the latest analytics event for path "${CTX:apiContext}/${CTX:apiVersion}/secured" should contain request header "x-client-id"

    When I send 2 "GET" requests to "${CTX:apiContext}/${CTX:apiVersion}/secured"
    Then the response status code should be 200
    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/secured"
    Then the response status code should be 429

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404
    And I wait for the config dump to stop containing a route with base path "${CTX:apiContext}"

  Scenario Outline: A header added by set-headers before the filter is filtered by the <mode> rule (<side> headers)
    Given I generate a unique value from "ahf-set-headers-<mode>-<side>" and store it as "apiName"
    And I generate a unique API version from "ahf-set-headers-<mode>-<side>" and store it as "apiVersion"
    And I generate a unique API context from "/ahf-set-headers-<mode>-<side>" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}         |
      | name                   | ${CTX:apiName}                    |
      | spec.displayName       | ${CTX:apiName}                    |
      | spec.version           | ${CTX:apiVersion}                 |
      | spec.context           | ${CTX:apiContext}/$version        |
      | spec.upstream.main.url | http://testbench:3000/analytics-headers |
      | spec.operations        | [{"method":"GET","path":"/added","policies":[{"name":"set-headers","version":"v1","params":{"request":{"headers":[{"name":"X-Added-Request","value":"added"}]},"response":{"headers":[{"name":"X-Added-Response","value":"added"}]}}},{"name":"analytics-header-filter","version":"v1","params":{"request":{"mode":"<mode>","headers":["x-added-request"]},"response":{"mode":"<mode>","headers":["x-added-response"]}}}]}] |
    Then the response should be successful

    When I set header "X-Client-Id" to "test-client"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/added" until status 200
    Then the response should contain echoed header "X-Added-Request" with value "added"
    And the response header "X-Added-Response" should be "added"
    And the latest analytics event for path "${CTX:apiContext}/${CTX:apiVersion}/added" should <addedAssertion> <side> header "<added>"
    And the latest analytics event for path "${CTX:apiContext}/${CTX:apiVersion}/added" should <otherAssertion> <side> header "<other>"

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/added" until status 404
    And I wait for the config dump to stop containing a route with base path "${CTX:apiContext}"

    Examples: request headers
      | mode  | side    | added           | other       | addedAssertion | otherAssertion |
      | deny  | request | x-added-request | x-client-id | not contain    | contain        |
      | allow | request | x-added-request | x-client-id | contain        | not contain    |

  Scenario Outline: Headers removed by remove-headers before the filter are absent from traffic and analytics (<side> headers)
    Given I generate a unique value from "ahf-remove-headers-<side>" and store it as "apiName"
    And I generate a unique API version from "ahf-remove-headers-<side>" and store it as "apiVersion"
    And I generate a unique API context from "/ahf-remove-headers-<side>" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}         |
      | name                   | ${CTX:apiName}                    |
      | spec.displayName       | ${CTX:apiName}                    |
      | spec.version           | ${CTX:apiVersion}                 |
      | spec.context           | ${CTX:apiContext}/$version        |
      | spec.upstream.main.url | http://testbench:3000/analytics-headers |
      | spec.operations        | [{"method":"GET","path":"/removed","policies":[{"name":"remove-headers","version":"v1","params":{"request":{"headers":[{"name":"X-Removed-Request"}]},"response":{"headers":[{"name":"X-Removed-Response"}]}}},{"name":"analytics-header-filter","version":"v1","params":{"request":{"mode":"deny","headers":["x-filtered-request"]},"response":{"mode":"deny","headers":["x-denied-response"]}}}]}] |
    Then the response should be successful

    When I set header "X-Removed-Request" to "removed"
    And I set header "X-Filtered-Request" to "filtered"
    And I set header "X-Client-Id" to "test-client"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/removed" until status 200
    Then the response should not contain echoed header "X-Removed-Request"
    And the response should contain echoed header "X-Filtered-Request" with value "filtered"
    And the response should contain echoed header "X-Client-Id" with value "test-client"
    And the response header "X-Removed-Response" should not exist
    And the response header "X-Denied-Response" should be "denied"
    And the response header "X-Allowed-Response" should be "allowed"
    And the latest analytics event for path "${CTX:apiContext}/${CTX:apiVersion}/removed" should not contain <side> header "<removed>"
    And the latest analytics event for path "${CTX:apiContext}/${CTX:apiVersion}/removed" should not contain <side> header "<denied>"
    And the latest analytics event for path "${CTX:apiContext}/${CTX:apiVersion}/removed" should contain <side> header "<kept>" with value "<keptValue>"

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/removed" until status 404
    And I wait for the config dump to stop containing a route with base path "${CTX:apiContext}"

    Examples: request headers
      | side    | removed           | denied             | kept        | keptValue   |
      | request | x-removed-request | x-filtered-request | x-client-id | test-client |

  # The filter has no data-plane effect, so propagation of the update is observed through the
  # policy-engine config dump. The API serves traffic before the update, and the events of that
  # traffic are set aside, so the assertions cannot match an event recorded before the update.
  # The events recorded before the update are not asserted: analytics without the filter is covered
  # by "Analytics captures headers normally when the filter is not attached" in
  # analytics_header_filter_capture_without_filter.feature, which keeps this scenario runnable on
  # releases that publish headers only for a side with a filter.
  Scenario Outline: Adding the filter to an already deployed API filters subsequent analytics events (<side> headers)
    Given I generate a unique value from "ahf-added-later-<side>" and store it as "apiName"
    And I generate a unique API version from "ahf-added-later-<side>" and store it as "apiVersion"
    And I generate a unique API context from "/ahf-added-later-<side>" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}         |
      | name                   | ${CTX:apiName}                    |
      | spec.displayName       | ${CTX:apiName}                    |
      | spec.version           | ${CTX:apiVersion}                 |
      | spec.context           | ${CTX:apiContext}/$version        |
      | spec.upstream.main.url | http://testbench:3000/analytics-headers |
      | spec.operations        | [{"method":"GET","path":"/added-later"}] |
    Then the response should be successful

    When I set header "Authorization" to "Bearer test-token"
    And I set header "X-Client-Id" to "test-client"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/added-later" until status 200
    And I wait for an analytics event for path "${CTX:apiContext}/${CTX:apiVersion}/added-later" with response status 200 and set aside the path's events

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I update API "${CTX:apiName}" from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}         |
      | name                   | ${CTX:apiName}                    |
      | spec.displayName       | ${CTX:apiName}                    |
      | spec.version           | ${CTX:apiVersion}                 |
      | spec.context           | ${CTX:apiContext}/$version        |
      | spec.upstream.main.url | http://testbench:3000/analytics-headers |
      | spec.operations        | [{"method":"GET","path":"/added-later","policies":[{"name":"analytics-header-filter","version":"v1","params":{"request":{"mode":"deny","headers":["authorization"]},"response":{"mode":"deny","headers":["x-denied-response"]}}}]}] |
    Then the response should be successful
    And the config dump should contain policy "analytics-header-filter" for route "${CTX:apiContext}/${CTX:apiVersion}/added-later"

    When I clear all headers
    And I set header "Authorization" to "Bearer test-token"
    And I set header "X-Client-Id" to "test-client"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/added-later"
    Then the response status code should be 200
    And the latest analytics event for path "${CTX:apiContext}/${CTX:apiVersion}/added-later" should not contain <side> header "<denied>"
    And the latest analytics event for path "${CTX:apiContext}/${CTX:apiVersion}/added-later" should contain <side> header "<kept>" with value "<keptValue>"

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/added-later" until status 404
    And I wait for the config dump to stop containing a route with base path "${CTX:apiContext}"

    Examples: request headers
      | side    | denied        | kept        | keptValue   |
      | request | authorization | x-client-id | test-client |

  # Each update keeps the policy name, so propagation is observed through a parameter that
  # changes in that update. The events recorded before each update are set aside, so every
  # assertion reads an event produced under the configuration being asserted.
  Scenario Outline: Updating the filter configuration applies the new rules to subsequent analytics events (<side> headers)
    Given I generate a unique value from "ahf-reconfigured-<side>" and store it as "apiName"
    And I generate a unique API version from "ahf-reconfigured-<side>" and store it as "apiVersion"
    And I generate a unique API context from "/ahf-reconfigured-<side>" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}         |
      | name                   | ${CTX:apiName}                    |
      | spec.displayName       | ${CTX:apiName}                    |
      | spec.version           | ${CTX:apiVersion}                 |
      | spec.context           | ${CTX:apiContext}/$version        |
      | spec.upstream.main.url | http://testbench:3000/analytics-headers |
      | spec.operations        | [{"method":"GET","path":"/reconfigured","policies":[{"name":"analytics-header-filter","version":"v1","params":{"request":{"mode":"deny","headers":["x-first"]},"response":{"mode":"deny","headers":["x-denied-response"]}}}]}] |
    Then the response should be successful

    When I set header "X-First" to "first"
    And I set header "X-Second" to "second"
    And I set header "X-Client-Id" to "test-client"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/reconfigured" until status 200
    Then the latest analytics event for path "${CTX:apiContext}/${CTX:apiVersion}/reconfigured" should not contain <side> header "<first>"
    And the latest analytics event for path "${CTX:apiContext}/${CTX:apiVersion}/reconfigured" should contain <side> header "<second>" with value "<secondValue>"
    And the latest analytics event for path "${CTX:apiContext}/${CTX:apiVersion}/reconfigured" should contain <side> header "<other>" with value "<otherValue>"
    And I wait for the analytics events for path "${CTX:apiContext}/${CTX:apiVersion}/reconfigured" to settle and set them aside

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I update API "${CTX:apiName}" from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}         |
      | name                   | ${CTX:apiName}                    |
      | spec.displayName       | ${CTX:apiName}                    |
      | spec.version           | ${CTX:apiVersion}                 |
      | spec.context           | ${CTX:apiContext}/$version        |
      | spec.upstream.main.url | http://testbench:3000/analytics-headers |
      | spec.operations        | [{"method":"GET","path":"/reconfigured","policies":[{"name":"analytics-header-filter","version":"v1","params":{"request":{"mode":"allow","headers":["x-first"]},"response":{"mode":"allow","headers":["x-denied-response"]}}}]}] |
    Then the response should be successful
    And the config dump should contain policy "analytics-header-filter" for route "${CTX:apiContext}/${CTX:apiVersion}/reconfigured" with parameter "request.mode" set to "allow"

    When I clear all headers
    And I set header "X-First" to "first"
    And I set header "X-Second" to "second"
    And I set header "X-Client-Id" to "test-client"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/reconfigured"
    Then the response status code should be 200
    And the latest analytics event for path "${CTX:apiContext}/${CTX:apiVersion}/reconfigured" should contain <side> header "<first>" with value "<firstValue>"
    And the latest analytics event for path "${CTX:apiContext}/${CTX:apiVersion}/reconfigured" should not contain <side> header "<second>"
    And the latest analytics event for path "${CTX:apiContext}/${CTX:apiVersion}/reconfigured" should not contain <side> header "<other>"
    And I wait for the analytics events for path "${CTX:apiContext}/${CTX:apiVersion}/reconfigured" to settle and set them aside

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I update API "${CTX:apiName}" from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}         |
      | name                   | ${CTX:apiName}                    |
      | spec.displayName       | ${CTX:apiName}                    |
      | spec.version           | ${CTX:apiVersion}                 |
      | spec.context           | ${CTX:apiContext}/$version        |
      | spec.upstream.main.url | http://testbench:3000/analytics-headers |
      | spec.operations        | [{"method":"GET","path":"/reconfigured","policies":[{"name":"analytics-header-filter","version":"v1","params":{"request":{"mode":"allow","headers":["x-second"]},"response":{"mode":"allow","headers":["x-allowed-response"]}}}]}] |
    Then the response should be successful
    And the config dump should contain policy "analytics-header-filter" for route "${CTX:apiContext}/${CTX:apiVersion}/reconfigured" with parameter "request.headers.0" set to "x-second"

    When I clear all headers
    And I set header "X-First" to "first"
    And I set header "X-Second" to "second"
    And I set header "X-Client-Id" to "test-client"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/reconfigured"
    Then the response status code should be 200
    And the latest analytics event for path "${CTX:apiContext}/${CTX:apiVersion}/reconfigured" should contain <side> header "<second>" with value "<secondValue>"
    And the latest analytics event for path "${CTX:apiContext}/${CTX:apiVersion}/reconfigured" should not contain <side> header "<first>"
    And the latest analytics event for path "${CTX:apiContext}/${CTX:apiVersion}/reconfigured" should not contain <side> header "<other>"

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/reconfigured" until status 404
    And I wait for the config dump to stop containing a route with base path "${CTX:apiContext}"

    # Per side, the filter first denies <first>, then allows only <first>, then allows only
    # <second>. <other> is never configured, so it shows whether each mode keeps or drops the
    # headers the configuration does not name.
    Examples: request headers
      | side    | first   | firstValue | second   | secondValue | other       | otherValue  |
      | request | x-first | first      | x-second | second      | x-client-id | test-client |

  # Every request targets one operation, so all events share one URI. Each request carries its
  # own X-Correlation-Id, which its event records as a request header, so every event can be tied
  # to the request that produced it. The backend also reflects it as X-Correlation-Response.
  Scenario Outline: Concurrent requests with different headers each produce their own filtered analytics event (<side> headers)
    Given I generate a unique value from "ahf-concurrent-<side>" and store it as "apiName"
    And I generate a unique API version from "ahf-concurrent-<side>" and store it as "apiVersion"
    And I generate a unique API context from "/ahf-concurrent-<side>" and store it as "apiContext"
    And I generate a unique value from "ahf-req" and store it as "requestId"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}         |
      | name                   | ${CTX:apiName}                    |
      | spec.displayName       | ${CTX:apiName}                    |
      | spec.version           | ${CTX:apiVersion}                 |
      | spec.context           | ${CTX:apiContext}/$version        |
      | spec.upstream.main.url | http://testbench:3000/analytics-headers |
      | spec.operations        | [{"method":"GET","path":"/concurrent","policies":[{"name":"analytics-header-filter","version":"v1","params":{"request":{"mode":"deny","headers":["x-secret-token"]},"response":{"mode":"deny","headers":["x-denied-response"]}}}]}] |
    Then the response should be successful

    When I clear all headers
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/concurrent" until status 200
    And I wait for an analytics event for path "${CTX:apiContext}/${CTX:apiVersion}/concurrent" with response status 200 and set aside the path's events

    When I send 100 concurrent "GET" requests to "${CTX:apiContext}/${CTX:apiVersion}/concurrent" with per-request headers:
      | X-Correlation-Id | ${CTX:requestId}        |
      | X-Tenant-Data    | ${CTX:requestId}-data   |
      | X-Secret-Token   | ${CTX:requestId}-secret |
    Then the analytics events for path "${CTX:apiContext}/${CTX:apiVersion}/concurrent" should record 100 requests identified by request header "X-Correlation-Id" with prefix "${CTX:requestId}" and headers:
      | <side> | <perRequest> | contain     | <perRequestValue> |
      | <side> | <denied>     | not contain |                   |

    When I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/concurrent" until status 404
    And I wait for the config dump to stop containing a route with base path "${CTX:apiContext}"

    Examples: request headers
      | side    | perRequest    | perRequestValue       | denied         |
      | request | x-tenant-data | ${CTX:requestId}-data | x-secret-token |

  # The API is recreated with the same name, version, and context, so only the filter
  # configuration distinguishes the two deployments. The path's events are set aside once
  # the old route is gone, so events from the deletion polling cannot be read as new ones.
  Scenario Outline: Recreating a deleted API with a different filter configuration applies only the new rules (<side> headers)
    Given I generate a unique value from "ahf-recreated-<side>" and store it as "apiName"
    And I generate a unique API version from "ahf-recreated-<side>" and store it as "apiVersion"
    And I generate a unique API context from "/ahf-recreated-<side>" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}         |
      | name                   | ${CTX:apiName}                    |
      | spec.displayName       | ${CTX:apiName}                    |
      | spec.version           | ${CTX:apiVersion}                 |
      | spec.context           | ${CTX:apiContext}/$version        |
      | spec.upstream.main.url | http://testbench:3000/analytics-headers |
      | spec.operations        | [{"method":"GET","path":"/recreated","policies":[{"name":"analytics-header-filter","version":"v1","params":{"request":{"mode":"deny","headers":["x-first"]},"response":{"mode":"deny","headers":["x-denied-response"]}}}]}] |
    Then the response should be successful

    When I clear all headers
    And I set header "X-First" to "first"
    And I set header "X-Second" to "second"
    And I set header "X-Client-Id" to "test-client"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/recreated" until status 200
    Then the latest analytics event for path "${CTX:apiContext}/${CTX:apiVersion}/recreated" should not contain <side> header "<first>"
    And the latest analytics event for path "${CTX:apiContext}/${CTX:apiVersion}/recreated" should contain <side> header "<second>" with value "<secondValue>"

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/recreated" until status 404
    And I wait for the config dump to stop containing a route with base path "${CTX:apiContext}"
    And I wait for the analytics events for path "${CTX:apiContext}/${CTX:apiVersion}/recreated" to settle and set them aside

    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}         |
      | name                   | ${CTX:apiName}                    |
      | spec.displayName       | ${CTX:apiName}                    |
      | spec.version           | ${CTX:apiVersion}                 |
      | spec.context           | ${CTX:apiContext}/$version        |
      | spec.upstream.main.url | http://testbench:3000/analytics-headers |
      | spec.operations        | [{"method":"GET","path":"/recreated","policies":[{"name":"analytics-header-filter","version":"v1","params":{"request":{"mode":"allow","headers":["x-first"]},"response":{"mode":"allow","headers":["x-denied-response"]}}}]}] |
    Then the response should be successful
    And the config dump should contain policy "analytics-header-filter" for route "${CTX:apiContext}/${CTX:apiVersion}/recreated" with parameter "request.mode" set to "allow"

    When I clear all headers
    And I set header "X-First" to "first"
    And I set header "X-Second" to "second"
    And I set header "X-Client-Id" to "test-client"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/recreated" until status 200
    Then the latest analytics event for path "${CTX:apiContext}/${CTX:apiVersion}/recreated" should contain <side> header "<first>" with value "<firstValue>"
    And the latest analytics event for path "${CTX:apiContext}/${CTX:apiVersion}/recreated" should not contain <side> header "<second>"
    And the latest analytics event for path "${CTX:apiContext}/${CTX:apiVersion}/recreated" should not contain <side> header "<other>"

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/recreated" until status 404
    And I wait for the config dump to stop containing a route with base path "${CTX:apiContext}"

    # Per side, the first deployment denies <first> and the recreated one allows only <first>.
    # <other> is never configured, so the recreated allow rule must drop it.
    Examples: request headers
      | side    | first   | firstValue | second   | secondValue | other       |
      | request | x-first | first      | x-second | second      | x-client-id |
