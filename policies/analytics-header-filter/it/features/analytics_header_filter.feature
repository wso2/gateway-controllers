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
Feature: Analytics header filter policy
  As an API developer
  I want to control which headers are included in analytics data
  So that I can prevent sensitive or noisy headers from being collected

  # Header filtering that behaves the same on every gateway release: the filter's modes, header
  # matching, headers with several values and sensitive values. How the filter applies at each
  # attachment level, beside other policies and across the API lifecycle is in
  # analytics_header_filter_api_lifecycle.feature. Scenarios that check response headers the
  # backend actually returns are in analytics_header_filter_response_headers.feature, because
  # Gateway 1.2.0 cannot pass them.

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"

  Scenario: Both request and response header filtering configured
    Given I generate a unique value from "ahf-both" and store it as "apiName"
    And I generate a unique API version from "ahf-both" and store it as "apiVersion"
    And I generate a unique API context from "/ahf-both" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}         |
      | name                   | ${CTX:apiName}                    |
      | spec.displayName       | ${CTX:apiName}                    |
      | spec.version           | ${CTX:apiVersion}                 |
      | spec.context           | ${CTX:apiContext}/$version        |
      | spec.upstream.main.url | http://testbench:3002              |
      | spec.operations        | [{"method":"GET","path":"/test","policies":[{"name":"analytics-header-filter","version":"v1","params":{"request":{"mode":"deny","headers":["authorization","x-api-key"]},"response":{"mode":"allow","headers":["content-type","x-custom-header"]}}}]}] |
    Then the response should be successful

    When I set header "Authorization" to "Bearer test-token"
    And I set header "X-API-Key" to "secret-key"
    And I set header "User-Agent" to "test-client"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/test" until status 200

    And the latest analytics event for path "${CTX:apiContext}/${CTX:apiVersion}/test" should not contain request header "authorization"
    And the latest analytics event for path "${CTX:apiContext}/${CTX:apiVersion}/test" should not contain request header "x-api-key"
    And the latest analytics event for path "${CTX:apiContext}/${CTX:apiVersion}/test" should contain response header "content-type"
    And the latest analytics event for path "${CTX:apiContext}/${CTX:apiVersion}/test" should not contain response header "x-custom-header"

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/test" until status 404
    And I wait for the config dump to stop containing a route with base path "${CTX:apiContext}"

  Scenario: Only request header filtering configured
    Given I generate a unique value from "ahf-request" and store it as "apiName"
    And I generate a unique API version from "ahf-request" and store it as "apiVersion"
    And I generate a unique API context from "/ahf-request" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}         |
      | name                   | ${CTX:apiName}                    |
      | spec.displayName       | ${CTX:apiName}                    |
      | spec.version           | ${CTX:apiVersion}                 |
      | spec.context           | ${CTX:apiContext}/$version        |
      | spec.upstream.main.url | http://testbench:3002              |
      | spec.operations        | [{"method":"GET","path":"/data","policies":[{"name":"analytics-header-filter","version":"v1","params":{"request":{"mode":"allow","headers":["x-payload-type","x-client-id"]}}}]}] |
    Then the response should be successful

    When I set header "X-Payload-Type" to "application/json"
    And I set header "X-Client-Id" to "test-client"
    And I set header "Authorization" to "Bearer secret-token"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/data" until status 200

    And the latest analytics event for path "${CTX:apiContext}/${CTX:apiVersion}/data" should contain request header "x-payload-type"
    And the latest analytics event for path "${CTX:apiContext}/${CTX:apiVersion}/data" should contain request header "x-client-id"
    And the latest analytics event for path "${CTX:apiContext}/${CTX:apiVersion}/data" should not contain request header "authorization"

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/data" until status 404
    And I wait for the config dump to stop containing a route with base path "${CTX:apiContext}"

  Scenario: Only response header filtering configured
    Given I generate a unique value from "ahf-response" and store it as "apiName"
    And I generate a unique API version from "ahf-response" and store it as "apiVersion"
    And I generate a unique API context from "/ahf-response" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}         |
      | name                   | ${CTX:apiName}                    |
      | spec.displayName       | ${CTX:apiName}                    |
      | spec.version           | ${CTX:apiVersion}                 |
      | spec.context           | ${CTX:apiContext}/$version        |
      | spec.upstream.main.url | http://testbench:3002              |
      | spec.operations        | [{"method":"GET","path":"/headers","policies":[{"name":"analytics-header-filter","version":"v1","params":{"response":{"mode":"deny","headers":["server","x-powered-by","x-internal-debug"]}}}]}] |
    Then the response should be successful

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/headers" until status 200
    Then the response should be successful
    And the latest analytics event for path "${CTX:apiContext}/${CTX:apiVersion}/headers" should not contain response header "server"
    And the latest analytics event for path "${CTX:apiContext}/${CTX:apiVersion}/headers" should not contain response header "x-powered-by"
    And the latest analytics event for path "${CTX:apiContext}/${CTX:apiVersion}/headers" should not contain response header "x-internal-debug"

    Given I authenticate using basic auth as "admin"
    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/headers" until status 404
    And I wait for the config dump to stop containing a route with base path "${CTX:apiContext}"

  Scenario: An omitted headers field defaults to an empty array
    Given I generate a unique value from "ahf-no-headers" and store it as "apiName"
    And I generate a unique API version from "ahf-no-headers" and store it as "apiVersion"
    And I generate a unique API context from "/ahf-no-headers" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}         |
      | name                   | ${CTX:apiName}                    |
      | spec.displayName       | ${CTX:apiName}                    |
      | spec.version           | ${CTX:apiVersion}                 |
      | spec.context           | ${CTX:apiContext}/$version        |
      | spec.upstream.main.url | http://testbench:3000/analytics-headers |
      | spec.operations        | [{"method":"GET","path":"/test","policies":[{"name":"analytics-header-filter","version":"v1","params":{"request":{"mode":"deny"},"response":{"mode":"allow"}}}]}] |
    Then the response should be successful

    When I set header "Authorization" to "Bearer test-token"
    And I set header "X-Client-Id" to "test-client"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/test" until status 200
    Then the response should be successful
    And the latest analytics event for path "${CTX:apiContext}/${CTX:apiVersion}/test" should contain request header "authorization" with value "Bearer test-token"
    And the latest analytics event for path "${CTX:apiContext}/${CTX:apiVersion}/test" should contain request header "x-client-id" with value "test-client"
    And the latest analytics event for path "${CTX:apiContext}/${CTX:apiVersion}/test" should contain response header "x-allowed-response" with value "allowed"
    And the latest analytics event for path "${CTX:apiContext}/${CTX:apiVersion}/test" should contain response header "x-denied-response" with value "denied"

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/test" until status 404
    And I wait for the config dump to stop containing a route with base path "${CTX:apiContext}"

  Scenario: Header matching is case-insensitive with allow mode
    Given I generate a unique value from "ahf-case" and store it as "apiName"
    And I generate a unique API version from "ahf-case" and store it as "apiVersion"
    And I generate a unique API context from "/ahf-case" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}         |
      | name                   | ${CTX:apiName}                    |
      | spec.displayName       | ${CTX:apiName}                    |
      | spec.version           | ${CTX:apiVersion}                 |
      | spec.context           | ${CTX:apiContext}/$version        |
      | spec.upstream.main.url | http://testbench:3002              |
      | spec.operations        | [{"method":"GET","path":"/case-test","policies":[{"name":"analytics-header-filter","version":"v1","params":{"request":{"mode":"allow","headers":["X-Payload-Type","X-CLIENT-ID","x-custom-header"]}}}]}] |
    Then the response should be successful

    When I set header "x-payload-type" to "application/json"
    And I set header "x-client-id" to "test-client"
    And I set header "X-Custom-Header" to "test-value"
    And I set header "Authorization" to "Bearer secret"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/case-test" until status 200

    And the latest analytics event for path "${CTX:apiContext}/${CTX:apiVersion}/case-test" should contain request header "x-payload-type"
    And the latest analytics event for path "${CTX:apiContext}/${CTX:apiVersion}/case-test" should contain request header "x-client-id"
    And the latest analytics event for path "${CTX:apiContext}/${CTX:apiVersion}/case-test" should contain request header "x-custom-header"
    And the latest analytics event for path "${CTX:apiContext}/${CTX:apiVersion}/case-test" should not contain request header "authorization"

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/case-test" until status 404
    And I wait for the config dump to stop containing a route with base path "${CTX:apiContext}"

  Scenario: An empty headers array with deny mode denies nothing
    Given I generate a unique value from "ahf-empty" and store it as "apiName"
    And I generate a unique API version from "ahf-empty" and store it as "apiVersion"
    And I generate a unique API context from "/ahf-empty" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}         |
      | name                   | ${CTX:apiName}                    |
      | spec.displayName       | ${CTX:apiName}                    |
      | spec.version           | ${CTX:apiVersion}                 |
      | spec.context           | ${CTX:apiContext}/$version        |
      | spec.upstream.main.url | http://testbench:3002              |
      | spec.operations        | [{"method":"GET","path":"/empty-test","policies":[{"name":"analytics-header-filter","version":"v1","params":{"request":{"mode":"deny","headers":[]},"response":{"mode":"allow","headers":[]}}}]}] |
    Then the response should be successful

    When I set header "X-Payload-Type" to "application/json"
    And I set header "Authorization" to "Bearer token"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/empty-test" until status 200

    And the latest analytics event for path "${CTX:apiContext}/${CTX:apiVersion}/empty-test" should contain request header "x-payload-type"
    And the latest analytics event for path "${CTX:apiContext}/${CTX:apiVersion}/empty-test" should contain request header "authorization"

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/empty-test" until status 404
    And I wait for the config dump to stop containing a route with base path "${CTX:apiContext}"

  # The scenarios from here on, and the omitted headers scenario above, use
  # http://testbench:3000/analytics-headers as their upstream. For every operation path under
  # that prefix, the testbench's backend service returns these fixed response headers:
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

  Scenario: Request header deny mode with a single denied header
    Given I generate a unique value from "ahf-single-deny" and store it as "apiName"
    And I generate a unique API version from "ahf-single-deny" and store it as "apiVersion"
    And I generate a unique API context from "/ahf-single-deny" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}         |
      | name                   | ${CTX:apiName}                    |
      | spec.displayName       | ${CTX:apiName}                    |
      | spec.version           | ${CTX:apiVersion}                 |
      | spec.context           | ${CTX:apiContext}/$version        |
      | spec.upstream.main.url | http://testbench:3000/analytics-headers |
      | spec.operations        | [{"method":"GET","path":"/single-deny","policies":[{"name":"analytics-header-filter","version":"v1","params":{"request":{"mode":"deny","headers":["authorization"]}}}]}] |
    Then the response should be successful

    When I set header "Authorization" to "Bearer test-token"
    And I set header "X-Client-Id" to "test-client"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/single-deny" until status 200

    And the latest analytics event for path "${CTX:apiContext}/${CTX:apiVersion}/single-deny" should not contain request header "authorization"
    And the latest analytics event for path "${CTX:apiContext}/${CTX:apiVersion}/single-deny" should contain request header "x-client-id"

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/single-deny" until status 404
    And I wait for the config dump to stop containing a route with base path "${CTX:apiContext}"

  Scenario: Request header deny mode with multiple denied headers
    Given I generate a unique value from "ahf-multi-deny" and store it as "apiName"
    And I generate a unique API version from "ahf-multi-deny" and store it as "apiVersion"
    And I generate a unique API context from "/ahf-multi-deny" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}         |
      | name                   | ${CTX:apiName}                    |
      | spec.displayName       | ${CTX:apiName}                    |
      | spec.version           | ${CTX:apiVersion}                 |
      | spec.context           | ${CTX:apiContext}/$version        |
      | spec.upstream.main.url | http://testbench:3000/analytics-headers |
      | spec.operations        | [{"method":"GET","path":"/multi-deny","policies":[{"name":"analytics-header-filter","version":"v1","params":{"request":{"mode":"deny","headers":["authorization","x-api-key","x-internal-id"]}}}]}] |
    Then the response should be successful

    When I set header "Authorization" to "Bearer test-token"
    And I set header "X-API-Key" to "secret-key"
    And I set header "X-Internal-ID" to "internal-12345"
    And I set header "X-Client-Id" to "test-client"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/multi-deny" until status 200

    And the latest analytics event for path "${CTX:apiContext}/${CTX:apiVersion}/multi-deny" should not contain request header "authorization"
    And the latest analytics event for path "${CTX:apiContext}/${CTX:apiVersion}/multi-deny" should not contain request header "x-api-key"
    And the latest analytics event for path "${CTX:apiContext}/${CTX:apiVersion}/multi-deny" should not contain request header "x-internal-id"
    And the latest analytics event for path "${CTX:apiContext}/${CTX:apiVersion}/multi-deny" should contain request header "x-client-id"

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/multi-deny" until status 404
    And I wait for the config dump to stop containing a route with base path "${CTX:apiContext}"

  Scenario: Header matching is case-insensitive when the configured header name itself uses different casing
    Given I generate a unique value from "ahf-case-config" and store it as "apiName"
    And I generate a unique API version from "ahf-case-config" and store it as "apiVersion"
    And I generate a unique API context from "/ahf-case-config" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}         |
      | name                   | ${CTX:apiName}                    |
      | spec.displayName       | ${CTX:apiName}                    |
      | spec.version           | ${CTX:apiVersion}                 |
      | spec.context           | ${CTX:apiContext}/$version        |
      | spec.upstream.main.url | http://testbench:3000/analytics-headers |
      | spec.operations        | [{"method":"GET","path":"/case-config-test","policies":[{"name":"analytics-header-filter","version":"v1","params":{"request":{"mode":"deny","headers":["AUTHORIZATION"]}}}]}] |
    Then the response should be successful

    When I set header "Authorization" to "Bearer test-token"
    And I set header "X-Client-Id" to "test-client"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/case-config-test" until status 200

    And the latest analytics event for path "${CTX:apiContext}/${CTX:apiVersion}/case-config-test" should not contain request header "authorization"
    And the latest analytics event for path "${CTX:apiContext}/${CTX:apiVersion}/case-config-test" should contain request header "x-client-id"

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/case-config-test" until status 404
    And I wait for the config dump to stop containing a route with base path "${CTX:apiContext}"

  Scenario: An empty headers array with allow mode does not remove analytics headers
    Given I generate a unique value from "ahf-empty-allow" and store it as "apiName"
    And I generate a unique API version from "ahf-empty-allow" and store it as "apiVersion"
    And I generate a unique API context from "/ahf-empty-allow" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}         |
      | name                   | ${CTX:apiName}                    |
      | spec.displayName       | ${CTX:apiName}                    |
      | spec.version           | ${CTX:apiVersion}                 |
      | spec.context           | ${CTX:apiContext}/$version        |
      | spec.upstream.main.url | http://testbench:3000/analytics-headers |
      | spec.operations        | [{"method":"GET","path":"/empty-allow-test","policies":[{"name":"analytics-header-filter","version":"v1","params":{"response":{"mode":"allow","headers":[]}}}]}] |
    Then the response should be successful

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/empty-allow-test" until status 200
    Then the response should be successful
    And the latest analytics event for path "${CTX:apiContext}/${CTX:apiVersion}/empty-allow-test" should contain response header "x-allowed-response"
    And the latest analytics event for path "${CTX:apiContext}/${CTX:apiVersion}/empty-allow-test" should contain response header "x-removed-response"

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/empty-allow-test" until status 404
    And I wait for the config dump to stop containing a route with base path "${CTX:apiContext}"

  Scenario: Denied request headers are still sent unchanged to the actual upstream request
    Given I generate a unique value from "ahf-upstream-unaffected" and store it as "apiName"
    And I generate a unique API version from "ahf-upstream-unaffected" and store it as "apiVersion"
    And I generate a unique API context from "/ahf-upstream-unaffected" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}         |
      | name                   | ${CTX:apiName}                    |
      | spec.displayName       | ${CTX:apiName}                    |
      | spec.version           | ${CTX:apiVersion}                 |
      | spec.context           | ${CTX:apiContext}/$version        |
      | spec.upstream.main.url | http://testbench:3000/analytics-headers |
      | spec.operations        | [{"method":"GET","path":"/upstream-unaffected","policies":[{"name":"analytics-header-filter","version":"v1","params":{"request":{"mode":"deny","headers":["x-internal-trace"]}}}]}] |
    Then the response should be successful

    When I set header "X-Internal-Trace" to "trace-12345"
    And I set header "X-Client-Id" to "test-client"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/upstream-unaffected" until status 200

    And the latest analytics event for path "${CTX:apiContext}/${CTX:apiVersion}/upstream-unaffected" should not contain request header "x-internal-trace"
    And the latest analytics event for path "${CTX:apiContext}/${CTX:apiVersion}/upstream-unaffected" should contain request header "x-client-id"
    And the response should contain echoed header "X-Internal-Trace" with value "trace-12345"
    And the response should contain echoed header "X-Client-Id" with value "test-client"

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/upstream-unaffected" until status 404
    And I wait for the config dump to stop containing a route with base path "${CTX:apiContext}"

  Scenario: Denying a sensitive authentication header keeps it available to upstream processing
    Given I generate a unique value from "ahf-sensitive-auth" and store it as "apiName"
    And I generate a unique API version from "ahf-sensitive-auth" and store it as "apiVersion"
    And I generate a unique API context from "/ahf-sensitive-auth" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}         |
      | name                   | ${CTX:apiName}                    |
      | spec.displayName       | ${CTX:apiName}                    |
      | spec.version           | ${CTX:apiVersion}                 |
      | spec.context           | ${CTX:apiContext}/$version        |
      | spec.upstream.main.url | http://testbench:3000/analytics-headers |
      | spec.operations        | [{"method":"GET","path":"/sensitive-auth","policies":[{"name":"analytics-header-filter","version":"v1","params":{"request":{"mode":"deny","headers":["authorization","x-api-key"]}}}]}] |
    Then the response should be successful

    When I set header "Authorization" to "Bearer sensitive-token"
    And I set header "X-API-Key" to "sensitive-key-12345"
    And I set header "X-Client-Id" to "test-client"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/sensitive-auth" until status 200

    And the latest analytics event for path "${CTX:apiContext}/${CTX:apiVersion}/sensitive-auth" should not contain request header "authorization"
    And the latest analytics event for path "${CTX:apiContext}/${CTX:apiVersion}/sensitive-auth" should not contain request header "x-api-key"
    And the latest analytics event for path "${CTX:apiContext}/${CTX:apiVersion}/sensitive-auth" should contain request header "x-client-id" with value "test-client"
    And the response should contain echoed header "Authorization" with value "Bearer sensitive-token"
    And the response should contain echoed header "X-API-Key" with value "sensitive-key-12345"

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/sensitive-auth" until status 404
    And I wait for the config dump to stop containing a route with base path "${CTX:apiContext}"

  Scenario: Allow mode excludes additional unexpected headers while capturing configured ones
    Given I generate a unique value from "ahf-allow-unexpected" and store it as "apiName"
    And I generate a unique API version from "ahf-allow-unexpected" and store it as "apiVersion"
    And I generate a unique API context from "/ahf-allow-unexpected" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}         |
      | name                   | ${CTX:apiName}                    |
      | spec.displayName       | ${CTX:apiName}                    |
      | spec.version           | ${CTX:apiVersion}                 |
      | spec.context           | ${CTX:apiContext}/$version        |
      | spec.upstream.main.url | http://testbench:3000/analytics-headers |
      | spec.operations        | [{"method":"GET","path":"/allow-unexpected","policies":[{"name":"analytics-header-filter","version":"v1","params":{"request":{"mode":"allow","headers":["x-request-id","x-client-version"]}}}]}] |
    Then the response should be successful

    When I set header "X-Request-ID" to "req-12345"
    And I set header "X-Client-Version" to "2.0.0"
    And I set header "X-Custom-Header" to "unexpected-value"
    And I set header "X-Another-Unexpected" to "also-unexpected"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/allow-unexpected" until status 200

    And the latest analytics event for path "${CTX:apiContext}/${CTX:apiVersion}/allow-unexpected" should contain request header "x-request-id"
    And the latest analytics event for path "${CTX:apiContext}/${CTX:apiVersion}/allow-unexpected" should contain request header "x-client-version"
    And the latest analytics event for path "${CTX:apiContext}/${CTX:apiVersion}/allow-unexpected" should not contain request header "x-custom-header"
    And the latest analytics event for path "${CTX:apiContext}/${CTX:apiVersion}/allow-unexpected" should not contain request header "x-another-unexpected"

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/allow-unexpected" until status 404
    And I wait for the config dump to stop containing a route with base path "${CTX:apiContext}"

  Scenario: Deny mode excludes only the denied headers while capturing newly introduced ones normally
    Given I generate a unique value from "ahf-deny-unexpected" and store it as "apiName"
    And I generate a unique API version from "ahf-deny-unexpected" and store it as "apiVersion"
    And I generate a unique API context from "/ahf-deny-unexpected" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}         |
      | name                   | ${CTX:apiName}                    |
      | spec.displayName       | ${CTX:apiName}                    |
      | spec.version           | ${CTX:apiVersion}                 |
      | spec.context           | ${CTX:apiContext}/$version        |
      | spec.upstream.main.url | http://testbench:3000/analytics-headers |
      | spec.operations        | [{"method":"GET","path":"/deny-unexpected","policies":[{"name":"analytics-header-filter","version":"v1","params":{"request":{"mode":"deny","headers":["authorization","x-api-key"]}}}]}] |
    Then the response should be successful

    When I set header "Authorization" to "Bearer test-token"
    And I set header "X-API-Key" to "secret-key"
    And I set header "X-Custom-Header" to "unexpected-value"
    And I set header "X-Another-Unexpected" to "also-unexpected"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/deny-unexpected" until status 200

    And the latest analytics event for path "${CTX:apiContext}/${CTX:apiVersion}/deny-unexpected" should not contain request header "authorization"
    And the latest analytics event for path "${CTX:apiContext}/${CTX:apiVersion}/deny-unexpected" should not contain request header "x-api-key"
    And the latest analytics event for path "${CTX:apiContext}/${CTX:apiVersion}/deny-unexpected" should contain request header "x-custom-header"
    And the latest analytics event for path "${CTX:apiContext}/${CTX:apiVersion}/deny-unexpected" should contain request header "x-another-unexpected"

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/deny-unexpected" until status 404
    And I wait for the config dump to stop containing a route with base path "${CTX:apiContext}"

  # The framework sends each request header as a single line, so the request header's
  # multiple values are sent as one comma-separated field value. The backend returns the
  # response header as two separate lines.
  Scenario Outline: A header with multiple values is filtered as a whole (<side> headers)
    Given I generate a unique value from "ahf-multi-value-<side>" and store it as "apiName"
    And I generate a unique API version from "ahf-multi-value-<side>" and store it as "apiVersion"
    And I generate a unique API context from "/ahf-multi-value-<side>" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}         |
      | name                   | ${CTX:apiName}                    |
      | spec.displayName       | ${CTX:apiName}                    |
      | spec.version           | ${CTX:apiVersion}                 |
      | spec.context           | ${CTX:apiContext}/$version        |
      | spec.upstream.main.url | http://testbench:3000/analytics-headers |
      | spec.operations        | [{"method":"GET","path":"/multi-deny","policies":[{"name":"analytics-header-filter","version":"v1","params":{"request":{"mode":"deny","headers":["x-multi-request"]},"response":{"mode":"deny","headers":["x-multi-response"]}}}]},{"method":"GET","path":"/multi-allow","policies":[{"name":"analytics-header-filter","version":"v1","params":{"request":{"mode":"allow","headers":["x-multi-request"]},"response":{"mode":"allow","headers":["x-multi-response"]}}}]}] |
    Then the response should be successful

    When I set header "X-Multi-Request" to "first, second"
    And I set header "X-Client-Id" to "test-client"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/multi-deny" until status 200
    Then the latest analytics event for path "${CTX:apiContext}/${CTX:apiVersion}/multi-deny" should not contain <side> header "<multi>"
    And the latest analytics event for path "${CTX:apiContext}/${CTX:apiVersion}/multi-deny" should contain <side> header "<other>"

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/multi-allow" until status 200
    Then the latest analytics event for path "${CTX:apiContext}/${CTX:apiVersion}/multi-allow" should contain <side> header "<multi>" <multiValues>
    And the latest analytics event for path "${CTX:apiContext}/${CTX:apiVersion}/multi-allow" should not contain <side> header "<other>"

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/multi-deny" until status 404
    And I wait for the config dump to stop containing a route with base path "${CTX:apiContext}"

    Examples: request headers
      | side    | multi           | multiValues                | other       |
      | request | x-multi-request | with value "first, second" | x-client-id |

  # The raw events published for the path are searched, so a sensitive value is caught wherever it appears in
  # an event, not only under its own header name. Each example sends one sensitive value. The
  # correlation value is also reflected by the backend as a response header, so it must be
  # filtered from both sides of the event. The backend may also relay request headers as
  # X-REQ-<name> response headers, so those names are denied on the response side too. Denying
  # further request headers by name is covered by the request header deny mode scenarios.
  Scenario Outline: Filtered sensitive values are absent from the published analytics events (<case>)
    Given I generate a unique value from "ahf-sensitive-<case>" and store it as "apiName"
    And I generate a unique API version from "ahf-sensitive-<case>" and store it as "apiVersion"
    And I generate a unique API context from "/ahf-sensitive-<case>" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}         |
      | name                   | ${CTX:apiName}                    |
      | spec.displayName       | ${CTX:apiName}                    |
      | spec.version           | ${CTX:apiVersion}                 |
      | spec.context           | ${CTX:apiContext}/$version        |
      | spec.upstream.main.url | http://testbench:3000/analytics-headers |
      | spec.operations        | [{"method":"GET","path":"/sensitive-values","policies":[{"name":"analytics-header-filter","version":"v1","params":{"request":{"mode":"deny","headers":["authorization","x-correlation-id"]},"response":{"mode":"deny","headers":["x-correlation-response","x-req-authorization","x-req-x-correlation-id"]}}}]}] |
    Then the response should be successful

    When I clear all headers
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/sensitive-values" until status 200
    And I wait for an analytics event for path "${CTX:apiContext}/${CTX:apiVersion}/sensitive-values" with response status 200 and set aside the path's events
    And I set header "<header>" to "<value>"
    And I set header "X-Visible" to "visible-header-value"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/sensitive-values"
    Then the response status code should be 200
    And the response <delivered>
    And the latest analytics event for path "${CTX:apiContext}/${CTX:apiVersion}/sensitive-values" should contain request header "x-visible" with value "visible-header-value"
    And the analytics events for path "${CTX:apiContext}/${CTX:apiVersion}/sensitive-values" should contain "visible-header-value"
    And the analytics events for path "${CTX:apiContext}/${CTX:apiVersion}/sensitive-values" should not contain "<sensitiveValue>"

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/sensitive-values" until status 404
    And I wait for the config dump to stop containing a route with base path "${CTX:apiContext}"

    Examples: request headers
      | case       | header        | value                             | sensitiveValue             | delivered                                                                                |
      | auth-token | Authorization | Bearer sensitive-auth-token-value | sensitive-auth-token-value | should contain echoed header "Authorization" with value "Bearer sensitive-auth-token-value" |
