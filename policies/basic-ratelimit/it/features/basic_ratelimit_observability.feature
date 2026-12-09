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

@basic-ratelimit
Feature: Basic rate limiting policy in responses, logs, analytics and metrics
  As an API operator
  I want throttling to be visible to clients, in analytics and in metrics without exposing request data
  So that I can see when clients are throttled without leaking what they sent

  # A throttled request's analytics event has the API context as its path, without the
  # operation's path. Request data is marked with recognisable values, so a check can show it did
  # not reach the 429, the gateway runtime's log or the metrics. Gateways up to 1.2.0 do not record
  # a policy's fault in analytics, so the fault scenario skips them. The suite's gateway has the
  # policy engine's Prometheus metrics switched on (overlays/metrics.toml).

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"

  # Both requests carry a marked header and a marked bearer token. The second is throttled.
  Scenario: Inspect 429 responses, logs, analytics, and metrics during normal and exceeded traffic (responses, logs and analytics)
    Given I generate a unique value from "brl-obs" and store it as "apiName"
    And I generate a unique API version from "brl-obs" and store it as "apiVersion"
    And I generate a unique API context from "/brl-obs" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000 |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"GET","path":"/limited","policies":[{"name":"basic-ratelimit","version":"v1","params":{"limits":[{"requests":1,"duration":"1h"}]}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I wait until the current "1h" rate limit window has at least 60 seconds left
    And I set header "X-Brl-Secret" to "brl-obs-secret-marker"
    And I set header "Authorization" to "Bearer brl-obs-token-marker"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/limited"
    Then the response status code should be 200
    And the response header "X-RateLimit-Limit" should be "1"
    And the response header "X-RateLimit-Remaining" should be "0"
    And the latest analytics event for path "${CTX:apiContext}/${CTX:apiVersion}/limited" should have response status 200

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/limited"
    Then the response status code should be 429
    And the response header "X-RateLimit-Quota" should be "default"
    And the response header "Retry-After" should exist
    And the response header "Content-Type" should contain "application/json"
    And the response body should contain "Too Many Requests"
    And the response body should not contain "brl-obs-secret-marker"
    And the response body should not contain "brl-obs-token-marker"
    And the response body should not contain "quota exceeded"
    And the response body should not contain "advanced-ratelimit"
    And the latest analytics event for path "${CTX:apiContext}/${CTX:apiVersion}" should have response status 429
    And the "gateway-runtime" service logs should not contain "brl-obs-secret-marker"
    And the "gateway-runtime" service logs should not contain "brl-obs-token-marker"

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  # The fault code tells an operation-level throttle (900802) from an API-level one (900800). The
  # poll stops at the first response the policy counted, which spends the limit of 1. Gateways up
  # to 1.2.0 give a policy no way to declare a fault, so their analytics carry no fault code, and
  # the scenario skips them.
  Scenario Outline: Inspect 429 responses, logs, analytics, and metrics during normal and exceeded traffic (throttling fault at <level> level)
    Given the gateway version satisfies ">1.2.0"
    And I generate a unique value from "brl-fault" and store it as "apiName"
    And I generate a unique API version from "brl-fault" and store it as "apiVersion"
    And I generate a unique API context from "/brl-fault" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000 |
      | spec.policies          | <apiPolicies> |
      | spec.operations        | [{"method":"GET","path":"/limited","policies":<opPolicies>}] |
    Then the resource creation response should indicate successful deployment
    When I wait until the current "1h" rate limit window has at least 60 seconds left
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/limited" until header "X-RateLimit-Limit" is "1"

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/limited"
    Then the response status code should be 429
    And the latest analytics event for path "${CTX:apiContext}/${CTX:apiVersion}" should have response status 429
    And the latest analytics event for path "${CTX:apiContext}/${CTX:apiVersion}" should have metadata field "error.type" with value "throttling"
    And the latest analytics event for path "${CTX:apiContext}/${CTX:apiVersion}" should have metadata field "error.wso2ErrorCode" with value "<code>"
    And the latest analytics event for path "${CTX:apiContext}/${CTX:apiVersion}" should have metadata field "error.policy" with value "basic-ratelimit"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/limited" until status 404

    Examples:
      | level     | code   | apiPolicies | opPolicies |
      | operation | 900802 | [] | [{"name":"basic-ratelimit","version":"v1","params":{"limits":[{"requests":1,"duration":"1h"}]}}] |
      | API       | 900800 | [{"name":"basic-ratelimit","version":"v1","params":{"limits":[{"requests":1,"duration":"1h"}]}}] | [] |

  # A throttle is an immediate response, which the policy engine counts as a short circuit of the
  # policy that produced it. The requests carry a marked header, which must not reach the metrics.
  Scenario: Inspect 429 responses, logs, analytics, and metrics during normal and exceeded traffic (metrics)
    Given I generate a unique value from "brl-metrics" and store it as "apiName"
    And I generate a unique API version from "brl-metrics" and store it as "apiVersion"
    And I generate a unique API context from "/brl-metrics" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000 |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"GET","path":"/limited","policies":[{"name":"basic-ratelimit","version":"v1","params":{"limits":[{"requests":1,"duration":"1h"}]}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I wait until the current "1h" rate limit window has at least 60 seconds left
    And I note the policy engine counter "short_circuits_total" for series labelled {policy_name="basic-ratelimit"}
    And I set header "X-Brl-Secret" to "brl-metrics-secret-marker"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/limited"
    Then the response status code should be 200

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/limited"
    Then the response status code should be 429

    When I clear all headers
    And I authenticate using basic auth as "admin"
    Then the policy engine counter "short_circuits_total" for series labelled {policy_name="basic-ratelimit"} should have grown by at least 1

    When I send a "GET" request to the "policy-engine-metrics" service at "/metrics"
    Then the response status code should be 200
    And the response body should not contain "brl-metrics-secret-marker"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404
