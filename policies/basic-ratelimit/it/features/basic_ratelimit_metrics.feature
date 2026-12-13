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
Feature: Basic rate limiting policy in the policy engine's metrics
  As an API operator
  I want throttled requests counted in the metrics without exposing request data
  So that I can watch throttling without leaking what clients sent

  # The policy engine's Prometheus metrics are off by default; this file's block switches them on
  # (overlays/metrics.toml). The throttle counter is labelled only by policy name, so this file runs
  # alone in its block, where no other scenario throttles with basic-ratelimit.

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"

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
