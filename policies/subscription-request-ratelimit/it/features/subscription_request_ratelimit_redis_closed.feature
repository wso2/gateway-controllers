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

@subscription-request-ratelimit-redis-closed
Feature: Subscription request rate limit policy when its Redis store can't be reached (failureMode closed)
  As an operator of a gateway whose rate limits are kept in Redis
  I want the policy to follow redis.failureMode when it can't build a subscription's limiter
  So that a Redis outage rejects or admits requests as configured

  # The gateway points the limiters at a Redis that does not exist
  # (overlays/redis-unreachable-closed.toml).

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"

  Scenario: With failureMode closed, a request is rejected without rate-limit headers
    Given I generate a unique value from "sub-req-closed" and store it as "apiName"
    And I generate a unique API version from "sub-req-closed" and store it as "apiVersion"
    And I generate a unique API context from "/sub-req-closed" and store it as "apiContext"
    And I generate a unique value from "sub-req-closed-plan" and store it as "planName"
    And I generate a unique value from "sub-req-closed-key" and store it as "subscriptionKey"
    When I send a "POST" request to the "gateway-controller" service at "/subscription-plans" with body:
      """
      {"planName":"${CTX:planName}","throttleLimitCount":100,"throttleLimitUnit":"Hour","stopOnQuotaReach":true}
      """
    Then the response status code should be 201
    And I store the JSON response field "id" as "planId"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName}            |
      | spec.displayName       | ${CTX:apiName}            |
      | spec.version           | ${CTX:apiVersion}         |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000       |
      | spec.subscriptionPlans | ["${CTX:planName}"]        |
      | spec.operations        | [{"method":"GET","path":"/get"},{"method":"GET","path":"/protected","policies":[{"name":"subscription-validation","version":"v2","params":{"subscriptionKeyHeader":"Subscription-Key"}},{"name":"subscription-request-ratelimit","version":"v1","params":{}}]}] |
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get" until status 200
    When I send a "POST" request to the "gateway-controller" service at "/subscriptions" with body:
      """
      {"apiId":"${CTX:apiName}","subscriptionPlanId":"${CTX:planId}","subscriptionToken":"${CTX:subscriptionKey}"}
      """
    Then the response status code should be 201
    And I store the JSON response field "id" as "subscriptionId"
    When I clear all headers
    And I set header "Subscription-Key" to "${CTX:subscriptionKey}"
    # Until the subscription reaches the gateway the request is refused (403) before it is checked.
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected" until status 429
    Then the JSON response field "error" should be "rate_limit_unavailable"
    And the response header "x-ratelimit-limit" should not exist
    And the response header "retry-after" should not exist

    When I clear all headers
    And I send a "DELETE" request to the "gateway-controller" service at "/subscriptions/${CTX:subscriptionId}"
    And I delete the API "${CTX:apiName}"
    And I send a "DELETE" request to the "gateway-controller" service at "/subscription-plans/${CTX:planId}"
