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

# Each scenario creates its own plan and registers it for cleanup; the plan is deleted after its
# API. Counters are kept per API and token, so scenarios with their own tokens do not share them.
@subscription-validation-rate-limits
Feature: Subscription validation policy rate limits
  As an API developer
  I want each subscription held to the request quota of its subscription plan
  So that a subscriber cannot exceed the plan it subscribed to

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"

  # SV25: A plan of 3 requests per Min with stopOnQuotaReach. The request polled until it is
  # accepted is the first of the window, so two more are accepted and the fourth is rejected with 429.
  Scenario: Reject the request over a per-minute quota
    Given I generate a unique value from "sv-quota-min" and store it as "apiName"
    And I generate a unique API version from "sv-quota-min" and store it as "apiVersion"
    And I generate a unique API context from "/sv-quota-min" and store it as "apiContext"
    And I generate a unique value from "sv-quota-min-token" and store it as "subscriptionToken"
    And I generate a unique value from "sv-plan" and store it as "planIdName"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000      |
      | spec.operations        | [{"method":"GET","path":"/probe"},{"method":"GET","path":"/protected","policies":[{"name":"subscription-validation","version":"v1","params":{"subscriptionKeyHeader":"Subscription-Key"}}]}] |
    Then the resource creation response should indicate successful deployment

    When I send a "POST" request to the "gateway-controller" service at "/subscription-plans" with body:
      """
      {"planName":"${CTX:planIdName}","throttleLimitCount":3,"throttleLimitUnit":"Min","stopOnQuotaReach":true,"status":"ACTIVE"}
      """
    Then the response status should be 201
    And I store the JSON response field "id" as "planId"
    And I register the "subscription-plan" "${CTX:planId}" for cleanup

    When I send a "POST" request to the "gateway-controller" service at "/subscriptions" with body:
      """
      {"apiId":"${CTX:apiName}","subscriptionToken":"${CTX:subscriptionToken}","subscriptionPlanId":"${CTX:planId}","status":"ACTIVE"}
      """
    Then the response status should be 201

    When I clear all headers
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/probe" until status 200
    And I set header "Subscription-Key" to "${CTX:subscriptionToken}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected" until status 200
    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected"
    Then the response status code should be 200
    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected"
    Then the response status code should be 200
    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected"
    Then the response status code should be 429
    And the JSON response field "error" should be "rate_limit_exceeded"
    And the JSON response field "message" should be "Subscription quota exceeded: 3 requests per Min"
    And the response header "RateLimit-Policy" should be "3;w=60"

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/probe" until status 404
    When I send a "DELETE" request to the "gateway-controller" service at "/subscription-plans/${CTX:planId}"
    Then the response should be successful

  # SV26: Plans of 1 request per Hour and per Day. For each, the second request is rejected with a
  # message naming the unit and a RateLimit-Policy window of 3600 and 86400 seconds.
  Scenario: Reject the request over an hourly and a daily quota
    Given I generate a unique value from "sv-quota-hour-day" and store it as "apiName"
    And I generate a unique API version from "sv-quota-hour-day" and store it as "apiVersion"
    And I generate a unique API context from "/sv-quota-hour-day" and store it as "apiContext"
    And I generate a unique value from "sv-quota-hour-token" and store it as "hourToken"
    And I generate a unique value from "sv-quota-day-token" and store it as "dayToken"
    And I generate a unique value from "sv-plan" and store it as "hourPlanIdName"
    And I generate a unique value from "sv-plan" and store it as "dayPlanIdName"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000      |
      | spec.operations        | [{"method":"GET","path":"/probe"},{"method":"GET","path":"/protected","policies":[{"name":"subscription-validation","version":"v1","params":{"subscriptionKeyHeader":"Subscription-Key"}}]}] |
    Then the resource creation response should indicate successful deployment

    When I send a "POST" request to the "gateway-controller" service at "/subscription-plans" with body:
      """
      {"planName":"${CTX:hourPlanIdName}","throttleLimitCount":1,"throttleLimitUnit":"Hour","stopOnQuotaReach":true,"status":"ACTIVE"}
      """
    Then the response status should be 201
    And I store the JSON response field "id" as "hourPlanId"
    And I register the "subscription-plan" "${CTX:hourPlanId}" for cleanup
    When I send a "POST" request to the "gateway-controller" service at "/subscription-plans" with body:
      """
      {"planName":"${CTX:dayPlanIdName}","throttleLimitCount":1,"throttleLimitUnit":"Day","stopOnQuotaReach":true,"status":"ACTIVE"}
      """
    Then the response status should be 201
    And I store the JSON response field "id" as "dayPlanId"
    And I register the "subscription-plan" "${CTX:dayPlanId}" for cleanup

    When I send a "POST" request to the "gateway-controller" service at "/subscriptions" with body:
      """
      {"apiId":"${CTX:apiName}","subscriptionToken":"${CTX:hourToken}","subscriptionPlanId":"${CTX:hourPlanId}","status":"ACTIVE"}
      """
    Then the response status should be 201
    When I send a "POST" request to the "gateway-controller" service at "/subscriptions" with body:
      """
      {"apiId":"${CTX:apiName}","subscriptionToken":"${CTX:dayToken}","subscriptionPlanId":"${CTX:dayPlanId}","status":"ACTIVE"}
      """
    Then the response status should be 201

    When I clear all headers
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/probe" until status 200
    And I set header "Subscription-Key" to "${CTX:hourToken}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected" until status 200
    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected"
    Then the response status code should be 429
    And the JSON response field "error" should be "rate_limit_exceeded"
    And the JSON response field "message" should be "Subscription quota exceeded: 1 requests per Hour"
    And the response header "RateLimit-Policy" should be "1;w=3600"
    When I set header "Subscription-Key" to "${CTX:dayToken}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected" until status 200
    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected"
    Then the response status code should be 429
    And the JSON response field "error" should be "rate_limit_exceeded"
    And the JSON response field "message" should be "Subscription quota exceeded: 1 requests per Day"
    And the response header "RateLimit-Policy" should be "1;w=86400"

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/probe" until status 404
    When I send a "DELETE" request to the "gateway-controller" service at "/subscription-plans/${CTX:hourPlanId}"
    Then the response should be successful
    When I send a "DELETE" request to the "gateway-controller" service at "/subscription-plans/${CTX:dayPlanId}"
    Then the response should be successful

  # SV27: A plan of 1 request per Month: the second request is rejected with a RateLimit-Policy
  # window of 30 days.
  Scenario: Reject the request over a monthly quota
    Given I generate a unique value from "sv-quota-month" and store it as "apiName"
    And I generate a unique API version from "sv-quota-month" and store it as "apiVersion"
    And I generate a unique API context from "/sv-quota-month" and store it as "apiContext"
    And I generate a unique value from "sv-quota-month-token" and store it as "subscriptionToken"
    And I generate a unique value from "sv-plan" and store it as "planIdName"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000      |
      | spec.operations        | [{"method":"GET","path":"/probe"},{"method":"GET","path":"/protected","policies":[{"name":"subscription-validation","version":"v1","params":{"subscriptionKeyHeader":"Subscription-Key"}}]}] |
    Then the resource creation response should indicate successful deployment

    When I send a "POST" request to the "gateway-controller" service at "/subscription-plans" with body:
      """
      {"planName":"${CTX:planIdName}","throttleLimitCount":1,"throttleLimitUnit":"Month","stopOnQuotaReach":true,"status":"ACTIVE"}
      """
    Then the response status should be 201
    And I store the JSON response field "id" as "planId"
    And I register the "subscription-plan" "${CTX:planId}" for cleanup

    When I send a "POST" request to the "gateway-controller" service at "/subscriptions" with body:
      """
      {"apiId":"${CTX:apiName}","subscriptionToken":"${CTX:subscriptionToken}","subscriptionPlanId":"${CTX:planId}","status":"ACTIVE"}
      """
    Then the response status should be 201

    When I clear all headers
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/probe" until status 200
    And I set header "Subscription-Key" to "${CTX:subscriptionToken}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected" until status 200
    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected"
    Then the response status code should be 429
    And the JSON response field "error" should be "rate_limit_exceeded"
    And the JSON response field "message" should be "Subscription quota exceeded: 1 requests per Month"
    And the response header "RateLimit-Policy" should be "1;w=2592000"

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/probe" until status 404
    When I send a "DELETE" request to the "gateway-controller" service at "/subscription-plans/${CTX:planId}"
    Then the response should be successful

  # SV29: With stopOnQuotaReach false, requests over the quota of 1 per Hour are still forwarded,
  # and the gateway logs a warning.
  Scenario: Forward requests over the quota when stopOnQuotaReach is false
    Given I generate a unique value from "sv-quota-soft" and store it as "apiName"
    And I generate a unique API version from "sv-quota-soft" and store it as "apiVersion"
    And I generate a unique API context from "/sv-quota-soft" and store it as "apiContext"
    And I generate a unique value from "sv-quota-soft-token" and store it as "subscriptionToken"
    And I generate a unique value from "sv-plan" and store it as "planIdName"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000      |
      | spec.operations        | [{"method":"GET","path":"/probe"},{"method":"GET","path":"/protected","policies":[{"name":"subscription-validation","version":"v1","params":{"subscriptionKeyHeader":"Subscription-Key"}}]}] |
    Then the resource creation response should indicate successful deployment

    When I send a "POST" request to the "gateway-controller" service at "/subscription-plans" with body:
      """
      {"planName":"${CTX:planIdName}","throttleLimitCount":1,"throttleLimitUnit":"Hour","stopOnQuotaReach":false,"status":"ACTIVE"}
      """
    Then the response status should be 201
    And I store the JSON response field "id" as "planId"
    And I register the "subscription-plan" "${CTX:planId}" for cleanup

    When I send a "POST" request to the "gateway-controller" service at "/subscriptions" with body:
      """
      {"apiId":"${CTX:apiName}","subscriptionToken":"${CTX:subscriptionToken}","subscriptionPlanId":"${CTX:planId}","status":"ACTIVE"}
      """
    Then the response status should be 201

    When I clear all headers
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/probe" until status 200
    And I set header "Subscription-Key" to "${CTX:subscriptionToken}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected" until status 200
    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected"
    Then the response status code should be 200
    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected"
    Then the response status code should be 200
    And the "gateway-runtime" service logs should contain "quota exceeded but stopOnQuotaReach is false"

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/probe" until status 404
    When I send a "DELETE" request to the "gateway-controller" service at "/subscription-plans/${CTX:planId}"
    Then the response should be successful

  # SV30: The 429 of a plan of 2 requests per Hour carries the rate limit headers: limits of 2,
  # nothing remaining, reset times in seconds, the policy and a Retry-After of at least one second.
  Scenario: Return the rate limit headers with a quota rejection
    Given I generate a unique value from "sv-quota-headers" and store it as "apiName"
    And I generate a unique API version from "sv-quota-headers" and store it as "apiVersion"
    And I generate a unique API context from "/sv-quota-headers" and store it as "apiContext"
    And I generate a unique value from "sv-quota-headers-token" and store it as "subscriptionToken"
    And I generate a unique value from "sv-plan" and store it as "planIdName"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000      |
      | spec.operations        | [{"method":"GET","path":"/probe"},{"method":"GET","path":"/protected","policies":[{"name":"subscription-validation","version":"v1","params":{"subscriptionKeyHeader":"Subscription-Key"}}]}] |
    Then the resource creation response should indicate successful deployment

    When I send a "POST" request to the "gateway-controller" service at "/subscription-plans" with body:
      """
      {"planName":"${CTX:planIdName}","throttleLimitCount":2,"throttleLimitUnit":"Hour","stopOnQuotaReach":true,"status":"ACTIVE"}
      """
    Then the response status should be 201
    And I store the JSON response field "id" as "planId"
    And I register the "subscription-plan" "${CTX:planId}" for cleanup

    When I send a "POST" request to the "gateway-controller" service at "/subscriptions" with body:
      """
      {"apiId":"${CTX:apiName}","subscriptionToken":"${CTX:subscriptionToken}","subscriptionPlanId":"${CTX:planId}","status":"ACTIVE"}
      """
    Then the response status should be 201

    When I clear all headers
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/probe" until status 200
    And I set header "Subscription-Key" to "${CTX:subscriptionToken}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected" until status 200
    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected"
    Then the response status code should be 200
    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected"
    Then the response status code should be 429
    And the response header "X-RateLimit-Limit" should be "2"
    And the response header "X-RateLimit-Remaining" should be "0"
    And the response header "X-RateLimit-Reset" should match pattern "^[0-9]+$"
    And the response header "X-RateLimit-Full-Quota-Reset" should match pattern "^[0-9]+$"
    And the response header "RateLimit-Limit" should be "2"
    And the response header "RateLimit-Remaining" should be "0"
    And the response header "RateLimit-Reset" should match pattern "^[0-9]+$"
    And the response header "RateLimit-Full-Quota-Reset" should match pattern "^[0-9]+$"
    And the response header "RateLimit-Policy" should be "2;w=3600"
    And the response header "Retry-After" should match pattern "^[1-9][0-9]*$"

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/probe" until status 404
    When I send a "DELETE" request to the "gateway-controller" service at "/subscription-plans/${CTX:planId}"
    Then the response should be successful

  # SV32: Quotas are counted per API and token. With a plan of 1 request per Hour, token A is
  # rejected on API 1 after its first request, while token B on API 1 and token A on API 2, which has a
  # subscription of its own with the same token, are still accepted.
  Scenario: Count the quota separately for each API and token
    Given I generate a unique value from "sv-quota-api-one" and store it as "apiName"
    And I generate a unique API version from "sv-quota-api-one" and store it as "apiVersion"
    And I generate a unique API context from "/sv-quota-api-one" and store it as "apiContext"
    And I generate a unique value from "sv-quota-api-two" and store it as "otherApiName"
    And I generate a unique API version from "sv-quota-api-two" and store it as "otherApiVersion"
    And I generate a unique API context from "/sv-quota-api-two" and store it as "otherApiContext"
    And I generate a unique value from "sv-quota-token-a" and store it as "tokenA"
    And I generate a unique value from "sv-quota-token-b" and store it as "tokenB"
    And I generate a unique value from "sv-plan" and store it as "planIdName"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000      |
      | spec.operations        | [{"method":"GET","path":"/probe"},{"method":"GET","path":"/protected","policies":[{"name":"subscription-validation","version":"v1","params":{"subscriptionKeyHeader":"Subscription-Key"}}]}] |
    Then the resource creation response should indicate successful deployment
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:otherApiName}             |
      | spec.displayName       | ${CTX:otherApiName}             |
      | spec.version           | ${CTX:otherApiVersion}          |
      | spec.context           | ${CTX:otherApiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000      |
      | spec.operations        | [{"method":"GET","path":"/probe"},{"method":"GET","path":"/protected","policies":[{"name":"subscription-validation","version":"v1","params":{"subscriptionKeyHeader":"Subscription-Key"}}]}] |
    Then the resource creation response should indicate successful deployment

    When I send a "POST" request to the "gateway-controller" service at "/subscription-plans" with body:
      """
      {"planName":"${CTX:planIdName}","throttleLimitCount":1,"throttleLimitUnit":"Hour","stopOnQuotaReach":true,"status":"ACTIVE"}
      """
    Then the response status should be 201
    And I store the JSON response field "id" as "planId"
    And I register the "subscription-plan" "${CTX:planId}" for cleanup

    When I send a "POST" request to the "gateway-controller" service at "/subscriptions" with body:
      """
      {"apiId":"${CTX:apiName}","subscriptionToken":"${CTX:tokenA}","subscriptionPlanId":"${CTX:planId}","status":"ACTIVE"}
      """
    Then the response status should be 201
    When I send a "POST" request to the "gateway-controller" service at "/subscriptions" with body:
      """
      {"apiId":"${CTX:apiName}","subscriptionToken":"${CTX:tokenB}","subscriptionPlanId":"${CTX:planId}","status":"ACTIVE"}
      """
    Then the response status should be 201
    When I send a "POST" request to the "gateway-controller" service at "/subscriptions" with body:
      """
      {"apiId":"${CTX:otherApiName}","subscriptionToken":"${CTX:tokenA}","subscriptionPlanId":"${CTX:planId}","status":"ACTIVE"}
      """
    Then the response status should be 201

    When I clear all headers
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/probe" until status 200
    And I send a "GET" request to "${CTX:otherApiContext}/${CTX:otherApiVersion}/probe" until status 200
    And I set header "Subscription-Key" to "${CTX:tokenA}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected" until status 200
    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected"
    Then the response status code should be 429
    And the JSON response field "error" should be "rate_limit_exceeded"
    And the JSON response field "message" should be "Subscription quota exceeded: 1 requests per Hour"
    And the response header "RateLimit-Policy" should be "1;w=3600"
    When I set header "Subscription-Key" to "${CTX:tokenB}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected" until status 200
    When I set header "Subscription-Key" to "${CTX:tokenA}"
    And I send a "GET" request to "${CTX:otherApiContext}/${CTX:otherApiVersion}/protected" until status 200

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/probe" until status 404
    And I delete the API "${CTX:otherApiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:otherApiContext}/${CTX:otherApiVersion}/probe" until status 404
    When I send a "DELETE" request to the "gateway-controller" service at "/subscription-plans/${CTX:planId}"
    Then the response should be successful

  # SV34: The quota is counted per API, not per operation. With a plan of 2 requests per Hour, one
  # request to each of two protected operations uses it up, and the next request to either is rejected.
  Scenario: Share the quota across the operations of an API
    Given I generate a unique value from "sv-quota-ops" and store it as "apiName"
    And I generate a unique API version from "sv-quota-ops" and store it as "apiVersion"
    And I generate a unique API context from "/sv-quota-ops" and store it as "apiContext"
    And I generate a unique value from "sv-quota-ops-token" and store it as "subscriptionToken"
    And I generate a unique value from "sv-plan" and store it as "planIdName"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000      |
      | spec.operations        | [{"method":"GET","path":"/probe"},{"method":"GET","path":"/protected","policies":[{"name":"subscription-validation","version":"v1","params":{"subscriptionKeyHeader":"Subscription-Key"}}]},{"method":"GET","path":"/protected-other","policies":[{"name":"subscription-validation","version":"v1","params":{"subscriptionKeyHeader":"Subscription-Key"}}]}] |
    Then the resource creation response should indicate successful deployment

    When I send a "POST" request to the "gateway-controller" service at "/subscription-plans" with body:
      """
      {"planName":"${CTX:planIdName}","throttleLimitCount":2,"throttleLimitUnit":"Hour","stopOnQuotaReach":true,"status":"ACTIVE"}
      """
    Then the response status should be 201
    And I store the JSON response field "id" as "planId"
    And I register the "subscription-plan" "${CTX:planId}" for cleanup

    When I send a "POST" request to the "gateway-controller" service at "/subscriptions" with body:
      """
      {"apiId":"${CTX:apiName}","subscriptionToken":"${CTX:subscriptionToken}","subscriptionPlanId":"${CTX:planId}","status":"ACTIVE"}
      """
    Then the response status should be 201

    When I clear all headers
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/probe" until status 200
    And I set header "Subscription-Key" to "${CTX:subscriptionToken}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected" until status 200
    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected-other"
    Then the response status code should be 200
    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected"
    Then the response status code should be 429
    And the JSON response field "error" should be "rate_limit_exceeded"
    And the JSON response field "message" should be "Subscription quota exceeded: 2 requests per Hour"
    And the response header "RateLimit-Policy" should be "2;w=3600"
    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected-other"
    Then the response status code should be 429
    And the JSON response field "error" should be "rate_limit_exceeded"
    And the JSON response field "message" should be "Subscription quota exceeded: 2 requests per Hour"
    And the response header "RateLimit-Policy" should be "2;w=3600"

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/probe" until status 404
    When I send a "DELETE" request to the "gateway-controller" service at "/subscription-plans/${CTX:planId}"
    Then the response should be successful

  # SV35: Two subscriptions, with two tokens, to the same API under the same plan of 1 request per
  # Hour. Each has its own counter: once token A has used up its quota and is rejected, token B is
  # still accepted.
  Scenario: Count the quota separately for two subscriptions under the same plan
    Given I generate a unique value from "sv-quota-two-subs" and store it as "apiName"
    And I generate a unique API version from "sv-quota-two-subs" and store it as "apiVersion"
    And I generate a unique API context from "/sv-quota-two-subs" and store it as "apiContext"
    And I generate a unique value from "sv-quota-two-subs-a" and store it as "tokenA"
    And I generate a unique value from "sv-quota-two-subs-b" and store it as "tokenB"
    And I generate a unique value from "sv-plan" and store it as "planIdName"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000      |
      | spec.operations        | [{"method":"GET","path":"/probe"},{"method":"GET","path":"/protected","policies":[{"name":"subscription-validation","version":"v1","params":{"subscriptionKeyHeader":"Subscription-Key"}}]}] |
    Then the resource creation response should indicate successful deployment

    When I send a "POST" request to the "gateway-controller" service at "/subscription-plans" with body:
      """
      {"planName":"${CTX:planIdName}","throttleLimitCount":1,"throttleLimitUnit":"Hour","stopOnQuotaReach":true,"status":"ACTIVE"}
      """
    Then the response status should be 201
    And I store the JSON response field "id" as "planId"
    And I register the "subscription-plan" "${CTX:planId}" for cleanup

    When I send a "POST" request to the "gateway-controller" service at "/subscriptions" with body:
      """
      {"apiId":"${CTX:apiName}","subscriptionToken":"${CTX:tokenA}","subscriptionPlanId":"${CTX:planId}","status":"ACTIVE"}
      """
    Then the response status should be 201
    When I send a "POST" request to the "gateway-controller" service at "/subscriptions" with body:
      """
      {"apiId":"${CTX:apiName}","subscriptionToken":"${CTX:tokenB}","subscriptionPlanId":"${CTX:planId}","status":"ACTIVE"}
      """
    Then the response status should be 201

    When I clear all headers
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/probe" until status 200
    And I set header "Subscription-Key" to "${CTX:tokenA}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected" until status 200
    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected"
    Then the response status code should be 429
    And the JSON response field "message" should be "Subscription quota exceeded: 1 requests per Hour"
    When I set header "Subscription-Key" to "${CTX:tokenB}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected" until status 200
    Then the JSON response field "path" should be "/protected"

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/probe" until status 404
    When I send a "DELETE" request to the "gateway-controller" service at "/subscription-plans/${CTX:planId}"
    Then the response should be successful

  # SV36: A change to the plan reaches a running gateway. The subscription's plan allows 100
  # requests per Hour; once the plan is updated to 2 per Hour the requests are rejected with the new
  # limit, without a restart.
  Scenario: Apply an updated plan limit without a restart
    Given I generate a unique value from "sv-plan-update" and store it as "apiName"
    And I generate a unique API version from "sv-plan-update" and store it as "apiVersion"
    And I generate a unique API context from "/sv-plan-update" and store it as "apiContext"
    And I generate a unique value from "sv-plan-update-token" and store it as "subscriptionToken"
    And I generate a unique value from "sv-plan" and store it as "planIdName"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000      |
      | spec.operations        | [{"method":"GET","path":"/probe"},{"method":"GET","path":"/protected","policies":[{"name":"subscription-validation","version":"v1","params":{"subscriptionKeyHeader":"Subscription-Key"}}]}] |
    Then the resource creation response should indicate successful deployment

    When I send a "POST" request to the "gateway-controller" service at "/subscription-plans" with body:
      """
      {"planName":"${CTX:planIdName}","throttleLimitCount":100,"throttleLimitUnit":"Hour","stopOnQuotaReach":true,"status":"ACTIVE"}
      """
    Then the response status should be 201
    And I store the JSON response field "id" as "planId"
    And I register the "subscription-plan" "${CTX:planId}" for cleanup

    When I send a "POST" request to the "gateway-controller" service at "/subscriptions" with body:
      """
      {"apiId":"${CTX:apiName}","subscriptionToken":"${CTX:subscriptionToken}","subscriptionPlanId":"${CTX:planId}","status":"ACTIVE"}
      """
    Then the response status should be 201

    When I clear all headers
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/probe" until status 200
    And I set header "Subscription-Key" to "${CTX:subscriptionToken}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected" until status 200

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I send a "PUT" request to the "gateway-controller" service at "/subscription-plans/${CTX:planId}" with body:
      """
      {"planName":"${CTX:planIdName}","throttleLimitCount":2,"throttleLimitUnit":"Hour","stopOnQuotaReach":true,"status":"ACTIVE"}
      """
    Then the response status should be 200

    When I clear all headers
    And I set header "Subscription-Key" to "${CTX:subscriptionToken}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected" until status 429
    Then the JSON response field "message" should be "Subscription quota exceeded: 2 requests per Hour"
    And the response header "RateLimit-Policy" should be "2;w=3600"

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/probe" until status 404
    When I send a "DELETE" request to the "gateway-controller" service at "/subscription-plans/${CTX:planId}"
    Then the response should be successful

  # A change of the plan's unit starts a new window. The plan of 1 request per Hour is used up;
  # once it is updated to 2 per Month, the count made under the Hour unit does not carry over, so
  # two requests are accepted in the new Month window and the third is rejected.
  Scenario: Start a new quota window when the plan's unit changes
    Given I generate a unique value from "sv-plan-unit" and store it as "apiName"
    And I generate a unique API version from "sv-plan-unit" and store it as "apiVersion"
    And I generate a unique API context from "/sv-plan-unit" and store it as "apiContext"
    And I generate a unique value from "sv-plan-unit-token" and store it as "subscriptionToken"
    And I generate a unique value from "sv-plan" and store it as "planIdName"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000      |
      | spec.operations        | [{"method":"GET","path":"/probe"},{"method":"GET","path":"/protected","policies":[{"name":"subscription-validation","version":"v1","params":{"subscriptionKeyHeader":"Subscription-Key"}}]}] |
    Then the resource creation response should indicate successful deployment

    When I send a "POST" request to the "gateway-controller" service at "/subscription-plans" with body:
      """
      {"planName":"${CTX:planIdName}","throttleLimitCount":1,"throttleLimitUnit":"Hour","stopOnQuotaReach":true,"status":"ACTIVE"}
      """
    Then the response status should be 201
    And I store the JSON response field "id" as "planId"
    And I register the "subscription-plan" "${CTX:planId}" for cleanup

    When I send a "POST" request to the "gateway-controller" service at "/subscriptions" with body:
      """
      {"apiId":"${CTX:apiName}","subscriptionToken":"${CTX:subscriptionToken}","subscriptionPlanId":"${CTX:planId}","status":"ACTIVE"}
      """
    Then the response status should be 201

    When I clear all headers
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/probe" until status 200
    And I set header "Subscription-Key" to "${CTX:subscriptionToken}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected" until status 200
    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected"
    Then the response status code should be 429
    And the JSON response field "message" should be "Subscription quota exceeded: 1 requests per Hour"

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I send a "PUT" request to the "gateway-controller" service at "/subscription-plans/${CTX:planId}" with body:
      """
      {"planName":"${CTX:planIdName}","throttleLimitCount":2,"throttleLimitUnit":"Month","stopOnQuotaReach":true,"status":"ACTIVE"}
      """
    Then the response status should be 200

    # The request polled until it is accepted is the first of the new Month window.
    When I clear all headers
    And I set header "Subscription-Key" to "${CTX:subscriptionToken}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected" until status 200
    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected"
    Then the response status code should be 200
    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected"
    Then the response status code should be 429
    And the JSON response field "message" should be "Subscription quota exceeded: 2 requests per Month"
    And the response header "RateLimit-Policy" should be "2;w=2592000"

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/probe" until status 404
    When I send a "DELETE" request to the "gateway-controller" service at "/subscription-plans/${CTX:planId}"
    Then the response should be successful
