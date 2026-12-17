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

@subscription-request-ratelimit
Feature: Subscription request rate limit policy
  As an API developer
  I want the subscription-request-ratelimit policy to enforce a subscription plan's request limit
  So that each subscription gets the requests its plan allows, and is told how many remain

  # The plan's limit is the plan's throttle limit, which subscription-validation v2 records as the
  # plan's request-count condition. Windows are an hour long, so a sequence can't cross a boundary.

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"

  Scenario: Requests within the plan's limit pass with rate-limit headers, and the next one is rejected
    Given I generate a unique value from "sub-req-reject" and store it as "apiName"
    And I generate a unique API version from "sub-req-reject" and store it as "apiVersion"
    And I generate a unique API context from "/sub-req-reject" and store it as "apiContext"
    And I generate a unique value from "sub-req-reject-plan" and store it as "planName"
    And I generate a unique value from "sub-req-reject-key" and store it as "subscriptionKey"
    When I send a "POST" request to the "gateway-controller" service at "/subscription-plans" with body:
      """
      {"planName":"${CTX:planName}","throttleLimitCount":3,"throttleLimitUnit":"Hour","stopOnQuotaReach":true}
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
    # The first 200 is the first counted request: until the subscription reaches the gateway the
    # request is refused (403) before it is counted.
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected" until status 200
    Then the response header "x-ratelimit-limit" should be "3"
    And the response header "x-ratelimit-remaining" should be "2"
    And the response header "ratelimit-limit" should be "3"
    And the response header "ratelimit-remaining" should be "2"
    And the response header "ratelimit-policy" should be "3;w=3600"
    And the response header "x-ratelimit-reset" should exist
    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected"
    Then the response status code should be 200
    And the response header "x-ratelimit-remaining" should be "1"
    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected"
    Then the response status code should be 200
    And the response header "x-ratelimit-remaining" should be "0"
    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected"
    Then the response status code should be 429
    And the JSON response field "error" should be "rate_limit_exceeded"
    And the JSON response field "condition" should be "requests"
    And the JSON response field "plan" should be "${CTX:planName}"
    And the response body should contain "limit exceeded: 3 requests per 1 hour"
    And the response header "x-ratelimit-limit" should be "3"
    And the response header "x-ratelimit-remaining" should be "0"
    And the response header "ratelimit-remaining" should be "0"
    And the response header "x-ratelimit-full-quota-reset" should exist
    And the response header "retry-after" should exist

    When I clear all headers
    And I send a "DELETE" request to the "gateway-controller" service at "/subscriptions/${CTX:subscriptionId}"
    And I delete the API "${CTX:apiName}"
    And I send a "DELETE" request to the "gateway-controller" service at "/subscription-plans/${CTX:planId}"

  Scenario: With onExceed allow, a request over the plan's limit passes and keeps its rate-limit headers
    Given I generate a unique value from "sub-req-allow" and store it as "apiName"
    And I generate a unique API version from "sub-req-allow" and store it as "apiVersion"
    And I generate a unique API context from "/sub-req-allow" and store it as "apiContext"
    And I generate a unique value from "sub-req-allow-plan" and store it as "planName"
    And I generate a unique value from "sub-req-allow-key" and store it as "subscriptionKey"
    When I send a "POST" request to the "gateway-controller" service at "/subscription-plans" with body:
      """
      {"planName":"${CTX:planName}","throttleLimitCount":1,"throttleLimitUnit":"Hour","stopOnQuotaReach":false}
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
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected" until status 200
    Then the response header "x-ratelimit-remaining" should be "0"
    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected"
    Then the response status code should be 200
    And the response header "x-ratelimit-limit" should be "1"
    And the response header "x-ratelimit-remaining" should be "0"

    When I clear all headers
    And I send a "DELETE" request to the "gateway-controller" service at "/subscriptions/${CTX:subscriptionId}"
    And I delete the API "${CTX:apiName}"
    And I send a "DELETE" request to the "gateway-controller" service at "/subscription-plans/${CTX:planId}"

  Scenario: A plan with no request limit is not limited and adds no rate-limit headers
    Given I generate a unique value from "sub-req-unlimited" and store it as "apiName"
    And I generate a unique API version from "sub-req-unlimited" and store it as "apiVersion"
    And I generate a unique API context from "/sub-req-unlimited" and store it as "apiContext"
    And I generate a unique value from "sub-req-unlimited-plan" and store it as "planName"
    And I generate a unique value from "sub-req-unlimited-key" and store it as "subscriptionKey"
    When I send a "POST" request to the "gateway-controller" service at "/subscription-plans" with body:
      """
      {"planName":"${CTX:planName}","stopOnQuotaReach":true}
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
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected" until status 200
    Then the response header "x-ratelimit-limit" should not exist
    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected"
    Then the response status code should be 200
    And the response header "x-ratelimit-remaining" should not exist

    When I clear all headers
    And I send a "DELETE" request to the "gateway-controller" service at "/subscriptions/${CTX:subscriptionId}"
    And I delete the API "${CTX:apiName}"
    And I send a "DELETE" request to the "gateway-controller" service at "/subscription-plans/${CTX:planId}"

  Scenario: Without subscription-validation v2 before it, the policy lets every request through
    Given I generate a unique value from "sub-req-alone" and store it as "apiName"
    And I generate a unique API version from "sub-req-alone" and store it as "apiVersion"
    And I generate a unique API context from "/sub-req-alone" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName}            |
      | spec.displayName       | ${CTX:apiName}            |
      | spec.version           | ${CTX:apiVersion}         |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000       |
      | spec.operations        | [{"method":"GET","path":"/get","policies":[{"name":"subscription-request-ratelimit","version":"v1","params":{}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get" until status 200
    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get"
    Then the response status code should be 200
    And the response header "x-ratelimit-limit" should not exist
    When I delete the API "${CTX:apiName}"
    Then the response should be successful

  # The rejection describes the plan's window in words, and RateLimit-Policy gives it in seconds.
  Scenario Outline: A plan's <unit> limit is enforced and described in the rejection
    Given I generate a unique value from "sub-req-<key>" and store it as "apiName"
    And I generate a unique API version from "sub-req-<key>" and store it as "apiVersion"
    And I generate a unique API context from "/sub-req-<key>" and store it as "apiContext"
    And I generate a unique value from "sub-req-<key>-plan" and store it as "planName"
    And I generate a unique value from "sub-req-<key>-key" and store it as "subscriptionKey"
    When I send a "POST" request to the "gateway-controller" service at "/subscription-plans" with body:
      """
      {"planName":"${CTX:planName}","throttleLimitCount":1,"throttleLimitUnit":"<unit>","stopOnQuotaReach":true}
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
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected" until status 200
    Then the response header "ratelimit-policy" should be "1;w=<seconds>"
    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected"
    Then the response status code should be 429
    And the response body should contain "limit exceeded: 1 requests per <words>"

    When I clear all headers
    And I send a "DELETE" request to the "gateway-controller" service at "/subscriptions/${CTX:subscriptionId}"
    And I delete the API "${CTX:apiName}"
    And I send a "DELETE" request to the "gateway-controller" service at "/subscription-plans/${CTX:planId}"

    Examples:
      | unit  | key   | seconds | words    |
      | Min   | min   | 60      | 1 minute |
      | Day   | day   | 86400   | 1 day    |
      | Month | month | 2592000 | 1 month  |
