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

# Subscriptions are created, updated and deleted through the controller while the gateway runs; no
# scenario restarts a gateway service.
@subscription-validation-lifecycle
Feature: Subscription validation policy as subscriptions change
  As an API developer
  I want subscription changes to reach a running gateway
  So that a subscriber gains and loses access without a restart

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"

  # SV21: An API that has no subscriptions at all rejects every token with 403.
  Scenario: Reject every token for an API with no subscriptions
    Given I generate a unique value from "sv-no-subs" and store it as "apiName"
    And I generate a unique API version from "sv-no-subs" and store it as "apiVersion"
    And I generate a unique API context from "/sv-no-subs" and store it as "apiContext"
    And I generate a unique value from "sv-no-subs-one" and store it as "firstToken"
    And I generate a unique value from "sv-no-subs-two" and store it as "secondToken"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000      |
      | spec.operations        | [{"method":"GET","path":"/probe"},{"method":"GET","path":"/protected","policies":[{"name":"subscription-validation","version":"v1","params":{"subscriptionKeyHeader":"Subscription-Key"}}]}] |
    Then the resource creation response should indicate successful deployment

    When I clear all headers
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/probe" until status 200
    And I set header "Subscription-Key" to "${CTX:firstToken}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected"
    Then the response status code should be 403
    And the JSON response field "error" should be "forbidden"
    And the JSON response field "message" should be "Subscription required for this API"
    When I set header "Subscription-Key" to "${CTX:secondToken}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected"
    Then the response status code should be 403
    And the JSON response field "error" should be "forbidden"
    And the JSON response field "message" should be "Subscription required for this API"

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/probe" until status 404

  # SV22: A token is rejected before its subscription exists. Once the subscription is created through
  # the controller, the same token is accepted on the running gateway.
  Scenario: Accept the token of a subscription created on a running gateway
    Given I generate a unique value from "sv-new-sub" and store it as "apiName"
    And I generate a unique API version from "sv-new-sub" and store it as "apiVersion"
    And I generate a unique API context from "/sv-new-sub" and store it as "apiContext"
    And I generate a unique value from "sv-new-sub-token" and store it as "subscriptionToken"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000      |
      | spec.operations        | [{"method":"GET","path":"/probe"},{"method":"GET","path":"/protected","policies":[{"name":"subscription-validation","version":"v1","params":{"subscriptionKeyHeader":"Subscription-Key"}}]}] |
    Then the resource creation response should indicate successful deployment

    When I clear all headers
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/probe" until status 200
    And I set header "Subscription-Key" to "${CTX:subscriptionToken}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected"
    Then the response status code should be 403

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I send a "POST" request to the "gateway-controller" service at "/subscriptions" with body:
      """
      {"apiId":"${CTX:apiName}","subscriptionToken":"${CTX:subscriptionToken}","status":"ACTIVE"}
      """
    Then the response status should be 201

    When I clear all headers
    And I set header "Subscription-Key" to "${CTX:subscriptionToken}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected" until status 200
    Then the JSON response field "path" should be "/protected"

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/probe" until status 404

  # SV23: Two active subscriptions are accepted. One is updated to REVOKED and the other is deleted
  # through the controller; both tokens are then rejected on the running gateway.
  Scenario: Reject the tokens of a revoked and a deleted subscription on a running gateway
    Given I generate a unique value from "sv-revoke-sub" and store it as "apiName"
    And I generate a unique API version from "sv-revoke-sub" and store it as "apiVersion"
    And I generate a unique API context from "/sv-revoke-sub" and store it as "apiContext"
    And I generate a unique value from "sv-revoke-sub-revoked" and store it as "revokedToken"
    And I generate a unique value from "sv-revoke-sub-deleted" and store it as "deletedToken"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000      |
      | spec.operations        | [{"method":"GET","path":"/probe"},{"method":"GET","path":"/protected","policies":[{"name":"subscription-validation","version":"v1","params":{"subscriptionKeyHeader":"Subscription-Key"}}]}] |
    Then the resource creation response should indicate successful deployment

    When I send a "POST" request to the "gateway-controller" service at "/subscriptions" with body:
      """
      {"apiId":"${CTX:apiName}","subscriptionToken":"${CTX:revokedToken}","status":"ACTIVE"}
      """
    Then the response status should be 201
    And I store the JSON response field "id" as "revokedSubscriptionId"
    When I send a "POST" request to the "gateway-controller" service at "/subscriptions" with body:
      """
      {"apiId":"${CTX:apiName}","subscriptionToken":"${CTX:deletedToken}","status":"ACTIVE"}
      """
    Then the response status should be 201
    And I store the JSON response field "id" as "deletedSubscriptionId"

    When I clear all headers
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/probe" until status 200
    And I set header "Subscription-Key" to "${CTX:revokedToken}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected" until status 200
    And I set header "Subscription-Key" to "${CTX:deletedToken}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected" until status 200

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I send a "PUT" request to the "gateway-controller" service at "/subscriptions/${CTX:revokedSubscriptionId}" with body:
      """
      {"status":"REVOKED"}
      """
    Then the response status should be 200
    And the JSON response field "status" should be "REVOKED"
    When I send a "DELETE" request to the "gateway-controller" service at "/subscriptions/${CTX:deletedSubscriptionId}"
    Then the response should be successful

    When I clear all headers
    And I set header "Subscription-Key" to "${CTX:revokedToken}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected" until status 403
    Then the JSON response field "message" should be "Subscription required for this API"
    When I set header "Subscription-Key" to "${CTX:deletedToken}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected" until status 403
    Then the JSON response field "message" should be "Subscription required for this API"

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/probe" until status 404

  # SV24: An active subscription is accepted, rejected once it is updated to REVOKED, and accepted again
  # once it is updated back to ACTIVE, on the running gateway.
  Scenario: Accept the token again once a revoked subscription is reactivated
    Given I generate a unique value from "sv-reactivate-sub" and store it as "apiName"
    And I generate a unique API version from "sv-reactivate-sub" and store it as "apiVersion"
    And I generate a unique API context from "/sv-reactivate-sub" and store it as "apiContext"
    And I generate a unique value from "sv-reactivate-sub-token" and store it as "subscriptionToken"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000      |
      | spec.operations        | [{"method":"GET","path":"/probe"},{"method":"GET","path":"/protected","policies":[{"name":"subscription-validation","version":"v1","params":{"subscriptionKeyHeader":"Subscription-Key"}}]}] |
    Then the resource creation response should indicate successful deployment

    When I send a "POST" request to the "gateway-controller" service at "/subscriptions" with body:
      """
      {"apiId":"${CTX:apiName}","subscriptionToken":"${CTX:subscriptionToken}","status":"ACTIVE"}
      """
    Then the response status should be 201
    And I store the JSON response field "id" as "subscriptionId"

    When I clear all headers
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/probe" until status 200
    And I set header "Subscription-Key" to "${CTX:subscriptionToken}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected" until status 200

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I send a "PUT" request to the "gateway-controller" service at "/subscriptions/${CTX:subscriptionId}" with body:
      """
      {"status":"REVOKED"}
      """
    Then the response status should be 200
    When I clear all headers
    And I set header "Subscription-Key" to "${CTX:subscriptionToken}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected" until status 403

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I send a "PUT" request to the "gateway-controller" service at "/subscriptions/${CTX:subscriptionId}" with body:
      """
      {"status":"ACTIVE"}
      """
    Then the response status should be 200
    And the JSON response field "status" should be "ACTIVE"
    When I clear all headers
    And I set header "Subscription-Key" to "${CTX:subscriptionToken}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected" until status 200
    Then the JSON response field "path" should be "/protected"

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/probe" until status 404
