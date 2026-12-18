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

@subscription-validation
Feature: Subscription validation policy
  As an API developer
  I want only requests carrying the token of an active subscription to reach the API
  So that an API is called only by its subscribers

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"

  # The response must match the expected error response recorded from the policy before a
  # change (resources/expected-error-responses), so a change a client could observe fails.
  Scenario: subscription-validation rejects a request with no subscription key
    Given I generate a unique value from "compat-sub-none" and store it as "apiName"
    And I generate a unique API version from "compat-sub-none" and store it as "apiVersion"
    And I generate a unique API context from "/compat-sub-none" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000 |
      | spec.operations        | [{"method":"GET","path":"/get"},{"method":"GET","path":"/protected","policies":[{"name":"subscription-validation","version":"v1","params":{"subscriptionKeyHeader":"Subscription-Key"}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get" until status 200

    When I clear all headers
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected"
    Then the response status code should be 403
    And the response should match the expected error response "subscription-validation-missing-key"

  # SV01: The client sends the token of an ACTIVE subscription to the API in the Subscription-Key
  # header. The request must reach the backend, which echoes the method and path it received, and
  # X-Client-Id, sent beside the token, must reach it with its value. The subscription reaches the
  # policy engine after the controller answers, so the request is polled until 200. Deleting the
  # API also deletes the subscription.
  Scenario: Forward a request that carries the token of an active subscription
    Given I generate a unique value from "sv-req-active" and store it as "apiName"
    And I generate a unique API version from "sv-req-active" and store it as "apiVersion"
    And I generate a unique API context from "/sv-req-active" and store it as "apiContext"
    And I generate a unique value from "sv-req-active-token" and store it as "subscriptionToken"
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
    And the JSON response field "status" should be "ACTIVE"

    When I clear all headers
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/probe" until status 200
    And I set header "Subscription-Key" to "${CTX:subscriptionToken}"
    And I set header "X-Client-Id" to "client-123"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected" until status 200
    Then the JSON response field "method" should be "GET"
    And the JSON response field "path" should be "/protected" 
    And the response should contain echoed header "X-Client-Id" with value "client-123"

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/probe" until status 404

  # SV02: The policy removes the subscription key header from the request it forwards, and leaves
  # the other headers alone: the echo backend must not receive Subscription-Key, and must receive
  # X-Client-Id, sent beside it, with its value.
  Scenario: Remove the subscription key header from the forwarded request
    Given I generate a unique value from "sv-strip-header" and store it as "apiName"
    And I generate a unique API version from "sv-strip-header" and store it as "apiVersion"
    And I generate a unique API context from "/sv-strip-header" and store it as "apiContext"
    And I generate a unique value from "sv-strip-header-token" and store it as "subscriptionToken"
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

    When I clear all headers
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/probe" until status 200
    And I set header "Subscription-Key" to "${CTX:subscriptionToken}"
    And I set header "X-Client-Id" to "client-123"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected" until status 200
    Then the response should not contain echoed header "Subscription-Key"
    And the response should contain echoed header "X-Client-Id" with value "client-123"

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/probe" until status 404

  # SV04: A token that matches no subscription is rejected with the plain message, without the
  # detail suffix the no-credential case carries.
  Scenario: Reject a token that matches no subscription
    Given I generate a unique value from "sv-unknown-token" and store it as "apiName"
    And I generate a unique API version from "sv-unknown-token" and store it as "apiVersion"
    And I generate a unique API context from "/sv-unknown-token" and store it as "apiContext"
    And I generate a unique value from "sv-unknown-token-value" and store it as "unknownToken"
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
    And I set header "Subscription-Key" to "${CTX:unknownToken}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected"
    Then the response status code should be 403
    And the JSON response field "error" should be "forbidden"
    And the JSON response field "message" should be "Subscription required for this API"

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/probe" until status 404

  # SV05: Subscriptions are looked up per API. The token of an active subscription to API A is
  # accepted on A, which shows the subscription has reached the policy engine, and is rejected on API B.
  Scenario: Reject the token of a subscription to another API
    Given I generate a unique value from "sv-api-a" and store it as "apiName"
    And I generate a unique API version from "sv-api-a" and store it as "apiVersion"
    And I generate a unique API context from "/sv-api-a" and store it as "apiContext"
    And I generate a unique value from "sv-api-b" and store it as "otherApiName"
    And I generate a unique API version from "sv-api-b" and store it as "otherApiVersion"
    And I generate a unique API context from "/sv-api-b" and store it as "otherApiContext"
    And I generate a unique value from "sv-api-a-token" and store it as "subscriptionToken"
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

    When I send a "POST" request to the "gateway-controller" service at "/subscriptions" with body:
      """
      {"apiId":"${CTX:apiName}","subscriptionToken":"${CTX:subscriptionToken}","status":"ACTIVE"}
      """
    Then the response status should be 201

    When I clear all headers
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/probe" until status 200
    And I send a "GET" request to "${CTX:otherApiContext}/${CTX:otherApiVersion}/probe" until status 200
    And I set header "Subscription-Key" to "${CTX:subscriptionToken}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected" until status 200
    And I send a "GET" request to "${CTX:otherApiContext}/${CTX:otherApiVersion}/protected"
    Then the response status code should be 403
    And the JSON response field "error" should be "forbidden"
    And the JSON response field "message" should be "Subscription required for this API"

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/probe" until status 404
    And I delete the API "${CTX:otherApiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:otherApiContext}/${CTX:otherApiVersion}/probe" until status 404

  # SV06: A token sent with spaces around it is accepted. The token is first sent as is until it is
  # accepted, so the subscription has reached the policy engine; the raw request then sends it padded,
  # which the HTTP client would trim.
  Scenario: Accept a token sent with spaces around it
    Given I generate a unique value from "sv-padded-token" and store it as "apiName"
    And I generate a unique API version from "sv-padded-token" and store it as "apiVersion"
    And I generate a unique API context from "/sv-padded-token" and store it as "apiContext"
    And I generate a unique value from "sv-padded-token-value" and store it as "subscriptionToken"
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

    When I clear all headers
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/probe" until status 200
    And I set header "Subscription-Key" to "${CTX:subscriptionToken}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected" until status 200
    When I send a raw "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected" with headers:
      | Subscription-Key | \x20\x20${CTX:subscriptionToken}\x20\x20 |
    Then the response status code should be 200
    And the JSON response field "path" should be "/protected"

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/probe" until status 404

  # SV07: The tokens of an INACTIVE and a REVOKED subscription are both rejected with the same 403
  # as a token that matches no subscription, so the caller cannot tell the states apart. An ACTIVE
  # subscription created after them is accepted first, which shows the subscriptions have reached the
  # policy engine.
  Scenario: Reject the tokens of inactive and revoked subscriptions alike
    Given I generate a unique value from "sv-not-active" and store it as "apiName"
    And I generate a unique API version from "sv-not-active" and store it as "apiVersion"
    And I generate a unique API context from "/sv-not-active" and store it as "apiContext"
    And I generate a unique value from "sv-not-active-inactive" and store it as "inactiveToken"
    And I generate a unique value from "sv-not-active-revoked" and store it as "revokedToken"
    And I generate a unique value from "sv-not-active-active" and store it as "activeToken"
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
      {"apiId":"${CTX:apiName}","subscriptionToken":"${CTX:inactiveToken}","status":"INACTIVE"}
      """
    Then the response status should be 201
    And the JSON response field "status" should be "INACTIVE"
    When I send a "POST" request to the "gateway-controller" service at "/subscriptions" with body:
      """
      {"apiId":"${CTX:apiName}","subscriptionToken":"${CTX:revokedToken}","status":"REVOKED"}
      """
    Then the response status should be 201
    And the JSON response field "status" should be "REVOKED"
    When I send a "POST" request to the "gateway-controller" service at "/subscriptions" with body:
      """
      {"apiId":"${CTX:apiName}","subscriptionToken":"${CTX:activeToken}","status":"ACTIVE"}
      """
    Then the response status should be 201

    When I clear all headers
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/probe" until status 200
    And I set header "Subscription-Key" to "${CTX:activeToken}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected" until status 200
    When I set header "Subscription-Key" to "${CTX:inactiveToken}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected"
    Then the response status code should be 403
    And the JSON response field "error" should be "forbidden"
    And the JSON response field "message" should be "Subscription required for this API"
    When I set header "Subscription-Key" to "${CTX:revokedToken}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected"
    Then the response status code should be 403
    And the JSON response field "error" should be "forbidden"
    And the JSON response field "message" should be "Subscription required for this API"

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/probe" until status 404

  # SV08: A subscription status must be exactly ACTIVE, INACTIVE or REVOKED. A subscription created
  # with the status "active" is refused, so its token is rejected. An ACTIVE subscription that is
  # then updated to "active" keeps its status, and its token is still accepted.
  Scenario: Refuse a lowercase subscription status
    Given I generate a unique value from "sv-lowercase-status" and store it as "apiName"
    And I generate a unique API version from "sv-lowercase-status" and store it as "apiVersion"
    And I generate a unique API context from "/sv-lowercase-status" and store it as "apiContext"
    And I generate a unique value from "sv-lowercase-status-refused" and store it as "refusedToken"
    And I generate a unique value from "sv-lowercase-status-active" and store it as "activeToken"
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
      {"apiId":"${CTX:apiName}","subscriptionToken":"${CTX:refusedToken}","status":"active"}
      """
    Then the response status should be 400
    When I send a "POST" request to the "gateway-controller" service at "/subscriptions" with body:
      """
      {"apiId":"${CTX:apiName}","subscriptionToken":"${CTX:activeToken}","status":"ACTIVE"}
      """
    Then the response status should be 201
    And I store the JSON response field "id" as "subscriptionId"
    When I send a "PUT" request to the "gateway-controller" service at "/subscriptions/${CTX:subscriptionId}" with body:
      """
      {"status":"active"}
      """
    Then the response status should be 400

    When I clear all headers
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/probe" until status 200
    And I set header "Subscription-Key" to "${CTX:activeToken}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected" until status 200
    When I set header "Subscription-Key" to "${CTX:refusedToken}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected"
    Then the response status code should be 403
    And the JSON response field "error" should be "forbidden"
    And the JSON response field "message" should be "Subscription required for this API"

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I send a "GET" request to the "gateway-controller" service at "/subscriptions/${CTX:subscriptionId}"
    Then the response status should be 200
    And the JSON response field "status" should be "ACTIVE"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/probe" until status 404

  # SV09: With subscriptionKeyHeader set to X-Sub-Key, the token is read from that header, and that
  # header is the one removed from the forwarded request.
  Scenario: Read the token from a custom header
    Given I generate a unique value from "sv-custom-header" and store it as "apiName"
    And I generate a unique API version from "sv-custom-header" and store it as "apiVersion"
    And I generate a unique API context from "/sv-custom-header" and store it as "apiContext"
    And I generate a unique value from "sv-custom-header-token" and store it as "subscriptionToken"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000      |
      | spec.operations        | [{"method":"GET","path":"/probe"},{"method":"GET","path":"/protected","policies":[{"name":"subscription-validation","version":"v1","params":{"subscriptionKeyHeader":"X-Sub-Key"}}]}] |
    Then the resource creation response should indicate successful deployment

    When I send a "POST" request to the "gateway-controller" service at "/subscriptions" with body:
      """
      {"apiId":"${CTX:apiName}","subscriptionToken":"${CTX:subscriptionToken}","status":"ACTIVE"}
      """
    Then the response status should be 201

    When I clear all headers
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/probe" until status 200
    And I set header "X-Sub-Key" to "${CTX:subscriptionToken}"
    And I set header "X-Client-Id" to "client-123"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected" until status 200
    Then the response should not contain echoed header "X-Sub-Key"
    And the response should contain echoed header "X-Client-Id" with value "client-123"

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/probe" until status 404

  # SV10: With subscriptionKeyHeader set to X-Sub-Key, a token sent in the default Subscription-Key
  # header is not read, so the request carries no credential. The same token in X-Sub-Key is accepted
  # first, which shows the subscription has reached the policy engine.
  Scenario: Ignore the default header when a custom header is configured
    Given I generate a unique value from "sv-default-header" and store it as "apiName"
    And I generate a unique API version from "sv-default-header" and store it as "apiVersion"
    And I generate a unique API context from "/sv-default-header" and store it as "apiContext"
    And I generate a unique value from "sv-default-header-token" and store it as "subscriptionToken"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000      |
      | spec.operations        | [{"method":"GET","path":"/probe"},{"method":"GET","path":"/protected","policies":[{"name":"subscription-validation","version":"v1","params":{"subscriptionKeyHeader":"X-Sub-Key"}}]}] |
    Then the resource creation response should indicate successful deployment

    When I send a "POST" request to the "gateway-controller" service at "/subscriptions" with body:
      """
      {"apiId":"${CTX:apiName}","subscriptionToken":"${CTX:subscriptionToken}","status":"ACTIVE"}
      """
    Then the response status should be 201

    When I clear all headers
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/probe" until status 200
    And I set header "X-Sub-Key" to "${CTX:subscriptionToken}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected" until status 200
    When I clear all headers
    And I set header "Subscription-Key" to "${CTX:subscriptionToken}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected"
    Then the response status code should be 403
    And the JSON response field "error" should be "forbidden"
    And the JSON response field "message" should be "Subscription required for this API: no subscription token or application identity provided"

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/probe" until status 404
