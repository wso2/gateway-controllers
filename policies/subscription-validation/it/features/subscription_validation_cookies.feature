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

# The header is read first; the configured cookie only when the header is missing or blank.
@subscription-validation-cookies
Feature: Subscription validation policy with a token cookie
  As an API developer
  I want the token read from a configured cookie when the header carries none
  So that clients that can only send cookies can still be subscribers

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"

  # SV11: With subscriptionKeyCookie set, a token sent only in that cookie is accepted, and the
  # cookie is removed from the forwarded Cookie header while the other cookies are kept.
  Scenario: Read the token from the configured cookie
    Given I generate a unique value from "sv-cookie" and store it as "apiName"
    And I generate a unique API version from "sv-cookie" and store it as "apiVersion"
    And I generate a unique API context from "/sv-cookie" and store it as "apiContext"
    And I generate a unique value from "sv-cookie-token" and store it as "subscriptionToken"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000      |
      | spec.operations        | [{"method":"GET","path":"/probe"},{"method":"GET","path":"/protected","policies":[{"name":"subscription-validation","version":"v1","params":{"subscriptionKeyHeader":"Subscription-Key","subscriptionKeyCookie":"sub-key"}}]}] |
    Then the resource creation response should indicate successful deployment

    When I send a "POST" request to the "gateway-controller" service at "/subscriptions" with body:
      """
      {"apiId":"${CTX:apiName}","subscriptionToken":"${CTX:subscriptionToken}","status":"ACTIVE"}
      """
    Then the response status should be 201

    When I clear all headers
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/probe" until status 200
    And I set header "Cookie" to "session=abc; sub-key=${CTX:subscriptionToken}; theme=dark"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected" until status 200
    Then the response should contain echoed header "Cookie" with value "session=abc; theme=dark"

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/probe" until status 404

  # SV12: Without subscriptionKeyCookie the policy reads no cookie. The token is first sent in the
  # header until it is accepted, so the subscription has reached the policy engine; the same token in a
  # cookie alone is then rejected as no credential at all.
  Scenario: Ignore a token cookie when no cookie is configured
    Given I generate a unique value from "sv-cookie-off" and store it as "apiName"
    And I generate a unique API version from "sv-cookie-off" and store it as "apiVersion"
    And I generate a unique API context from "/sv-cookie-off" and store it as "apiContext"
    And I generate a unique value from "sv-cookie-off-token" and store it as "subscriptionToken"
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
    When I clear all headers
    And I set header "Cookie" to "sub-key=${CTX:subscriptionToken}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected"
    Then the response status code should be 403
    And the JSON response field "error" should be "forbidden"
    And the JSON response field "message" should be "Subscription required for this API: no subscription token or application identity provided"

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/probe" until status 404

  # SV13: The header is read before the cookie. A valid token in the header is accepted although the
  # configured cookie holds a token that matches no subscription.
  Scenario: Accept a valid header token over an invalid cookie token
    Given I generate a unique value from "sv-header-first" and store it as "apiName"
    And I generate a unique API version from "sv-header-first" and store it as "apiVersion"
    And I generate a unique API context from "/sv-header-first" and store it as "apiContext"
    And I generate a unique value from "sv-header-first-token" and store it as "subscriptionToken"
    And I generate a unique value from "sv-header-first-unknown" and store it as "unknownToken"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000      |
      | spec.operations        | [{"method":"GET","path":"/probe"},{"method":"GET","path":"/protected","policies":[{"name":"subscription-validation","version":"v1","params":{"subscriptionKeyHeader":"Subscription-Key","subscriptionKeyCookie":"sub-key"}}]}] |
    Then the resource creation response should indicate successful deployment

    When I send a "POST" request to the "gateway-controller" service at "/subscriptions" with body:
      """
      {"apiId":"${CTX:apiName}","subscriptionToken":"${CTX:subscriptionToken}","status":"ACTIVE"}
      """
    Then the response status should be 201

    When I clear all headers
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/probe" until status 200
    And I set header "Subscription-Key" to "${CTX:subscriptionToken}"
    And I set header "Cookie" to "sub-key=${CTX:unknownToken}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected" until status 200
    Then the JSON response field "path" should be "/protected"

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/probe" until status 404

  # SV14: A token in the header decides the request. The valid token is first sent in the configured
  # cookie until it is accepted; with an unknown token in the header beside it, the request is rejected
  # and the cookie is not tried.
  Scenario: Reject an invalid header token without trying the cookie
    Given I generate a unique value from "sv-header-terminal" and store it as "apiName"
    And I generate a unique API version from "sv-header-terminal" and store it as "apiVersion"
    And I generate a unique API context from "/sv-header-terminal" and store it as "apiContext"
    And I generate a unique value from "sv-header-terminal-token" and store it as "subscriptionToken"
    And I generate a unique value from "sv-header-terminal-unknown" and store it as "unknownToken"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000      |
      | spec.operations        | [{"method":"GET","path":"/probe"},{"method":"GET","path":"/protected","policies":[{"name":"subscription-validation","version":"v1","params":{"subscriptionKeyHeader":"Subscription-Key","subscriptionKeyCookie":"sub-key"}}]}] |
    Then the resource creation response should indicate successful deployment

    When I send a "POST" request to the "gateway-controller" service at "/subscriptions" with body:
      """
      {"apiId":"${CTX:apiName}","subscriptionToken":"${CTX:subscriptionToken}","status":"ACTIVE"}
      """
    Then the response status should be 201

    When I clear all headers
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/probe" until status 200
    And I set header "Cookie" to "sub-key=${CTX:subscriptionToken}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected" until status 200
    When I set header "Subscription-Key" to "${CTX:unknownToken}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected"
    Then the response status code should be 403
    And the JSON response field "error" should be "forbidden"
    And the JSON response field "message" should be "Subscription required for this API"

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/probe" until status 404

  # SV15: A header holding only spaces counts as no header, so the token in the configured cookie is
  # used. The token is first sent in the cookie until it is accepted; the raw request then adds the blank
  # header, which the HTTP client would not send.
  Scenario: Fall through a blank header to the cookie
    Given I generate a unique value from "sv-blank-header" and store it as "apiName"
    And I generate a unique API version from "sv-blank-header" and store it as "apiVersion"
    And I generate a unique API context from "/sv-blank-header" and store it as "apiContext"
    And I generate a unique value from "sv-blank-header-token" and store it as "subscriptionToken"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000      |
      | spec.operations        | [{"method":"GET","path":"/probe"},{"method":"GET","path":"/protected","policies":[{"name":"subscription-validation","version":"v1","params":{"subscriptionKeyHeader":"Subscription-Key","subscriptionKeyCookie":"sub-key"}}]}] |
    Then the resource creation response should indicate successful deployment

    When I send a "POST" request to the "gateway-controller" service at "/subscriptions" with body:
      """
      {"apiId":"${CTX:apiName}","subscriptionToken":"${CTX:subscriptionToken}","status":"ACTIVE"}
      """
    Then the response status should be 201

    When I clear all headers
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/probe" until status 200
    And I set header "Cookie" to "sub-key=${CTX:subscriptionToken}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected" until status 200
    When I send a raw "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected" with headers:
      | Subscription-Key | \x20\x20\x20 |
      | Cookie           | sub-key=${CTX:subscriptionToken} |
    Then the response status code should be 200
    And the JSON response field "path" should be "/protected"

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/probe" until status 404

  # SV16: A blank header with no cookie and no application identity is rejected as no credential.
  Scenario: Reject a blank header when there is no other credential
    Given I generate a unique value from "sv-blank-only" and store it as "apiName"
    And I generate a unique API version from "sv-blank-only" and store it as "apiVersion"
    And I generate a unique API context from "/sv-blank-only" and store it as "apiContext"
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
    When I send a raw "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected" with headers:
      | Subscription-Key |  |
    Then the response status code should be 403
    And the JSON response field "error" should be "forbidden"
    And the JSON response field "message" should be "Subscription required for this API: no subscription token or application identity provided"

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/probe" until status 404
