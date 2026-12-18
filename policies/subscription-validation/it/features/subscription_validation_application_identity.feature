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

# jwt-auth runs ahead of the policy with the key manager mock-jwks-appid (overlays/gateway.toml),
# which gives the policy the application identity from the token's client_id.
@subscription-validation-application-identity
Feature: Subscription validation policy with an application identity
  As an API developer
  I want a subscription matched to the application an authentication policy identified
  So that clients authenticated by jwt-auth need no subscription token

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"

  # SV17: jwt-auth, with the key manager mock-jwks-appid (applicationIdClaim client_id,
  # overlays/gateway.toml), runs ahead of the policy. The subscription is created for the application
  # id; the client sends only the JWT and no subscription token, and the request is accepted through
  # the application identity and forwarded.
  Scenario: Accept an application identity with an active subscription and no token
    Given I generate a unique value from "sv-app-fallback" and store it as "apiName"
    And I generate a unique API version from "sv-app-fallback" and store it as "apiVersion"
    And I generate a unique API context from "/sv-app-fallback" and store it as "apiContext"
    And I generate a unique value from "sv-app-fallback-client" and store it as "clientId"
    And I generate a unique value from "sv-app-fallback-token" and store it as "subscriptionToken"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000      |
      | spec.operations        | [{"method":"GET","path":"/probe"},{"method":"GET","path":"/protected","policies":[{"name":"jwt-auth","version":"v1","params":{"issuers":["mock-jwks-appid"]}},{"name":"subscription-validation","version":"v1","params":{"subscriptionKeyHeader":"Subscription-Key"}}]}] |
    Then the resource creation response should indicate successful deployment

    When I send a "POST" request to the "gateway-controller" service at "/subscriptions" with body:
      """
      {"apiId":"${CTX:apiName}","subscriptionToken":"${CTX:subscriptionToken}","applicationId":"${CTX:clientId}","status":"ACTIVE"}
      """
    Then the response status should be 201

    When I clear all headers
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/probe" until status 200
    And I get a JWT token from the mock JWKS server with issuer "http://testbench:3001/token" and claims "client_id=${CTX:clientId}" and store it as "clientJwt"
    And I set header "Authorization" to "Bearer ${CTX:clientJwt}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected" until status 200
    Then the JSON response field "method" should be "GET"
    And the JSON response field "path" should be "/protected"

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/probe" until status 404

  # SV18: With no token, jwt-auth (key manager mock-jwks-appid, overlays/gateway.toml) gives the
  # policy the application identity from the token's client_id. A subscribed application is accepted,
  # which shows the subscription has reached the policy engine; an application without a subscription to
  # the API is rejected.
  Scenario: Reject an application identity with no subscription to the API
    Given I generate a unique value from "sv-app-unsubscribed" and store it as "apiName"
    And I generate a unique API version from "sv-app-unsubscribed" and store it as "apiVersion"
    And I generate a unique API context from "/sv-app-unsubscribed" and store it as "apiContext"
    And I generate a unique value from "sv-app-unsubscribed-client" and store it as "subscribedClient"
    And I generate a unique value from "sv-app-unsubscribed-other" and store it as "otherClient"
    And I generate a unique value from "sv-app-unsubscribed-token" and store it as "subscriptionToken"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000      |
      | spec.operations        | [{"method":"GET","path":"/probe"},{"method":"GET","path":"/protected","policies":[{"name":"jwt-auth","version":"v1","params":{"issuers":["mock-jwks-appid"]}},{"name":"subscription-validation","version":"v1","params":{"subscriptionKeyHeader":"Subscription-Key"}}]}] |
    Then the resource creation response should indicate successful deployment

    When I send a "POST" request to the "gateway-controller" service at "/subscriptions" with body:
      """
      {"apiId":"${CTX:apiName}","subscriptionToken":"${CTX:subscriptionToken}","applicationId":"${CTX:subscribedClient}","status":"ACTIVE"}
      """
    Then the response status should be 201

    When I clear all headers
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/probe" until status 200
    And I get a JWT token from the mock JWKS server with issuer "http://testbench:3001/token" and claims "client_id=${CTX:subscribedClient}" and store it as "subscribedJwt"
    And I set header "Authorization" to "Bearer ${CTX:subscribedJwt}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected" until status 200
    When I clear all headers
    And I get a JWT token from the mock JWKS server with issuer "http://testbench:3001/token" and claims "client_id=${CTX:otherClient}" and store it as "otherJwt"
    And I set header "Authorization" to "Bearer ${CTX:otherJwt}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected"
    Then the response status code should be 403
    And the JSON response field "error" should be "forbidden"
    And the JSON response field "message" should be "Subscription required for this API"

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/probe" until status 404

  # SV19: The token is read before the application identity. A valid token is accepted although the
  # application in the JWT has no subscription to the API.
  Scenario: Accept a valid token over an unsubscribed application identity
    Given I generate a unique value from "sv-token-over-app" and store it as "apiName"
    And I generate a unique API version from "sv-token-over-app" and store it as "apiVersion"
    And I generate a unique API context from "/sv-token-over-app" and store it as "apiContext"
    And I generate a unique value from "sv-token-over-app-client" and store it as "otherClient"
    And I generate a unique value from "sv-token-over-app-token" and store it as "subscriptionToken"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000      |
      | spec.operations        | [{"method":"GET","path":"/probe"},{"method":"GET","path":"/protected","policies":[{"name":"jwt-auth","version":"v1","params":{"issuers":["mock-jwks-appid"]}},{"name":"subscription-validation","version":"v1","params":{"subscriptionKeyHeader":"Subscription-Key"}}]}] |
    Then the resource creation response should indicate successful deployment

    When I send a "POST" request to the "gateway-controller" service at "/subscriptions" with body:
      """
      {"apiId":"${CTX:apiName}","subscriptionToken":"${CTX:subscriptionToken}","status":"ACTIVE"}
      """
    Then the response status should be 201

    When I clear all headers
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/probe" until status 200
    And I get a JWT token from the mock JWKS server with issuer "http://testbench:3001/token" and claims "client_id=${CTX:otherClient}" and store it as "otherJwt"
    And I set header "Authorization" to "Bearer ${CTX:otherJwt}"
    And I set header "Subscription-Key" to "${CTX:subscriptionToken}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected" until status 200
    Then the JSON response field "path" should be "/protected"

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/probe" until status 404

  # SV20: jwt-auth runs before the policy. With a valid JWT and a valid token the request is
  # forwarded; with an invalid JWT jwt-auth rejects it with 401 before the token is checked.
  Scenario: Reject a bad credential in jwt-auth before subscription validation
    Given I generate a unique value from "sv-auth-first" and store it as "apiName"
    And I generate a unique API version from "sv-auth-first" and store it as "apiVersion"
    And I generate a unique API context from "/sv-auth-first" and store it as "apiContext"
    And I generate a unique value from "sv-auth-first-client" and store it as "client"
    And I generate a unique value from "sv-auth-first-token" and store it as "subscriptionToken"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000      |
      | spec.operations        | [{"method":"GET","path":"/probe"},{"method":"GET","path":"/protected","policies":[{"name":"jwt-auth","version":"v1","params":{"issuers":["mock-jwks-appid"]}},{"name":"subscription-validation","version":"v1","params":{"subscriptionKeyHeader":"Subscription-Key"}}]}] |
    Then the resource creation response should indicate successful deployment

    When I send a "POST" request to the "gateway-controller" service at "/subscriptions" with body:
      """
      {"apiId":"${CTX:apiName}","subscriptionToken":"${CTX:subscriptionToken}","status":"ACTIVE"}
      """
    Then the response status should be 201

    When I clear all headers
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/probe" until status 200
    And I get a JWT token from the mock JWKS server with issuer "http://testbench:3001/token" and claims "client_id=${CTX:client}" and store it as "clientJwt"
    And I set header "Authorization" to "Bearer ${CTX:clientJwt}"
    And I set header "Subscription-Key" to "${CTX:subscriptionToken}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected" until status 200
    Then the JSON response field "path" should be "/protected"
    When I set header "Authorization" to "Bearer not-a-valid-jwt"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected"
    Then the response status code should be 401

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/probe" until status 404
