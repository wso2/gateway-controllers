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

@jwt-auth-token-forwarding
Feature: JWT authentication forwards the token and the caller's identity
  As an API developer
  I want to control what the backend and analytics learn about an authenticated caller
  So that the backend receives the token and claims it needs, and analytics records the right user
  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"

  # JA2: By default the token moves from Authorization to x-forwarded-authorization, with its
  # scheme.
  Scenario: The token is forwarded in x-forwarded-authorization by default
    Given I generate a unique value from "jwt-auth-forward-default" and store it as "apiName"
    And I generate a unique API version from "jwt-auth-forward-default" and store it as "apiVersion"
    And I generate a unique API context from "/jwt-auth-forward-default" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3002       |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"GET","path":"/protected","policies":[{"name":"jwt-auth","version":"v1","params":{"issuers":["mock-jwks"]}}]}] |
    Then the response should be successful

    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected" until status 401
    And I wait until the router can forward "${CTX:apiContext}/${CTX:apiVersion}/protected" to its upstream

    When I get a JWT token from the mock JWKS server with issuer "http://testbench:3001/token" and store it as "token"
    And I set header "Authorization" to "Bearer ${CTX:token}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected"
    Then the response status code should be 200
    And the response should contain echoed header "X-Forwarded-Authorization" with value "Bearer ${CTX:token}"
    And the response should not contain echoed header "Authorization"

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  # JA3: With forwardToken false the backend receives the token in no header.
  Scenario: The token is not forwarded when forwardToken is false
    Given I generate a unique value from "jwt-auth-forward-off" and store it as "apiName"
    And I generate a unique API version from "jwt-auth-forward-off" and store it as "apiVersion"
    And I generate a unique API context from "/jwt-auth-forward-off" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3002       |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"GET","path":"/protected","policies":[{"name":"jwt-auth","version":"v1","params":{"issuers":["mock-jwks"],"forwardToken":false}}]}] |
    Then the response should be successful

    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected" until status 401
    And I wait until the router can forward "${CTX:apiContext}/${CTX:apiVersion}/protected" to its upstream

    When I get a JWT token from the mock JWKS server with issuer "http://testbench:3001/token" and store it as "token"
    And I set header "Authorization" to "Bearer ${CTX:token}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected"
    Then the response status code should be 200
    And the response should not contain echoed header "Authorization"
    And the response should not contain echoed header "X-Forwarded-Authorization"

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  # JA4: Forwarded in Authorization itself, the token carries its scheme unless
  # forwardTokenStripScheme is true. The two operations differ only in that parameter.
  Scenario: forwardTokenStripScheme decides whether the forwarded token keeps its scheme
    Given I generate a unique value from "jwt-auth-forward-strip" and store it as "apiName"
    And I generate a unique API version from "jwt-auth-forward-strip" and store it as "apiVersion"
    And I generate a unique API context from "/jwt-auth-forward-strip" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3002       |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"GET","path":"/stripped","policies":[{"name":"jwt-auth","version":"v1","params":{"issuers":["mock-jwks"],"forwardedTokenHeader":"Authorization","forwardTokenStripScheme":true}}]},{"method":"GET","path":"/full","policies":[{"name":"jwt-auth","version":"v1","params":{"issuers":["mock-jwks"],"forwardedTokenHeader":"Authorization","forwardTokenStripScheme":false}}]}] |
    Then the response should be successful

    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/stripped" until status 401
    And I wait until the router can forward "${CTX:apiContext}/${CTX:apiVersion}/stripped" to its upstream
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/full" until status 401

    When I get a JWT token from the mock JWKS server with issuer "http://testbench:3001/token" and store it as "token"
    And I set header "Authorization" to "Bearer ${CTX:token}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/stripped"
    Then the response status code should be 200
    And the response should contain echoed header "Authorization" with value "${CTX:token}"
    And the response should not contain echoed header "X-Forwarded-Authorization"

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/full"
    Then the response status code should be 200
    And the response should contain echoed header "Authorization" with value "Bearer ${CTX:token}"
    And the response should not contain echoed header "X-Forwarded-Authorization"

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  # JA31: claimMappings copies a token claim into a header for the backend.
  Scenario: A claim mapping sends a claim to the backend as a header
    Given I generate a unique value from "jwt-auth-claim-mapping" and store it as "apiName"
    And I generate a unique API version from "jwt-auth-claim-mapping" and store it as "apiVersion"
    And I generate a unique API context from "/jwt-auth-claim-mapping" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3002       |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"GET","path":"/protected","policies":[{"name":"jwt-auth","version":"v1","params":{"issuers":["mock-jwks"],"claimMappings":{"department":"X-User-Department"}}}]}] |
    Then the response should be successful

    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected" until status 401
    And I wait until the router can forward "${CTX:apiContext}/${CTX:apiVersion}/protected" to its upstream

    When I get a JWT token from the mock JWKS server with issuer "http://testbench:3001/token" and claims "department=engineering" and store it as "token"
    And I set header "Authorization" to "Bearer ${CTX:token}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected"
    Then the response status code should be 200
    And the response should contain echoed header "X-User-Department" with value "engineering"

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  # JA32: userIdClaim names the claim analytics records as the user. A token without that claim
  # falls back to sub, which the testbench sets to "test-user". Each token calls its own operation,
  # so each check reads only that operation's event.
  Scenario: userIdClaim sets the user analytics records, falling back to sub
    Given I generate a unique value from "jwt-auth-user-id-claim" and store it as "apiName"
    And I generate a unique API version from "jwt-auth-user-id-claim" and store it as "apiVersion"
    And I generate a unique API context from "/jwt-auth-user-id-claim" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3002       |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"GET","path":"/profile","policies":[{"name":"jwt-auth","version":"v1","params":{"issuers":["mock-jwks"],"userIdClaim":"username"}}]},{"method":"GET","path":"/fallback","policies":[{"name":"jwt-auth","version":"v1","params":{"issuers":["mock-jwks"],"userIdClaim":"username"}}]}] |
    Then the response should be successful

    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/profile" until status 401
    And I wait until the router can forward "${CTX:apiContext}/${CTX:apiVersion}/profile" to its upstream
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/fallback" until status 401

    When I get a JWT token from the mock JWKS server with issuer "http://testbench:3001/token" and claims "username=alice" and store it as "token"
    And I set header "Authorization" to "Bearer ${CTX:token}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/profile"
    Then the response status code should be 200
    And the analytics events for path "${CTX:apiContext}/${CTX:apiVersion}/profile" should contain "alice"

    When I get a JWT token from the mock JWKS server with issuer "http://testbench:3001/token" and store it as "token"
    And I set header "Authorization" to "Bearer ${CTX:token}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/fallback"
    Then the response status code should be 200
    And the analytics events for path "${CTX:apiContext}/${CTX:apiVersion}/fallback" should contain "test-user"
    And the analytics events for path "${CTX:apiContext}/${CTX:apiVersion}/fallback" should not contain "alice"

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404
