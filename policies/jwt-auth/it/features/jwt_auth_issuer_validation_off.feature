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

# Runs on the jwt-auth-lenient-validation gateway, whose validateIssuer is false.
@jwt-auth-issuer-validation-off
Feature: JWT authentication without issuer validation
  As an API gateway operator
  I want to turn issuer validation off
  So that a token signed by a trusted key is accepted whatever issuer it names
  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"

  # JA19: With validateIssuer false, a token whose issuer no key manager names is verified against
  # every key manager, and a verifying signature is enough. A token signed by an untrusted key, the
  # testbench OIDC provider's, which no key manager of this gateway trusts, is still rejected.
  Scenario: A token from an unknown issuer is accepted when its signature verifies
    Given I generate a unique value from "jwt-auth-issuer-validation-off" and store it as "apiName"
    And I generate a unique API version from "jwt-auth-issuer-validation-off" and store it as "apiVersion"
    And I generate a unique API context from "/jwt-auth-issuer-validation-off" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3002       |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"GET","path":"/protected","policies":[{"name":"jwt-auth","version":"v1","params":{}}]}] |
    Then the response should be successful

    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected" until status 401
    And I wait until the router can forward "${CTX:apiContext}/${CTX:apiVersion}/protected" to its upstream

    When I get a JWT token from the mock JWKS server with issuer "http://unregistered-issuer.example/token" and store it as "token"
    And I set header "Authorization" to "Bearer ${CTX:token}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected"
    Then the response status code should be 200

    When I mint a JWT token from the testbench OIDC provider expiring in 300 seconds and store it as "untrustedToken" with claims:
      """
      {"iss":"http://unregistered-issuer.example/token","sub":"test-user"}
      """
    And I set header "Authorization" to "Bearer ${CTX:untrustedToken}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected"
    Then the response status code should be 401

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404
