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

# Runs on the jwt-auth-key-management gateway: json errors with the message "Access token rejected".
@jwt-auth-error-format-json
Feature: JWT authentication failures in the json format
  As an API gateway operator
  I want authentication failures as a json object with my own message
  So that clients can parse the error
  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"

  # JA39: json is an object with the status text and the custom message.
  Scenario: The json format answers with the error and the custom message
    Given I generate a unique value from "jwt-auth-error-json" and store it as "apiName"
    And I generate a unique API version from "jwt-auth-error-json" and store it as "apiVersion"
    And I generate a unique API context from "/jwt-auth-error-json" and store it as "apiContext"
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

    When I clear all headers
    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected"
    Then the response status code should be 401
    And the response header "Content-Type" should contain "application/json"
    And the response body should be:
      """
      {"error":"Unauthorized","message":"Access token rejected"}
      """

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404
