# --------------------------------------------------------------------
# Copyright (c) 2026, WSO2 LLC. (https://www.wso2.com).
#
# WSO2 LLC. licenses this file to you under the Apache License,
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

# The gateway has no gateway signing key and backend-jwt has no policy-level key.

@backend-jwt
Feature: Backend jwt v2 policy
  As an API developer
  I want the backend-jwt policy to behave as documented
  So that a change to it is caught before it reaches a release

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"

  # The upstream is the testbench capture service, under a path segment named after the API, so a
  # capture lookup shows whether a request reached the backend: 200 with its record, or 204 when
  # none arrived. The response must match the expected error response recorded from the policy
  # before a change (resources/expected-error-responses), so a change a client could observe fails.
  Scenario: Invoke an operation with backend-jwt when neither a gateway signing key nor a policy-level key is configured
    Given I generate a unique value from "bjwt-v2-no-key" and store it as "apiName"
    And I generate a unique API version from "bjwt-v2-no-key" and store it as "apiVersion"
    And I generate a unique API context from "/bjwt-v2-no-key" and store it as "apiContext"
    And I resolve the "capture" service URL at "" and store it as "captureUpstream"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | ${CTX:captureUpstream}/${CTX:apiName} |
      | spec.operations        | [{"method":"GET","path":"/get"},{"method":"GET","path":"/protected","policies":[{"name":"backend-jwt","version":"v2","params":{}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get" until status 200

    When I clear all headers
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected"
    Then the response status code should be 500
    And the response should match the expected error response "backend-jwt-missing-signing-key"

    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:apiName}/get" until status 200
    Then the response status code should be 200

    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:apiName}/protected"
    Then the response status code should be 204

    When I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get" until status 404
