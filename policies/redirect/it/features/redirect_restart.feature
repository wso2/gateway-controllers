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
# KIND, either express or implied. See the License for the
# specific language governing permissions and limitations
# under the License.
# --------------------------------------------------------------------

@redirect
Feature: Redirect policy across gateway restarts
  As a platform operator
  I want a configured redirect to survive gateway restarts
  So that clients keep being sent to the same target

  # Restarting the gateway runtime, and the gateway controller followed by the runtime, so these
  # scenarios run on their own. Gateway replicas are not covered.

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"

  Scenario: Restart or scale gateway replicas with Redirect configured (restart gateway-runtime)
    Given I generate a unique value from "rd-restart-runtime" and store it as "apiName"
    And I generate a unique API version from "rd-restart-runtime" and store it as "apiVersion"
    And I generate a unique API context from "/rd-restart-runtime" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000 |
      | spec.operations        | [{"method":"GET","path":"/go","policies":[{"name":"redirect","version":"v0","params":{"statusCode":302,"scheme":"https","hostname":"shop.example.org","path":{"mode":"full","value":"/steady"}}}]}] |
    Then the resource creation response should indicate successful deployment

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/go" until status 302
    Then the response header "Location" should be "https://shop.example.org/steady"

    When I restart the "gateway-runtime" service
    And I wait for the gateway controller health endpoint
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/go" until status 302
    Then the response header "Location" should be "https://shop.example.org/steady"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/go" until status 404

  # The runtime keeps its configuration while the controller restarts. Restarting the runtime
  # afterwards makes it load the configuration from the restarted controller, which shows that the
  # controller kept the redirect.
  Scenario: Restart or scale gateway replicas with Redirect configured (restart gateway-controller, then gateway-runtime)
    Given I generate a unique value from "rd-restart-ctrl" and store it as "apiName"
    And I generate a unique API version from "rd-restart-ctrl" and store it as "apiVersion"
    And I generate a unique API context from "/rd-restart-ctrl" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000 |
      | spec.operations        | [{"method":"GET","path":"/go","policies":[{"name":"redirect","version":"v0","params":{"statusCode":302,"scheme":"https","hostname":"shop.example.org","path":{"mode":"full","value":"/kept"}}}]}] |
    Then the resource creation response should indicate successful deployment

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/go" until status 302
    Then the response header "Location" should be "https://shop.example.org/kept"

    When I restart the "gateway-controller" service
    And I wait for the gateway controller health endpoint
    And I restart the "gateway-runtime" service
    And I wait for the gateway controller health endpoint
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/go" until status 302
    Then the response header "Location" should be "https://shop.example.org/kept"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/go" until status 404
