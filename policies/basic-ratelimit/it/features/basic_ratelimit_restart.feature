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

@basic-ratelimit
Feature: Basic rate limiting policy across gateway restarts
  As an API developer
  I want the rate limit to keep working when a gateway service restarts
  So that a restart neither drops the limit nor resets it by accident

  # Restarts a gateway service, so these scenarios run on their own. The policy counts in the
  # gateway runtime's memory.

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"

  # The count lives in the runtime's memory, so a runtime restart starts it again at zero. The poll
  # stops at the first response the policy counted after the restart.
  Scenario: Restart the gateway while the policy is configured (gateway runtime)
    Given I generate a unique value from "brl-restart-runtime" and store it as "apiName"
    And I generate a unique API version from "brl-restart-runtime" and store it as "apiVersion"
    And I generate a unique API context from "/brl-restart-runtime" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000 |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"GET","path":"/limited","policies":[{"name":"basic-ratelimit","version":"v1","params":{"limits":[{"requests":2,"duration":"1h"}]}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I wait until the current "1h" rate limit window has at least 120 seconds left
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/limited"
    Then the response status code should be 200

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/limited"
    Then the response status code should be 200

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/limited"
    Then the response status code should be 429

    When I restart the "gateway-runtime" service
    And I clear all headers
    And I authenticate using basic auth as "admin"
    And I wait for the gateway controller health endpoint
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/limited" until status 200
    Then the response header "X-RateLimit-Limit" should be "2"
    And the response header "X-RateLimit-Remaining" should be "1"

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/limited"
    Then the response status code should be 200
    And the response header "X-RateLimit-Remaining" should be "0"

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/limited"
    Then the response status code should be 429

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  # The runtime keeps its limiter while the controller restarts. A second API created after the
  # restart is served only once the restarted controller has sent the runtime its configuration,
  # which carries the first API too, so the request after it shows that configuration kept the
  # spent count. Restarting the runtime afterwards makes it load the configuration from the
  # restarted controller, which shows the controller kept the policy; the count starts again at
  # zero because it lives in the runtime's memory.
  Scenario: Restart the gateway while the policy is configured (gateway controller, then gateway runtime)
    Given I generate a unique value from "brl-restart-ctrl" and store it as "apiName"
    And I generate a unique API version from "brl-restart-ctrl" and store it as "apiVersion"
    And I generate a unique API context from "/brl-restart-ctrl" and store it as "apiContext"
    And I generate a unique value from "brl-restart-ctrl-sync" and store it as "syncName"
    And I generate a unique API version from "brl-restart-ctrl-sync" and store it as "syncVersion"
    And I generate a unique API context from "/brl-restart-ctrl-sync" and store it as "syncContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000 |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"GET","path":"/limited","policies":[{"name":"basic-ratelimit","version":"v1","params":{"limits":[{"requests":2,"duration":"1h"}]}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I wait until the current "1h" rate limit window has at least 120 seconds left
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/limited"
    Then the response status code should be 200

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/limited"
    Then the response status code should be 200

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/limited"
    Then the response status code should be 429

    When I restart the "gateway-controller" service
    And I clear all headers
    And I authenticate using basic auth as "admin"
    And I wait for the gateway controller health endpoint
    And I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:syncName} |
      | spec.displayName       | ${CTX:syncName} |
      | spec.version           | ${CTX:syncVersion} |
      | spec.context           | ${CTX:syncContext}/$version |
      | spec.upstream.main.url | http://testbench:3000 |
      | spec.operations        | [{"method":"GET","path":"/health"}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:syncContext}/${CTX:syncVersion}/health" until status 200

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/limited"
    Then the response status code should be 429
    And the response header "X-RateLimit-Limit" should be "2"

    When I restart the "gateway-runtime" service
    And I clear all headers
    And I authenticate using basic auth as "admin"
    And I wait for the gateway controller health endpoint
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/limited" until status 200
    Then the response header "X-RateLimit-Limit" should be "2"
    And the response header "X-RateLimit-Remaining" should be "1"

    When I delete the API "${CTX:syncName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:syncContext}/${CTX:syncVersion}/health" until status 404

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404
