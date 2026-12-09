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

@basic-ratelimit
Feature: Basic rate limiting policy
  As an API developer
  I want a simple rate limiting policy
  So that I can protect my APIs without complex configuration

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"

  Scenario: Enforce basic rate limit on an operation
    Given I generate a unique value from "brl-basic" and store it as "apiName"
    And I generate a unique API version from "brl-basic" and store it as "apiVersion"
    And I generate a unique API context from "/brl-basic" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}        |
      | name                   | ${CTX:apiName}                   |
      | spec.displayName       | ${CTX:apiName}                   |
      | spec.version           | ${CTX:apiVersion}                |
      | spec.context           | ${CTX:apiContext}/$version       |
      | spec.upstream.main.url | http://testbench:3000            |
      | spec.operations        | [{"method":"GET","path":"/get"},{"method":"GET","path":"/limited","policies":[{"name":"basic-ratelimit","version":"v1","params":{"limits":[{"requests":5,"duration":"1h"}]}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get" until status 200

    When I send 5 "GET" requests to "${CTX:apiContext}/${CTX:apiVersion}/limited"
    Then the response status code should be 200

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/limited"
    Then the response status code should be 429
    And the response body should contain "Rate limit exceeded"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get" until status 404

  Scenario: Rate limit headers are returned on a successful response
    Given I generate a unique value from "brl-headers" and store it as "apiName"
    And I generate a unique API version from "brl-headers" and store it as "apiVersion"
    And I generate a unique API context from "/brl-headers" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}        |
      | name                   | ${CTX:apiName}                   |
      | spec.displayName       | ${CTX:apiName}                   |
      | spec.version           | ${CTX:apiVersion}                |
      | spec.context           | ${CTX:apiContext}/$version       |
      | spec.upstream.main.url | http://testbench:3000            |
      | spec.operations        | [{"method":"GET","path":"/get"},{"method":"GET","path":"/check","policies":[{"name":"basic-ratelimit","version":"v1","params":{"limits":[{"requests":100,"duration":"1h"}]}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get" until status 200

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/check"
    Then the response status code should be 200
    And the response header "X-RateLimit-Limit" should be "100"
    And the response header "X-RateLimit-Remaining" should exist
    And the response header "X-RateLimit-Reset" should exist

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get" until status 404

  Scenario: Multiple limits enforce the most restrictive one
    Given I generate a unique value from "brl-multi-limit" and store it as "apiName"
    And I generate a unique API version from "brl-multi-limit" and store it as "apiVersion"
    And I generate a unique API context from "/brl-multi-limit" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}        |
      | name                   | ${CTX:apiName}                   |
      | spec.displayName       | ${CTX:apiName}                   |
      | spec.version           | ${CTX:apiVersion}                |
      | spec.context           | ${CTX:apiContext}/$version       |
      | spec.upstream.main.url | http://testbench:3000            |
      | spec.operations        | [{"method":"GET","path":"/get"},{"method":"GET","path":"/resource","policies":[{"name":"basic-ratelimit","version":"v1","params":{"limits":[{"requests":10,"duration":"1h"},{"requests":5,"duration":"24h"}]}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get" until status 200

    When I send 5 "GET" requests to "${CTX:apiContext}/${CTX:apiVersion}/resource"
    Then the response status code should be 200

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/resource"
    Then the response status code should be 429
    And the response body should contain "Rate limit exceeded"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get" until status 404

  Scenario: Each route enforces its own quota
    Given I generate a unique value from "brl-per-route" and store it as "apiName"
    And I generate a unique API version from "brl-per-route" and store it as "apiVersion"
    And I generate a unique API context from "/brl-per-route" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}        |
      | name                   | ${CTX:apiName}                   |
      | spec.displayName       | ${CTX:apiName}                   |
      | spec.version           | ${CTX:apiVersion}                |
      | spec.context           | ${CTX:apiContext}/$version       |
      | spec.upstream.main.url | http://testbench:3000            |
      | spec.operations        | [{"method":"GET","path":"/get"},{"method":"GET","path":"/route1","policies":[{"name":"basic-ratelimit","version":"v1","params":{"limits":[{"requests":3,"duration":"1h"}]}}]},{"method":"GET","path":"/route2","policies":[{"name":"basic-ratelimit","version":"v1","params":{"limits":[{"requests":3,"duration":"1h"}]}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get" until status 200

    When I send 3 "GET" requests to "${CTX:apiContext}/${CTX:apiVersion}/route1"
    Then the response status code should be 200

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/route1"
    Then the response status code should be 429

    When I send 3 "GET" requests to "${CTX:apiContext}/${CTX:apiVersion}/route2"
    Then the response status code should be 200

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/route2"
    Then the response status code should be 429

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get" until status 404

  Scenario: A 429 response includes a Retry-After header
    Given I generate a unique value from "brl-retry-after" and store it as "apiName"
    And I generate a unique API version from "brl-retry-after" and store it as "apiVersion"
    And I generate a unique API context from "/brl-retry-after" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}        |
      | name                   | ${CTX:apiName}                   |
      | spec.displayName       | ${CTX:apiName}                   |
      | spec.version           | ${CTX:apiVersion}                |
      | spec.context           | ${CTX:apiContext}/$version       |
      | spec.upstream.main.url | http://testbench:3000            |
      | spec.operations        | [{"method":"GET","path":"/get"},{"method":"GET","path":"/resource","policies":[{"name":"basic-ratelimit","version":"v1","params":{"limits":[{"requests":3,"duration":"1h"}]}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get" until status 200

    When I send 3 "GET" requests to "${CTX:apiContext}/${CTX:apiVersion}/resource"
    Then the response status code should be 200

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/resource"
    Then the response status code should be 429
    And the response header "Retry-After" should exist

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get" until status 404

  Scenario: A route without its own policy is not throttled when no API-level policy exists
    Given I generate a unique value from "brl-route-isolation" and store it as "apiName"
    And I generate a unique API version from "brl-route-isolation" and store it as "apiVersion"
    And I generate a unique API context from "/brl-route-isolation" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}        |
      | name                   | ${CTX:apiName}                   |
      | spec.displayName       | ${CTX:apiName}                   |
      | spec.version           | ${CTX:apiVersion}                |
      | spec.context           | ${CTX:apiContext}/$version       |
      | spec.upstream.main.url | http://testbench:3000            |
      | spec.operations        | [{"method":"GET","path":"/get"},{"method":"GET","path":"/limited","policies":[{"name":"basic-ratelimit","version":"v1","params":{"limits":[{"requests":3,"duration":"1h"}]}}]},{"method":"GET","path":"/open"}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get" until status 200

    When I send 3 "GET" requests to "${CTX:apiContext}/${CTX:apiVersion}/limited"
    Then the response status code should be 200

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/limited"
    Then the response status code should be 429

    When I send 5 "GET" requests to "${CTX:apiContext}/${CTX:apiVersion}/open"
    Then the response status code should be 200
    And the response header "X-RateLimit-Limit" should not exist

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get" until status 404

  Scenario: An API-level policy scopes a shared bucket across sibling operations
    Given I generate a unique value from "brl-scope" and store it as "apiName"
    And I generate a unique API version from "brl-scope" and store it as "apiVersion"
    And I generate a unique API context from "/brl-scope" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}        |
      | name                   | ${CTX:apiName}                   |
      | spec.displayName       | ${CTX:apiName}                   |
      | spec.version           | ${CTX:apiVersion}                |
      | spec.context           | ${CTX:apiContext}/$version       |
      | spec.upstream.main.url | http://testbench:3000            |
      | spec.policies          | [{"name":"basic-ratelimit","version":"v1","params":{"limits":[{"requests":6,"duration":"1h"}]}}] |
      | spec.operations        | [{"method":"GET","path":"/health","policies":[{"name":"basic-ratelimit","version":"v1","params":{"limits":[{"requests":100,"duration":"1h"}]}}]},{"method":"GET","path":"/resource-a"},{"method":"GET","path":"/resource-b","policies":[{"name":"basic-ratelimit","version":"v1","params":{"limits":[{"requests":3,"duration":"1h"}]}}]},{"method":"GET","path":"/resource-c"}] |
    Then the resource creation response should indicate successful deployment
    # Polls taken before the API-level policy is live cost nothing. The poll stops at the first
    # request the API-level bucket counts, so it uses exactly one slot.
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/resource-c" until header "X-RateLimit-Limit" is "6"

    When I send 3 "GET" requests to "${CTX:apiContext}/${CTX:apiVersion}/resource-b"
    Then the response status code should be 200

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/resource-b"
    Then the response status code should be 429

    # The readiness poll and resource-b's four requests, including the rejected one, have used
    # 5 of the API-level bucket's 6. Every request to an operation under this API counts toward
    # it, whether or not that operation also has its own route-level policy.
    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/resource-a"
    Then the response status code should be 200
    And the response header "X-RateLimit-Limit" should be "6"
    And the response header "X-RateLimit-Remaining" should be "0"

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/resource-a"
    Then the response status code should be 429

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/resource-c"
    Then the response status code should be 429

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/resource-b"
    Then the response status code should be 429

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  Scenario: An API-level quota is shared across operations without route-level policies
    Given I generate a unique value from "brl-api-shared" and store it as "apiName"
    And I generate a unique API version from "brl-api-shared" and store it as "apiVersion"
    And I generate a unique API context from "/brl-api-shared" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}        |
      | name                   | ${CTX:apiName}                   |
      | spec.displayName       | ${CTX:apiName}                   |
      | spec.version           | ${CTX:apiVersion}                |
      | spec.context           | ${CTX:apiContext}/$version       |
      | spec.upstream.main.url | http://testbench:3000            |
      | spec.policies          | [{"name":"basic-ratelimit","version":"v1","params":{"limits":[{"requests":20,"duration":"1h"}]}}] |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"GET","path":"/route-a"},{"method":"GET","path":"/route-b"}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I send 6 "GET" requests to "${CTX:apiContext}/${CTX:apiVersion}/route-a"
    Then the response status code should be 200

    When I send 6 "GET" requests to "${CTX:apiContext}/${CTX:apiVersion}/route-b"
    Then the response status code should be 200

    When I send 12 "GET" requests to "${CTX:apiContext}/${CTX:apiVersion}/route-a"
    Then the response status code should be 429
    And the response body should contain "Rate limit exceeded"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  Scenario: A lower API-level limit still blocks a route with a higher route-level limit
    Given I generate a unique value from "brl-additive" and store it as "apiName"
    And I generate a unique API version from "brl-additive" and store it as "apiVersion"
    And I generate a unique API context from "/brl-additive" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}        |
      | name                   | ${CTX:apiName}                   |
      | spec.displayName       | ${CTX:apiName}                   |
      | spec.version           | ${CTX:apiVersion}                |
      | spec.context           | ${CTX:apiContext}/$version       |
      | spec.upstream.main.url | http://testbench:3000            |
      | spec.policies          | [{"name":"basic-ratelimit","version":"v1","params":{"limits":[{"requests":10,"duration":"1h"}]}}] |
      | spec.operations        | [{"method":"GET","path":"/health","policies":[{"name":"basic-ratelimit","version":"v1","params":{"limits":[{"requests":100,"duration":"1h"}]}}]},{"method":"GET","path":"/resource-b","policies":[{"name":"basic-ratelimit","version":"v1","params":{"limits":[{"requests":100,"duration":"1h"}]}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I send 8 "GET" requests to "${CTX:apiContext}/${CTX:apiVersion}/resource-b"
    Then the response status code should be 200

    When I send 3 "GET" requests to "${CTX:apiContext}/${CTX:apiVersion}/resource-b"
    Then the response status code should be 429
    And the response header "X-RateLimit-Limit" should be "10"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  Scenario: Mixed attachment returns the scope-correct limit header on a 429
    Given I generate a unique value from "brl-mixed-headers" and store it as "apiName"
    And I generate a unique API version from "brl-mixed-headers" and store it as "apiVersion"
    And I generate a unique API context from "/brl-mixed-headers" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}        |
      | name                   | ${CTX:apiName}                   |
      | spec.displayName       | ${CTX:apiName}                   |
      | spec.version           | ${CTX:apiVersion}                |
      | spec.context           | ${CTX:apiContext}/$version       |
      | spec.upstream.main.url | http://testbench:3000            |
      | spec.policies          | [{"name":"basic-ratelimit","version":"v1","params":{"limits":[{"requests":50,"duration":"1h"}]}}] |
      | spec.operations        | [{"method":"GET","path":"/health","policies":[{"name":"basic-ratelimit","version":"v1","params":{"limits":[{"requests":100,"duration":"1h"}]}}]},{"method":"GET","path":"/resource-a"},{"method":"GET","path":"/resource-b","policies":[{"name":"basic-ratelimit","version":"v1","params":{"limits":[{"requests":3,"duration":"1h"}]}}]}] |
    Then the resource creation response should indicate successful deployment
    # Every route also counts against the API-level quota, and the readiness poll below spends an
    # unknown number of requests from it. The quota is large enough for any number of polls, and the
    # API-level 429 is reached by sending more requests than it can hold.
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I send 3 "GET" requests to "${CTX:apiContext}/${CTX:apiVersion}/resource-b"
    Then the response status code should be 200

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/resource-b"
    Then the response status code should be 429
    And the response header "X-RateLimit-Limit" should be "3"

    When I send 60 "GET" requests to "${CTX:apiContext}/${CTX:apiVersion}/resource-a"
    Then the response status code should be 429
    And the response header "X-RateLimit-Limit" should be "50"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  Scenario: Updating an API adds then removes a route-level policy for the same route
    Given I generate a unique value from "brl-update-route" and store it as "apiName"
    And I generate a unique API version from "brl-update-route" and store it as "apiVersion"
    And I generate a unique API context from "/brl-update-route" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}        |
      | name                   | ${CTX:apiName}                   |
      | spec.displayName       | ${CTX:apiName}                   |
      | spec.version           | ${CTX:apiVersion}                |
      | spec.context           | ${CTX:apiContext}/$version       |
      | spec.upstream.main.url | http://testbench:3000            |
      | spec.policies          | [{"name":"basic-ratelimit","version":"v1","params":{"limits":[{"requests":50,"duration":"1h"}]}}] |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"GET","path":"/resource"}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I send 5 "GET" requests to "${CTX:apiContext}/${CTX:apiVersion}/resource"
    Then the response status code should be 200

    When I update API "${CTX:apiName}" from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}        |
      | name                   | ${CTX:apiName}                   |
      | spec.displayName       | ${CTX:apiName}                   |
      | spec.version           | ${CTX:apiVersion}                |
      | spec.context           | ${CTX:apiContext}/$version       |
      | spec.upstream.main.url | http://testbench:3000            |
      | spec.policies          | [{"name":"basic-ratelimit","version":"v1","params":{"limits":[{"requests":50,"duration":"1h"}]}}] |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"GET","path":"/resource","policies":[{"name":"basic-ratelimit","version":"v1","params":{"limits":[{"requests":2,"duration":"1h"}]}}]}] |
    Then the resource creation response should indicate successful deployment
    # The confirmation poll above is itself a request against the new 2-request bucket, so the
    # bucket is already exhausted by the time the poll condition is satisfied.
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/resource" until header "X-RateLimit-Limit" is "2"

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/resource"
    Then the response status code should be 429

    When I update API "${CTX:apiName}" from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}        |
      | name                   | ${CTX:apiName}                   |
      | spec.displayName       | ${CTX:apiName}                   |
      | spec.version           | ${CTX:apiVersion}                |
      | spec.context           | ${CTX:apiContext}/$version       |
      | spec.upstream.main.url | http://testbench:3000            |
      | spec.policies          | [{"name":"basic-ratelimit","version":"v1","params":{"limits":[{"requests":50,"duration":"1h"}]}}] |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"GET","path":"/resource"}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/resource" until header "X-RateLimit-Limit" is "50"

    When I send 3 "GET" requests to "${CTX:apiContext}/${CTX:apiVersion}/resource"
    Then the response status code should be 200

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  Scenario: An API-level quota is consumed across routes when one route also has a route-level policy
    Given I generate a unique value from "brl-reading-list" and store it as "apiName"
    And I generate a unique API version from "brl-reading-list" and store it as "apiVersion"
    And I generate a unique API context from "/brl-reading-list" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}        |
      | name                   | ${CTX:apiName}                   |
      | spec.displayName       | ${CTX:apiName}                   |
      | spec.version           | ${CTX:apiVersion}                |
      | spec.context           | ${CTX:apiContext}/$version       |
      | spec.upstream.main.url | http://testbench:3000            |
      | spec.policies          | [{"name":"basic-ratelimit","version":"v1","params":{"limits":[{"requests":15,"duration":"24h"}]}}] |
      | spec.operations        | [{"method":"GET","path":"/health","policies":[{"name":"basic-ratelimit","version":"v1","params":{"limits":[{"requests":100,"duration":"24h"}]}}]},{"method":"GET","path":"/books","policies":[{"name":"basic-ratelimit","version":"v1","params":{"limits":[{"requests":3,"duration":"24h"}]}}]},{"method":"GET","path":"/authors"},{"method":"GET","path":"/categories"}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I send 3 "GET" requests to "${CTX:apiContext}/${CTX:apiVersion}/books"
    Then the response status code should be 200

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/books"
    Then the response status code should be 429
    And the response header "X-RateLimit-Limit" should be "3"
    And the response header "X-RateLimit-Remaining" should be "0"

    When I send 8 "GET" requests to "${CTX:apiContext}/${CTX:apiVersion}/authors"
    Then the response status code should be 200

    When I send 8 "GET" requests to "${CTX:apiContext}/${CTX:apiVersion}/categories"
    Then the response status code should be 429
    And the response header "X-RateLimit-Limit" should be "15"
    And the response header "X-RateLimit-Remaining" should be "0"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/authors" until status 404

  Scenario: Route-level traffic on one operation also consumes the API-level bucket used by a sibling operation
    Given I generate a unique value from "brl-books-siblings" and store it as "apiName"
    And I generate a unique API version from "brl-books-siblings" and store it as "apiVersion"
    And I generate a unique API context from "/brl-books-siblings" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}        |
      | name                   | ${CTX:apiName}                   |
      | spec.displayName       | ${CTX:apiName}                   |
      | spec.version           | ${CTX:apiVersion}                |
      | spec.context           | ${CTX:apiContext}/$version       |
      | spec.upstream.main.url | http://testbench:3000            |
      | spec.policies          | [{"name":"basic-ratelimit","version":"v1","params":{"limits":[{"requests":15,"duration":"24h"}]}}] |
      | spec.operations        | [{"method":"GET","path":"/books","policies":[{"name":"basic-ratelimit","version":"v1","params":{"limits":[{"requests":50,"duration":"24h"}]}}]},{"method":"POST","path":"/books"},{"method":"GET","path":"/books/{id}"},{"method":"PUT","path":"/books/{id}"},{"method":"DELETE","path":"/books/{id}"}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/books" until status 200

    When I send 13 "GET" requests to "${CTX:apiContext}/${CTX:apiVersion}/books"
    Then the response status code should be 200

    When I send 2 "GET" requests to "${CTX:apiContext}/${CTX:apiVersion}/books/1d4c9647-5e62-4f1d-9c30-e1f25c6d0e73"
    Then the response status code should be 429
    And the response header "X-RateLimit-Limit" should be "15"
    And the response header "X-RateLimit-Remaining" should be "0"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/books" until status 404

  # The response must match the expected error response recorded from the policy before a
  # change (resources/expected-error-responses), so a change a client could observe fails.
  Scenario: basic-ratelimit rejects a request over the limit
    Given I generate a unique value from "compat-brl" and store it as "apiName"
    And I generate a unique API version from "compat-brl" and store it as "apiVersion"
    And I generate a unique API context from "/compat-brl" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}        |
      | name                   | ${CTX:apiName}                   |
      | spec.displayName       | ${CTX:apiName}                   |
      | spec.version           | ${CTX:apiVersion}                |
      | spec.context           | ${CTX:apiContext}/$version       |
      | spec.upstream.main.url | http://testbench:3000            |
      | spec.operations        | [{"method":"GET","path":"/get"},{"method":"GET","path":"/limited","policies":[{"name":"basic-ratelimit","version":"v1","params":{"limits":[{"requests":1,"duration":"1h"}]}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get" until status 200

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/limited"
    Then the response status code should be 200
    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/limited"
    Then the response status code should be 429
    And the response should match the expected error response "basic-ratelimit-exceeded"

  Scenario: basic-ratelimit rejects a JSON-RPC call over the limit
    Given the gateway version satisfies ">1.2.0"
    And I generate a unique value from "compat-agent-brl" and store it as "apiName"
    And I generate a unique API context from "/compat-agent-brl" and store it as "apiContext"
    When I create Agent from "resources/templates/agent.yaml" with values:
      | apiVersion                         | ${CTX:gatewaySpecVersion} |
      | name                               | ${CTX:apiName} |
      | displayName                        | ${CTX:apiName} |
      | context                            | ${CTX:apiContext} |
      | upstreamUrl                        | http://testbench:3000 |
      | transports                         | [{"protocolBinding":"JSONRPC","pathPrefix":"/"},{"protocolBinding":"HTTP+JSON","pathPrefix":"/v1"}] |
      | spec.a2a.operationConfigs.policies | [{"name":"basic-ratelimit","version":"v1","params":{"limits":[{"requests":1,"duration":"1h"}]}}] |
      | spec.a2a.agentCard                 | {"public":{"mode":"passthrough"}} |
    Then the resource creation response should indicate successful deployment

    When I clear all headers
    And I set header "Content-Type" to "application/json"
    # Absent, A2A-Version reads as protocol 0.3, which a 1.0 route refuses before any policy runs.
    And I set header "A2A-Version" to "1.0"
    And I send a "POST" request to "${CTX:apiContext}/" until status 429 with body:
      """
      {"jsonrpc":"2.0","id":1,"method":"SendMessage","params":{"message":{"messageId":"m-1","role":"ROLE_USER","parts":[{"text":"this request has far too many words"}]}}}
      """
    Then the response status code should be 429
    And the response should match the expected error response "agent-basic-ratelimit-exceeded-jsonrpc"
