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
Feature: Basic rate limiting policy attachment, API lifecycle and concurrency
  As an API developer
  I want the rate limit to apply where I attach it, to follow my API's changes and to hold under load
  So that each operation is limited as configured, before and after an update and during a burst

  # Attachment at API and operation level, rate limiting next to other policies in a chain,
  # updating or removing the policy on a deployed API, and concurrent bursts at and after the
  # quota. The backend answers every request with 200 and never with 429, so a 429 always comes
  # from the gateway. The concurrency scenarios use the fault-injection service as the upstream,
  # with a script that has no steps: it passes every call on to the backend and counts it, since
  # the backend keeps no count of its own. Storing the script again after the readiness poll sets
  # the count back to zero. The concurrent step sends its requests 20 at a time and checks how
  # many returned each status.

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"

  # The two operations have different limits, 2 and 4, so a swapped or shared limit shows in the
  # headers. route2 is used only after route1 is exhausted.
  Scenario: Configure different rate limits for different operations
    Given I generate a unique value from "brl-per-route" and store it as "apiName"
    And I generate a unique API version from "brl-per-route" and store it as "apiVersion"
    And I generate a unique API context from "/brl-per-route" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000 |
      | spec.operations        | [{"method":"GET","path":"/get"},{"method":"GET","path":"/route1","policies":[{"name":"basic-ratelimit","version":"v1","params":{"limits":[{"requests":2,"duration":"1h"}]}}]},{"method":"GET","path":"/route2","policies":[{"name":"basic-ratelimit","version":"v1","params":{"limits":[{"requests":4,"duration":"1h"}]}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get" until status 200

    When I wait until the current "1h" rate limit window has at least 60 seconds left
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/route1"
    Then the response status code should be 200

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/route1"
    Then the response status code should be 200
    And the response header "X-RateLimit-Remaining" should be "0"

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/route1"
    Then the response status code should be 429
    And the response header "X-RateLimit-Limit" should be "2"

    When I send 3 "GET" requests to "${CTX:apiContext}/${CTX:apiVersion}/route2"
    Then the response status code should be 200
    And the response header "X-RateLimit-Limit" should be "4"
    And the response header "X-RateLimit-Remaining" should be "1"

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/route2"
    Then the response status code should be 200
    And the response header "X-RateLimit-Remaining" should be "0"

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/route2"
    Then the response status code should be 429
    And the response header "X-RateLimit-Limit" should be "4"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get" until status 404

  # /open is checked after /limited is exhausted, three times: a sibling counted against /limited's
  # bucket would be rejected, and a route the policy handles would carry X-RateLimit-Limit.
  Scenario: Apply Basic Rate Limit only to a selected operation
    Given I generate a unique value from "brl-route-isolation" and store it as "apiName"
    And I generate a unique API version from "brl-route-isolation" and store it as "apiVersion"
    And I generate a unique API context from "/brl-route-isolation" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000 |
      | spec.operations        | [{"method":"GET","path":"/get"},{"method":"GET","path":"/limited","policies":[{"name":"basic-ratelimit","version":"v1","params":{"limits":[{"requests":2,"duration":"1h"}]}}]},{"method":"GET","path":"/open"}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get" until status 200

    When I wait until the current "1h" rate limit window has at least 60 seconds left
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/limited"
    Then the response status code should be 200
    And the response header "X-RateLimit-Limit" should be "2"

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/limited"
    Then the response status code should be 200

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/limited"
    Then the response status code should be 429

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/open"
    Then the response status code should be 200
    And the response header "X-RateLimit-Limit" should not exist

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/open"
    Then the response status code should be 200
    And the response header "X-RateLimit-Limit" should not exist

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/open"
    Then the response status code should be 200
    And the response header "X-RateLimit-Limit" should not exist

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get" until status 404

  # The API-level limit is 6, resource-b's own limit is 3, and /health has a limit of 100 so that it
  # is not the one that rejects. The readiness poll stops at the first response the API-level
  # bucket counts, so it uses exactly one of its slots. resource-b's four requests, the rejected one
  # included, also count against the API-level bucket, since the API-level policy runs first. The
  # 200 responses carry the API-level headers, so only the 429 shows resource-b's own limit.
  Scenario: Configure an operation-level limit where an API-level limit also exists
    Given I generate a unique value from "brl-scope" and store it as "apiName"
    And I generate a unique API version from "brl-scope" and store it as "apiVersion"
    And I generate a unique API context from "/brl-scope" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000 |
      | spec.policies          | [{"name":"basic-ratelimit","version":"v1","params":{"limits":[{"requests":6,"duration":"1h"}]}}] |
      | spec.operations        | [{"method":"GET","path":"/health","policies":[{"name":"basic-ratelimit","version":"v1","params":{"limits":[{"requests":100,"duration":"1h"}]}}]},{"method":"GET","path":"/resource-a"},{"method":"GET","path":"/resource-b","policies":[{"name":"basic-ratelimit","version":"v1","params":{"limits":[{"requests":3,"duration":"1h"}]}}]},{"method":"GET","path":"/resource-c"}] |
    Then the resource creation response should indicate successful deployment
    When I wait until the current "1h" rate limit window has at least 60 seconds left
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/resource-c" until header "X-RateLimit-Limit" is "6"

    When I send 3 "GET" requests to "${CTX:apiContext}/${CTX:apiVersion}/resource-b"
    Then the response status code should be 200

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/resource-b"
    Then the response status code should be 429
    And the response header "X-RateLimit-Limit" should be "3"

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

  # The readiness poll stops at the first response the policy counted, which is the first of the
  # API's five requests. The requests then alternate between three operations, two of them GET and
  # one POST, and the remaining count goes down across all of them.
  Scenario: Apply Basic Rate Limit at API level and invoke different operations
    Given I generate a unique value from "brl-api-shared" and store it as "apiName"
    And I generate a unique API version from "brl-api-shared" and store it as "apiVersion"
    And I generate a unique API context from "/brl-api-shared" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000 |
      | spec.policies          | [{"name":"basic-ratelimit","version":"v1","params":{"limits":[{"requests":5,"duration":"1h"}]}}] |
      | spec.operations        | [{"method":"GET","path":"/route-a"},{"method":"POST","path":"/route-b"},{"method":"GET","path":"/route-c"}] |
    Then the resource creation response should indicate successful deployment

    When I wait until the current "1h" rate limit window has at least 60 seconds left
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/route-a" until header "X-RateLimit-Limit" is "5"
    Then the response status code should be 200
    And the response header "X-RateLimit-Remaining" should be "4"

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/route-b"
    Then the response status code should be 200
    And the response header "X-RateLimit-Remaining" should be "3"

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/route-a"
    Then the response status code should be 200
    And the response header "X-RateLimit-Remaining" should be "2"

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/route-b"
    Then the response status code should be 200
    And the response header "X-RateLimit-Remaining" should be "1"

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/route-c"
    Then the response status code should be 200
    And the response header "X-RateLimit-Remaining" should be "0"

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/route-a"
    Then the response status code should be 429
    And the response body should contain "Rate limit exceeded"

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/route-b"
    Then the response status code should be 429
    And the response body should contain "Rate limit exceeded"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/route-a" until status 404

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

  # basic-auth accepts brl-user:brl-secret (YnJsLXVzZXI6YnJsLXNlY3JldA==). /auth-first runs basic-auth
  # before the rate limit and /limit-first runs them the other way round, each with a limit of 2.
  # Requests without credentials are sent after all headers are cleared, so they carry no
  # Authorization header at all. On /auth-first the rejected requests never reach the rate limit;
  # on /limit-first every request counts, so the third one is rejected by the rate limit.
  Scenario: Combine Basic Rate Limit with authentication
    Given I generate a unique value from "brl-auth" and store it as "apiName"
    And I generate a unique API version from "brl-auth" and store it as "apiVersion"
    And I generate a unique API context from "/brl-auth" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000 |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"GET","path":"/auth-first","policies":[{"name":"basic-auth","version":"v1","params":{"username":"brl-user","password":"brl-secret"}},{"name":"basic-ratelimit","version":"v1","params":{"limits":[{"requests":2,"duration":"1h"}]}}]},{"method":"GET","path":"/limit-first","policies":[{"name":"basic-ratelimit","version":"v1","params":{"limits":[{"requests":2,"duration":"1h"}]}},{"name":"basic-auth","version":"v1","params":{"username":"brl-user","password":"brl-secret"}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I wait until the current "1h" rate limit window has at least 60 seconds left
    And I clear all headers
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/auth-first"
    Then the response status code should be 401

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/auth-first"
    Then the response status code should be 401

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/auth-first"
    Then the response status code should be 401

    When I set header "Authorization" to "Basic YnJsLXVzZXI6YnJsLXNlY3JldA=="
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/auth-first"
    Then the response status code should be 200
    And the response header "X-RateLimit-Remaining" should be "1"

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/auth-first"
    Then the response status code should be 200
    And the response header "X-RateLimit-Remaining" should be "0"

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/auth-first"
    Then the response status code should be 429

    When I clear all headers
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/limit-first"
    Then the response status code should be 401

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/limit-first"
    Then the response status code should be 401

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/limit-first"
    Then the response status code should be 429

    When I set header "Authorization" to "Basic YnJsLXVzZXI6YnJsLXNlY3JldA=="
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/limit-first"
    Then the response status code should be 429

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  # The chain is the rate limit (2 requests), content-length-guardrail (jsonPath "" measures the
  # whole body, 1 to 20 bytes) and set-headers (adds X-Brl-Added: brl-added to the request). The
  # rate limit reads only the request headers and the guardrail the body, so the gateway runs the
  # rate limit first and it counts the long body before the guardrail rejects it. The backend
  # echoes the request headers.
  Scenario: Combine Basic Rate Limit with other policies such as guardrails or transformations
    Given I generate a unique value from "brl-chain" and store it as "apiName"
    And I generate a unique API version from "brl-chain" and store it as "apiVersion"
    And I generate a unique API context from "/brl-chain" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000 |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"POST","path":"/guarded","policies":[{"name":"basic-ratelimit","version":"v1","params":{"limits":[{"requests":2,"duration":"1h"}]}},{"name":"content-length-guardrail","version":"v1","params":{"request":{"min":1,"max":20,"jsonPath":""}}},{"name":"set-headers","version":"v1","params":{"request":{"headers":[{"name":"X-Brl-Added","value":"brl-added"}]}}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I wait until the current "1h" rate limit window has at least 60 seconds left
    And I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/guarded" with body:
      """
      {"note":"this body is longer than twenty bytes"}
      """
    Then the response status code should be 422
    And the JSON response field "type" should be "CONTENT_LENGTH_GUARDRAIL"
    And the JSON response field "message.actionReason" should be "Violation of applied content length constraints detected."

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/guarded" with body:
      """
      {"n":1}
      """
    Then the response status code should be 200
    And the response header "X-RateLimit-Remaining" should be "0"
    And the response should contain echoed header "X-Brl-Added" with value "brl-added"

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/guarded" with body:
      """
      {"n":2}
      """
    Then the response status code should be 429
    And the response body should contain "Rate limit exceeded"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  # A changed limit builds a new limiter that starts counting from zero. Each update is observed
  # on the data plane: the first poll stops at the first response with the new limit, which the new
  # limiter counts. The second update keeps 3 requests, so the exhausted 1 h limiter answers 429
  # until the 24 h one replaces it; its first 200 names the new window length.
  Scenario: Update the rate-limit count or duration on an already deployed API
    Given I generate a unique value from "brl-update-limit" and store it as "apiName"
    And I generate a unique API version from "brl-update-limit" and store it as "apiVersion"
    And I generate a unique API context from "/brl-update-limit" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000 |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"GET","path":"/limited","policies":[{"name":"basic-ratelimit","version":"v1","params":{"limits":[{"requests":1,"duration":"1h"}]}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I wait until the current "1h" rate limit window has at least 60 seconds left
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/limited"
    Then the response status code should be 200

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/limited"
    Then the response status code should be 429

    When I update API "${CTX:apiName}" from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000 |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"GET","path":"/limited","policies":[{"name":"basic-ratelimit","version":"v1","params":{"limits":[{"requests":3,"duration":"1h"}]}}]}] |
    Then the response should be successful

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/limited" until header "X-RateLimit-Limit" is "3"
    Then the response status code should be 200
    And the response header "X-RateLimit-Remaining" should be "2"

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/limited"
    Then the response status code should be 200
    And the response header "X-RateLimit-Remaining" should be "1"

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/limited"
    Then the response status code should be 200
    And the response header "X-RateLimit-Remaining" should be "0"

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/limited"
    Then the response status code should be 429
    And the response header "X-RateLimit-Limit" should be "3"

    When I update API "${CTX:apiName}" from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000 |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"GET","path":"/limited","policies":[{"name":"basic-ratelimit","version":"v1","params":{"limits":[{"requests":3,"duration":"24h"}]}}]}] |
    Then the response should be successful

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/limited" until status 200
    Then the response header "RateLimit-Policy" should match pattern "q=3;w=86400(,|$)"
    And the response header "X-RateLimit-Remaining" should be "2"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  # The limit is spent before the update. Once the update has reached the route, its requests are
  # neither rejected nor given rate limit headers.
  Scenario: Remove Basic Rate Limit from a deployed API
    Given I generate a unique value from "brl-remove" and store it as "apiName"
    And I generate a unique API version from "brl-remove" and store it as "apiVersion"
    And I generate a unique API context from "/brl-remove" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000 |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"GET","path":"/limited","policies":[{"name":"basic-ratelimit","version":"v1","params":{"limits":[{"requests":1,"duration":"1h"}]}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I wait until the current "1h" rate limit window has at least 60 seconds left
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/limited"
    Then the response status code should be 200
    And the response header "X-RateLimit-Limit" should be "1"

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/limited"
    Then the response status code should be 429

    When I update API "${CTX:apiName}" from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000 |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"GET","path":"/limited"}] |
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/limited" until status 200

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/limited"
    Then the response status code should be 200
    And the response header "X-RateLimit-Limit" should not exist

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/limited"
    Then the response status code should be 200
    And the response header "X-RateLimit-Limit" should not exist

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/limited"
    Then the response status code should be 200
    And the response header "X-RateLimit-Limit" should not exist

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  # 25 requests against a limit of 10: exactly 10 are admitted and reach the backend.
  Scenario: Send high-concurrency traffic exactly around the quota boundary
    Given I generate a unique value from "brl-concurrent" and store it as "apiName"
    And I generate a unique API version from "brl-concurrent" and store it as "apiVersion"
    And I generate a unique API context from "/brl-concurrent" and store it as "apiContext"
    And I resolve the "fault-injection" service URL at "/${CTX:apiName}" and store it as "faultUpstream"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | ${CTX:faultUpstream} |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"GET","path":"/resource","policies":[{"name":"basic-ratelimit","version":"v1","params":{"limits":[{"requests":10,"duration":"1h"}]}}]}] |
    Then the resource creation response should indicate successful deployment

    When I send a "PUT" request to the "fault-injection" service at "/test/scripts/${CTX:apiName}" with body:
      """
      {"forwardPort":3000,"steps":[]}
      """
    Then the response status code should be 200

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200
    When I wait until the current "1h" rate limit window has at least 60 seconds left
    And I send a "PUT" request to the "fault-injection" service at "/test/scripts/${CTX:apiName}" with body:
      """
      {"forwardPort":3000,"steps":[]}
      """
    Then the response status code should be 200

    When I send 25 concurrent "GET" requests to "${CTX:apiContext}/${CTX:apiVersion}/resource" and exactly 10 should return 200 while 15 should return 429

    When I send a "GET" request to the "fault-injection" service at "/test/scripts/${CTX:apiName}"
    Then the response status code should be 200
    And the JSON response field "received" should be 10

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/resource"
    Then the response status code should be 429

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  # After the quota of 2 is spent, 100 concurrent requests are all rejected and none reaches the
  # backend. The gateway then still answers another operation and keeps rejecting this one.
  Scenario: Send a sustained burst of abusive/high-volume traffic after the quota is exhausted
    Given I generate a unique value from "brl-burst" and store it as "apiName"
    And I generate a unique API version from "brl-burst" and store it as "apiVersion"
    And I generate a unique API context from "/brl-burst" and store it as "apiContext"
    And I resolve the "fault-injection" service URL at "/${CTX:apiName}" and store it as "faultUpstream"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | ${CTX:faultUpstream} |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"GET","path":"/limited","policies":[{"name":"basic-ratelimit","version":"v1","params":{"limits":[{"requests":2,"duration":"1h"}]}}]}] |
    Then the resource creation response should indicate successful deployment

    When I send a "PUT" request to the "fault-injection" service at "/test/scripts/${CTX:apiName}" with body:
      """
      {"forwardPort":3000,"steps":[]}
      """
    Then the response status code should be 200

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200
    When I wait until the current "1h" rate limit window has at least 60 seconds left
    And I send a "PUT" request to the "fault-injection" service at "/test/scripts/${CTX:apiName}" with body:
      """
      {"forwardPort":3000,"steps":[]}
      """
    Then the response status code should be 200

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/limited"
    Then the response status code should be 200

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/limited"
    Then the response status code should be 200

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/limited"
    Then the response status code should be 429

    When I send 100 concurrent "GET" requests to "${CTX:apiContext}/${CTX:apiVersion}/limited" and exactly 0 should return 200 while 100 should return 429

    When I send a "GET" request to the "fault-injection" service at "/test/scripts/${CTX:apiName}"
    Then the response status code should be 200
    And the JSON response field "received" should be 2

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health"
    Then the response status code should be 200

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/limited"
    Then the response status code should be 429

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404
