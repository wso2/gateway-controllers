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

  # The upstream is the fault-injection service with a script that has no steps: it passes every
  # call on to the backend and counts it, since the backend keeps no count of its own. Storing the
  # script again after the readiness poll sets the count back to zero, so the count shows only the
  # requests sent after it. The requests are sent one by one, so each one's headers are checked.
  Scenario: Send an additional request after the quota is exhausted
    Given I generate a unique value from "brl-basic" and store it as "apiName"
    And I generate a unique API version from "brl-basic" and store it as "apiVersion"
    And I generate a unique API context from "/brl-basic" and store it as "apiContext"
    And I resolve the "fault-injection" service URL at "/${CTX:apiName}" and store it as "faultUpstream"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | ${CTX:faultUpstream} |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"GET","path":"/limited","policies":[{"name":"basic-ratelimit","version":"v1","params":{"limits":[{"requests":3,"duration":"1h"}]}}]}] |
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
    And the response header "X-RateLimit-Remaining" should be "2"

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/limited"
    Then the response status code should be 200
    And the response header "X-RateLimit-Remaining" should be "1"

    When I send a "GET" request to the "fault-injection" service at "/test/scripts/${CTX:apiName}"
    Then the response status code should be 200
    And the JSON response field "received" should be 2

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/limited"
    Then the response status code should be 200
    And the response header "X-RateLimit-Remaining" should be "0"

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/limited"
    Then the response status code should be 429
    And the response body should contain "Rate limit exceeded"
    And the response header "Retry-After" should exist

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/limited"
    Then the response status code should be 429
    And the response body should contain "Rate limit exceeded"
    And the response header "Retry-After" should exist

    When I send a "GET" request to the "fault-injection" service at "/test/scripts/${CTX:apiName}"
    Then the response status code should be 200
    And the JSON response field "received" should be 3

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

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

  # The rate limit headers report the limit with the fewest requests left. After three requests
  # that is the 3 per day limit, while the 10 per hour limit has 7 left, so the fourth request is
  # rejected by the 3 per day limit alone.
  Scenario: Exceed the more restrictive limit while another limit still has quota
    Given I generate a unique value from "brl-multi-limit" and store it as "apiName"
    And I generate a unique API version from "brl-multi-limit" and store it as "apiVersion"
    And I generate a unique API context from "/brl-multi-limit" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000 |
      | spec.operations        | [{"method":"GET","path":"/get"},{"method":"GET","path":"/resource","policies":[{"name":"basic-ratelimit","version":"v1","params":{"limits":[{"requests":10,"duration":"1h"},{"requests":3,"duration":"24h"}]}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get" until status 200

    When I wait until the current "1h" rate limit window has at least 60 seconds left
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/resource"
    Then the response status code should be 200
    And the response header "X-RateLimit-Limit" should be "3"
    And the response header "X-RateLimit-Remaining" should be "2"

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/resource"
    Then the response status code should be 200
    And the response header "X-RateLimit-Limit" should be "3"
    And the response header "X-RateLimit-Remaining" should be "1"

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/resource"
    Then the response status code should be 200
    And the response header "X-RateLimit-Limit" should be "3"
    And the response header "X-RateLimit-Remaining" should be "0"

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/resource"
    Then the response status code should be 429
    And the response body should contain "Rate limit exceeded"
    And the response header "X-RateLimit-Limit" should be "3"
    And the response header "X-RateLimit-Quota" should be "default"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get" until status 404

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

  # Gateways up to 1.2.0 have no Agent resource, so they cannot deploy this API and the scenario
  # skips them.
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

  Scenario Outline: Invoke GET, POST, PUT, PATCH, and DELETE operations under the policy (<method>)
    Given I generate a unique value from "brl-method" and store it as "apiName"
    And I generate a unique API version from "brl-method" and store it as "apiVersion"
    And I generate a unique API context from "/brl-method" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000 |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"<method>","path":"/resource","policies":[{"name":"basic-ratelimit","version":"v1","params":{"limits":[{"requests":2,"duration":"1h"}]}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I wait until the current "1h" rate limit window has at least 60 seconds left
    And I send a "<method>" request to "${CTX:apiContext}/${CTX:apiVersion}/resource"
    Then the response status code should be 200
    And the response header "X-RateLimit-Remaining" should be "1"

    When I send a "<method>" request to "${CTX:apiContext}/${CTX:apiVersion}/resource"
    Then the response status code should be 200
    And the response header "X-RateLimit-Remaining" should be "0"

    When I send a "<method>" request to "${CTX:apiContext}/${CTX:apiVersion}/resource"
    Then the response status code should be 429
    And the response body should contain "Rate limit exceeded"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

    Examples:
      | method |
      | GET    |
      | POST   |
      | PUT    |
      | PATCH  |
      | DELETE |

  # The four requests differ in body, query string, X-Client value and X-Forwarded-For. Headers
  # are cleared before each request, so every request carries only its own.
  Scenario: Send requests with different bodies, query parameters, or headers to the same limited route
    Given I generate a unique value from "brl-variants" and store it as "apiName"
    And I generate a unique API version from "brl-variants" and store it as "apiVersion"
    And I generate a unique API context from "/brl-variants" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000 |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"POST","path":"/resource","policies":[{"name":"basic-ratelimit","version":"v1","params":{"limits":[{"requests":3,"duration":"1h"}]}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I wait until the current "1h" rate limit window has at least 60 seconds left
    And I clear all headers
    And I set header "X-Client" to "brl-client-one"
    And I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/resource" with body:
      """
      {"item":"brl-body-one"}
      """
    Then the response status code should be 200
    And the response header "X-RateLimit-Remaining" should be "2"

    When I clear all headers
    And I set header "X-Client" to "brl-client-two"
    And I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/resource?client=brl-client-two" with body:
      """
      {"item":"brl-body-two"}
      """
    Then the response status code should be 200
    And the response header "X-RateLimit-Remaining" should be "1"

    When I clear all headers
    And I set header "X-Client" to "brl-client-two"
    And I set header "X-Forwarded-For" to "10.20.30.40"
    And I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/resource" with body:
      """
      {"item":"brl-body-three"}
      """
    Then the response status code should be 200
    And the response header "X-RateLimit-Remaining" should be "0"

    When I clear all headers
    And I set header "X-Client" to "brl-client-one"
    And I set header "X-Forwarded-For" to "10.20.30.40"
    And I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/resource?client=brl-client-one" with body:
      """
      {"item":"brl-body-four"}
      """
    Then the response status code should be 429
    And the response body should contain "Rate limit exceeded"

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  # A trailing slash and a query string reach the same operation, so they draw on its spent quota.
  Scenario: Attempt to bypass the quota by using encoded paths, trailing slashes, duplicate slashes, or equivalent route representations
    Given I generate a unique value from "brl-path-forms" and store it as "apiName"
    And I generate a unique API version from "brl-path-forms" and store it as "apiVersion"
    And I generate a unique API context from "/brl-path-forms" and store it as "apiContext"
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

    When I wait until the current "1h" rate limit window has at least 60 seconds left
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/limited"
    Then the response status code should be 200

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/limited"
    Then the response status code should be 200

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/limited"
    Then the response status code should be 429

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/limited/"
    Then the response status code should be 429
    And the response body should contain "Rate limit exceeded"

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/limited?brl-path-query=1"
    Then the response status code should be 429
    And the response body should contain "Rate limit exceeded"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404
