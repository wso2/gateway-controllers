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
Feature: Basic rate limiting policy across fixed windows
  As an API developer
  I want each fixed window to start counting from zero
  So that clients regain their quota exactly when a window ends

  # Fixed windows of a few seconds to an hour: the reset at the end of a window, short and long
  # windows, and two limits with different windows. A window starts when the policy's clock
  # reaches a multiple of its duration. Each scenario first waits until the gateway's current
  # window has enough time left for the requests that must fall in it.

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"

  # The poll waits for the first request of the next 4 s window, which the policy counts.
  Scenario: Wait for the configured duration to expire and invoke again
    Given I generate a unique value from "brl-window-reset" and store it as "apiName"
    And I generate a unique API version from "brl-window-reset" and store it as "apiVersion"
    And I generate a unique API context from "/brl-window-reset" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000 |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"GET","path":"/short","policies":[{"name":"basic-ratelimit","version":"v1","params":{"limits":[{"requests":2,"duration":"4s"}]}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I wait until the current "4s" rate limit window has at least 2 seconds left
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/short"
    Then the response status code should be 200

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/short"
    Then the response status code should be 200

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/short"
    Then the response status code should be 429

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/short" until status 200
    Then the response header "X-RateLimit-Remaining" should be "1"

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/short"
    Then the response status code should be 200
    And the response header "X-RateLimit-Remaining" should be "0"

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/short"
    Then the response status code should be 429

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  # With at least 4 s of the 6 s window left, the two rejected requests are told to wait 3 to 5
  # seconds (Retry-After is the time to the window's end, in whole seconds). The poll waits for the
  # first request of the next window, which the policy counts.
  Scenario: Verify rate limiting around the exact window-reset boundary
    Given I generate a unique value from "brl-window-boundary" and store it as "apiName"
    And I generate a unique API version from "brl-window-boundary" and store it as "apiVersion"
    And I generate a unique API context from "/brl-window-boundary" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000 |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"GET","path":"/boundary","policies":[{"name":"basic-ratelimit","version":"v1","params":{"limits":[{"requests":2,"duration":"6s"}]}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I wait until the current "6s" rate limit window has at least 4 seconds left
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/boundary"
    Then the response status code should be 200

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/boundary"
    Then the response status code should be 200

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/boundary"
    Then the response status code should be 429
    And the response header "Retry-After" should match pattern "^[3-5]$"

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/boundary"
    Then the response status code should be 429
    And the response header "Retry-After" should match pattern "^[3-5]$"

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/boundary" until status 200
    Then the response header "X-RateLimit-Remaining" should be "1"

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/boundary"
    Then the response status code should be 200
    And the response header "X-RateLimit-Remaining" should be "0"

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/boundary"
    Then the response status code should be 429

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  # Two bursts of four requests, each inside one 2 s window. The second wait starts a window that
  # begins after the first burst, so none of the first burst's requests count in it.
  Scenario: Configure a short window such as requests per second
    Given I generate a unique value from "brl-short-window" and store it as "apiName"
    And I generate a unique API version from "brl-short-window" and store it as "apiVersion"
    And I generate a unique API context from "/brl-short-window" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000 |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"GET","path":"/burst","policies":[{"name":"basic-ratelimit","version":"v1","params":{"limits":[{"requests":3,"duration":"2s"}]}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I wait until the current "2s" rate limit window has at least 1 seconds left
    And I send 3 "GET" requests to "${CTX:apiContext}/${CTX:apiVersion}/burst"
    Then the response status code should be 200
    And the response header "X-RateLimit-Remaining" should be "0"

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/burst"
    Then the response status code should be 429

    When I wait until a new "2s" rate limit window has at least 1 seconds left
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/burst"
    Then the response status code should be 200
    And the response header "X-RateLimit-Remaining" should be "2"

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/burst"
    Then the response status code should be 200
    And the response header "X-RateLimit-Remaining" should be "1"

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/burst"
    Then the response status code should be 200
    And the response header "X-RateLimit-Remaining" should be "0"

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/burst"
    Then the response status code should be 429

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  # The window is not watched to its end. RateLimit-Policy names its length in seconds (w), and
  # Retry-After, the time to the window's end in whole seconds, lies between the room the wait
  # left and the window's length.
  Scenario Outline: Configure a longer window such as requests per minute/hour (<duration>)
    Given I generate a unique value from "brl-long-window" and store it as "apiName"
    And I generate a unique API version from "brl-long-window" and store it as "apiVersion"
    And I generate a unique API context from "/brl-long-window" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000 |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"GET","path":"/long","policies":[{"name":"basic-ratelimit","version":"v1","params":{"limits":[{"requests":2,"duration":"<duration>"}]}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I wait until the current "<duration>" rate limit window has at least <room> seconds left
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/long"
    Then the response status code should be 200

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/long"
    Then the response status code should be 200

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/long"
    Then the response status code should be 429
    And the response header "RateLimit-Policy" should match pattern "q=2;w=<seconds>(,|$)"
    And the response header "Retry-After" should match pattern "<retry>"

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/long"
    Then the response status code should be 429
    And the response header "RateLimit-Policy" should match pattern "q=2;w=<seconds>(,|$)"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

    Examples:
      | duration | seconds | room | retry                                                    |
      | 1m       | 60      | 30   | ^([2-5][0-9])$                                           |
      | 1h       | 3600    | 60   | ^([5-9][0-9]\|[1-9][0-9]{2}\|[1-2][0-9]{3}\|3[0-5][0-9]{2})$ |

  # The headers report the limit with the fewest requests left. The 2 per 5 s limit rejects the
  # third request while the 3 per minute limit has used 2. The poll waits for the first request of
  # the next 5 s window; it is the third request the per-minute limit counts. The next request is
  # rejected by the per-minute limit, although the 5 s limit has room.
  Scenario: Configure multiple limits, such as per-second and per-minute limits
    Given I generate a unique value from "brl-two-windows" and store it as "apiName"
    And I generate a unique API version from "brl-two-windows" and store it as "apiVersion"
    And I generate a unique API context from "/brl-two-windows" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000 |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"GET","path":"/resource","policies":[{"name":"basic-ratelimit","version":"v1","params":{"limits":[{"requests":2,"duration":"5s"},{"requests":3,"duration":"1m"}]}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I wait until the current "1m" rate limit window has at least 40 seconds left
    And I wait until the current "5s" rate limit window has at least 3 seconds left
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/resource"
    Then the response status code should be 200

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/resource"
    Then the response status code should be 200
    And the response header "X-RateLimit-Limit" should be "2"
    And the response header "X-RateLimit-Remaining" should be "0"

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/resource"
    Then the response status code should be 429
    And the response header "X-RateLimit-Limit" should be "2"

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/resource" until status 200
    Then the response header "X-RateLimit-Limit" should be "3"
    And the response header "X-RateLimit-Remaining" should be "0"

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/resource"
    Then the response status code should be 429
    And the response header "X-RateLimit-Limit" should be "3"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404
