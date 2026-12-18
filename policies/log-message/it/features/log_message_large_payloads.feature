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

@log-message
Feature: Log message policy large payloads
  As an API operator
  I want very large request and response payloads logged in full
  So that big bodies can be diagnosed from the traffic log

  # These scenarios run on a gateway of their own, with nothing else sending traffic to it. A record
  # of this size is written to the container log in 16 KiB pieces, and Docker can splice another
  # line of the same container, such as a concurrent request's traffic log, between the pieces. The
  # record is then no longer one line, so it cannot be read and the check waits for it until it
  # times out. Records reach the log late, but in the order they are written. So each check ends
  # with a fence: a later request whose records come last.

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"

  # A 512 KiB request body is logged in full as one record. The echoed reply has no Content-Length,
  # so it reaches the policy in chunks and the policy logs one RESPONSE record per chunk. Their
  # number depends on timing, so the check joins them, and the joined payload must equal the reply
  # the client received.
  Scenario: Log very large request or response payloads (within the limit)
    Given I generate a unique value from "lm-large" and store it as "apiName"
    And I generate a unique API version from "lm-large" and store it as "apiVersion"
    And I generate a unique API context from "/lm-large" and store it as "apiContext"
    And I generate a value of 512 KiB of "a" and store it as "halfMiB"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3002 |
      | spec.operations        | [{"method":"GET","path":"/ready"},{"method":"POST","path":"/orders","policies":[{"name":"log-message","version":"v1","params":{"request":{"payload":true},"response":{"payload":true}}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/ready" until status 200

    When I set header "X-Request-Id" to "lm-large"
    And I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/orders" with body:
      """
      ${CTX:halfMiB}
      """
    Then the response status code should be 200
    And the JSON response field "data" should contain "${CTX:halfMiB}"

    When I store the response body as "largeReply"
    And I set header "X-Request-Id" to "lm-large-fence"
    And I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/orders" with body:
      """
      {"marker":"lm-large-fence"}
      """
    Then the response status code should be 200
    And the log-message records for "${CTX:apiContext}/${CTX:apiVersion}/orders" should be, with response chunks joined:
      | mediation-flow | request-id     | payload                     |
      | REQUEST        | lm-large       | ${CTX:halfMiB}              |
      | RESPONSE       | lm-large       | ${CTX:largeReply}           |
      | REQUEST        | lm-large-fence | {"marker":"lm-large-fence"} |
      | RESPONSE       | lm-large-fence | [contains lm-large-fence]   |

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/ready" until status 404

  # Known issue: https://github.com/wso2/api-platform/issues/4061
  # Request payload logging makes the gateway buffer the body, and a 2 MiB body is over its 1 MiB
  # buffer limit, so it should be refused with 413. The next request's records are picked by
  # request id. The 413 is checked on Gateways later than 1.2.0 only.
  @known-issue
  Scenario: Log very large request or response payloads (over the limit)
    Given the gateway version satisfies ">1.2.0"
    And I generate a unique value from "lm-large-over" and store it as "apiName"
    And I generate a unique API version from "lm-large-over" and store it as "apiVersion"
    And I generate a unique API context from "/lm-large-over" and store it as "apiContext"
    And I generate a value of 1024 KiB of "b" and store it as "oneMiB"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3002 |
      | spec.operations        | [{"method":"GET","path":"/ready"},{"method":"POST","path":"/orders","policies":[{"name":"log-message","version":"v1","params":{"request":{"payload":true},"response":{"payload":true}}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/ready" until status 200

    When I set header "X-Request-Id" to "lm-large-over"
    And I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/orders" with body:
      """
      ${CTX:oneMiB}${CTX:oneMiB}
      """
    Then the response status code should be 413

    When I set header "X-Request-Id" to "lm-large-after"
    And I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/orders" with body:
      """
      {"marker":"lm-large-after"}
      """
    Then the response status code should be 200
    And the JSON response field "json.marker" should be "lm-large-after"
    And the log-message records for "${CTX:apiContext}/${CTX:apiVersion}/orders" with request id "lm-large-after" should be:
      | mediation-flow | request-id     | payload                     |
      | REQUEST        | lm-large-after | {"marker":"lm-large-after"} |
      | RESPONSE       | lm-large-after | [contains lm-large-after]   |

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/ready" until status 404
