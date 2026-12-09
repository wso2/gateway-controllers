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
Feature: Basic rate limiting policy configuration validation
  As an API developer
  I want an invalid rate limit configuration to be rejected when the API is created
  So that an API is never deployed without the limit I meant to set

  # Configurations the policy's parameter schema accepts or rejects when the API is created: the
  # request count (1 to 1,000,000,000), the duration (a whole number with ns, us, µs, ms, s, m or h),
  # and the limits list (1 to 10 entries with no other fields), plus a policy version that does not
  # exist. One duration matches the schema but is too large to use.

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"

  # Each configuration breaks one rule; everything else in it is valid.
  Scenario Outline: Configure zero, negative, missing, malformed, or unsupported request-count/duration values (<case>)
    Given I generate a unique value from "brl-invalid" and store it as "apiName"
    And I generate a unique API version from "brl-invalid" and store it as "apiVersion"
    And I generate a unique API context from "/brl-invalid" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000 |
      | spec.policies          | [{"name":"basic-ratelimit","version":"v1","params":<params>}] |
      | spec.operations        | [{"method":"GET","path":"/health"}] |
    Then the response status code should be 400
    And the response should be valid JSON
    And the JSON response field "status" should be "error"
    And the response body should contain "<field>"

    Examples:
      | case                      | field    | params |
      | zero requests             | requests | {"limits":[{"requests":0,"duration":"1h"}]} |
      | negative requests         | requests | {"limits":[{"requests":-1,"duration":"1h"}]} |
      | missing requests          | requests | {"limits":[{"duration":"1h"}]} |
      | malformed requests        | requests | {"limits":[{"requests":"five","duration":"1h"}]} |
      | fractional requests       | requests | {"limits":[{"requests":1.5,"duration":"1h"}]} |
      | requests over the maximum | requests | {"limits":[{"requests":1000000001,"duration":"1h"}]} |
      | missing duration          | duration | {"limits":[{"requests":1}]} |
      | negative duration         | duration | {"limits":[{"requests":1,"duration":"-1s"}]} |
      | unsupported unit          | duration | {"limits":[{"requests":1,"duration":"1d"}]} |
      | malformed duration        | duration | {"limits":[{"requests":1,"duration":"1 minute"}]} |
      | more than ten limits      | limits   | {"limits":[{"requests":1,"duration":"1h"},{"requests":1,"duration":"1h"},{"requests":1,"duration":"1h"},{"requests":1,"duration":"1h"},{"requests":1,"duration":"1h"},{"requests":1,"duration":"1h"},{"requests":1,"duration":"1h"},{"requests":1,"duration":"1h"},{"requests":1,"duration":"1h"},{"requests":1,"duration":"1h"},{"requests":1,"duration":"1h"}]} |

  # The request count's schema limits are inclusive. The poll stops at the first response the
  # policy counted, so it reports one request less than the limit.
  Scenario Outline: Configure zero, negative, missing, malformed, or unsupported request-count/duration values (accepted request count <requests>)
    Given I generate a unique value from "brl-bounds" and store it as "apiName"
    And I generate a unique API version from "brl-bounds" and store it as "apiVersion"
    And I generate a unique API context from "/brl-bounds" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000 |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"GET","path":"/limited","policies":[{"name":"basic-ratelimit","version":"v1","params":{"limits":[{"requests":<requests>,"duration":"1h"}]}}]}] |
    Then the resource creation response should indicate successful deployment

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/limited" until header "X-RateLimit-Limit" is "<requests>"
    Then the response status code should be 200
    And the response header "X-RateLimit-Remaining" should be "<remaining>"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

    Examples:
      | requests   | remaining |
      | 1          | 0         |
      | 1000000000 | 999999999 |

  Scenario Outline: Configure an unsupported policy version or malformed limits structure (<case>)
    Given I generate a unique value from "brl-malformed" and store it as "apiName"
    And I generate a unique API version from "brl-malformed" and store it as "apiVersion"
    And I generate a unique API context from "/brl-malformed" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000 |
      | spec.policies          | [{"name":"basic-ratelimit","version":"v1","params":<params>}] |
      | spec.operations        | [{"method":"GET","path":"/health"}] |
    Then the response status code should be 400
    And the response should be valid JSON
    And the JSON response field "status" should be "error"
    And the response body should contain "<field>"

    Examples:
      | case                | field  | params |
      | limits as an object | limits | {"limits":{"requests":1,"duration":"1h"}} |
      | a limit as text     | limits | {"limits":["1/1h"]} |
      | empty limits        | limits | {"limits":[]} |
      | missing limits      | limits | {} |
      | unknown limit field | burst  | {"limits":[{"requests":1,"duration":"1h","burst":5}]} |

  # The limits are valid, so only the version can be refused.
  Scenario: Configure an unsupported policy version or malformed limits structure (unsupported version)
    Given I generate a unique value from "brl-bad-version" and store it as "apiName"
    And I generate a unique API version from "brl-bad-version" and store it as "apiVersion"
    And I generate a unique API context from "/brl-bad-version" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000 |
      | spec.policies          | [{"name":"basic-ratelimit","version":"v9","params":{"limits":[{"requests":1,"duration":"1h"}]}}] |
      | spec.operations        | [{"method":"GET","path":"/health"}] |
    Then the response status code should be 400
    And the response should be valid JSON
    And the JSON response field "status" should be "error"
    And the response body should contain "v9"

  # 9999999999h matches the schema's duration pattern but is too large for the policy to read, so
  # the API is created and the operation answers every request with 500. The gateway accepting a
  # configuration its policy cannot build is a known issue
  # (https://github.com/wso2/api-platform/issues/4546).
  Scenario: Configure zero, negative, missing, malformed, or unsupported request-count/duration values (duration out of range)
    Given I generate a unique value from "brl-duration-range" and store it as "apiName"
    And I generate a unique API version from "brl-duration-range" and store it as "apiVersion"
    And I generate a unique API context from "/brl-duration-range" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000 |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"GET","path":"/limited","policies":[{"name":"basic-ratelimit","version":"v1","params":{"limits":[{"requests":1,"duration":"9999999999h"}]}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/limited" until status 500
    Then the response status code should be 500

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/limited"
    Then the response status code should be 500

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/limited"
    Then the response status code should be 500

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  # Known issue: https://github.com/wso2/api-platform/issues/4546 (the gateway accepts a
  # configuration its policy cannot build, here a duration too large to read, instead of rejecting
  # it when the API is created)
  @known-issue
  Scenario: Configure zero, negative, missing, malformed, or unsupported request-count/duration values (duration out of range rejected at deployment)
    Given I generate a unique value from "brl-duration-reject" and store it as "apiName"
    And I generate a unique API version from "brl-duration-reject" and store it as "apiVersion"
    And I generate a unique API context from "/brl-duration-reject" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000 |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"GET","path":"/limited","policies":[{"name":"basic-ratelimit","version":"v1","params":{"limits":[{"requests":1,"duration":"9999999999h"}]}}]}] |
    Then the response status code should be 400
    And the response should be valid JSON
    And the JSON response field "status" should be "error"
