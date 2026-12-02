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

@url-guardrail
Feature: URL guardrail policy
  As an API developer
  I want to validate URLs mentioned in requests
  So that I can prevent invalid or unreachable URLs from being processed

  # Request validation: which URLs are found and checked, JSONPath selection, and the error returned.
  # Request validation is on only with "enabled": true. The backend answers /x?statusCode=404 with
  # 404, and hosts under .invalid never resolve. A capture lookup shows what the capture service
  # received at a path, and 204 means nothing did.

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"

  # The 204 lookup comes before any request passes, so the blocked request never reached the
  # upstream. The request that passes is recorded, and the URL it names received a HEAD.
  Scenario: Trigger a request-side violation
    Given I generate a unique value from "ug-http-check" and store it as "apiName"
    And I generate a unique API version from "ug-http-check" and store it as "apiVersion"
    And I generate a unique API context from "/ug-http-check" and store it as "apiContext"
    And I resolve the "capture" service URL at "" and store it as "captureUpstream"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | ${CTX:captureUpstream}/${CTX:apiName} |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"POST","path":"/validate","policies":[{"name":"url-guardrail","version":"v1","params":{"request":{"enabled":true,"jsonPath":"","timeout":5000}}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/validate" with body:
      """
      Check this URL: http://ug-unresolvable.invalid/x
      """
    Then the response status code should be 422
    And the JSON response field "type" should be "URL_GUARDRAIL"
    And the JSON response field "message.actionReason" should be "Violation of url validity detected."
    And the JSON response field "message.direction" should be "REQUEST"

    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:apiName}/validate"
    Then the response status code should be 204

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/validate" with body:
      """
      Check this URL: ${CTX:captureUpstream}/${CTX:apiName}/reachable
      """
    Then the response status code should be 200

    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:apiName}/validate"
    Then the response status code should be 200
    And the JSON response field "method" should be "POST"

    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:apiName}/reachable"
    Then the response status code should be 200
    And the JSON response field "method" should be "HEAD"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  # The first text names the address without a scheme. The second names the same address with
  # http://, so it is checked, gets a 404 and is blocked.
  Scenario: Send content with no http:// or https:// URL
    Given I generate a unique value from "ug-no-urls" and store it as "apiName"
    And I generate a unique API version from "ug-no-urls" and store it as "apiVersion"
    And I generate a unique API context from "/ug-no-urls" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000 |
      | spec.operations        | [{"method":"GET","path":"/get"},{"method":"POST","path":"/validate","policies":[{"name":"url-guardrail","version":"v1","params":{"request":{"enabled":true,"jsonPath":"","timeout":5000}}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get" until status 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/validate" with body:
      """
      Details are at testbench:3000/x?statusCode=404 for anyone who asks.
      """
    Then the response status code should be 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/validate" with body:
      """
      Details are at http://testbench:3000/x?statusCode=404 for anyone who asks.
      """
    Then the response status code should be 422
    And the JSON response field "type" should be "URL_GUARDRAIL"
    And the JSON response field "message.actionReason" should be "Violation of url validity detected."
    And the JSON response field "message.direction" should be "REQUEST"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get" until status 404

  # This scenario also covers several valid URLs in one value: both URLs of the first request
  # received a HEAD, so every URL is checked, not only the first.
  Scenario: Include valid and invalid URLs together
    Given I generate a unique value from "ug-multiple" and store it as "apiName"
    And I generate a unique API version from "ug-multiple" and store it as "apiVersion"
    And I generate a unique API context from "/ug-multiple" and store it as "apiContext"
    And I resolve the "capture" service URL at "" and store it as "captureUpstream"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000 |
      | spec.operations        | [{"method":"GET","path":"/get"},{"method":"POST","path":"/validate","policies":[{"name":"url-guardrail","version":"v1","params":{"request":{"enabled":true,"jsonPath":"","timeout":5000}}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get" until status 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/validate" with body:
      """
      Check ${CTX:captureUpstream}/${CTX:apiName}/first and ${CTX:captureUpstream}/${CTX:apiName}/second
      """
    Then the response status code should be 200

    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:apiName}/first"
    Then the response status code should be 200
    And the JSON response field "method" should be "HEAD"

    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:apiName}/second"
    Then the response status code should be 200
    And the JSON response field "method" should be "HEAD"

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/validate" with body:
      """
      Check http://testbench:3000/health and http://testbench:3000/x?statusCode=404
      """
    Then the response status code should be 422
    And the JSON response field "type" should be "URL_GUARDRAIL"
    And the JSON response field "message.actionReason" should be "Violation of url validity detected."
    And the JSON response field "message.direction" should be "REQUEST"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get" until status 404

  # This scenario also covers a resolvable host passing in DNS-only mode. The 204 lookup shows that
  # no HTTP request reached that host.
  Scenario: Validate an unresolvable hostname in DNS-only mode
    Given I generate a unique value from "ug-dns-only" and store it as "apiName"
    And I generate a unique API version from "ug-dns-only" and store it as "apiVersion"
    And I generate a unique API context from "/ug-dns-only" and store it as "apiContext"
    And I resolve the "capture" service URL at "" and store it as "captureUpstream"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000 |
      | spec.operations        | [{"method":"GET","path":"/get"},{"method":"POST","path":"/validate","policies":[{"name":"url-guardrail","version":"v1","params":{"request":{"enabled":true,"jsonPath":"","onlyDNS":true,"timeout":3000}}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get" until status 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/validate" with body:
      """
      Check this URL: ${CTX:captureUpstream}/${CTX:apiName}/resolvable
      """
    Then the response status code should be 200

    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:apiName}/resolvable"
    Then the response status code should be 204

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/validate" with body:
      """
      Check this URL: http://ug-unresolvable.invalid/x
      """
    Then the response status code should be 422
    And the JSON response field "type" should be "URL_GUARDRAIL"
    And the JSON response field "message.actionReason" should be "Violation of url validity detected."
    And the JSON response field "message.direction" should be "REQUEST"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get" until status 404

  Scenario: Configure a JSONPath selecting a string
    Given I generate a unique value from "ug-jsonpath" and store it as "apiName"
    And I generate a unique API version from "ug-jsonpath" and store it as "apiVersion"
    And I generate a unique API context from "/ug-jsonpath" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}        |
      | name                   | ${CTX:apiName}                   |
      | spec.displayName       | ${CTX:apiName}                   |
      | spec.version           | ${CTX:apiVersion}                |
      | spec.context           | ${CTX:apiContext}/$version       |
      | spec.upstream.main.url | http://testbench:3000            |
      | spec.operations        | [{"method":"GET","path":"/get"},{"method":"POST","path":"/validate","policies":[{"name":"url-guardrail","version":"v1","params":{"request":{"enabled":true,"jsonPath":"$.url","timeout":5000}}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get" until status 200

    When I set header "Content-Type" to "application/json"
    And I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/validate" with body:
      """
      {
        "url": "http://testbench:3000/health",
        "other": "http://invalid-domain-xyz.invalid/test"
      }
      """
    Then the response status code should be 200

    When I set header "Content-Type" to "application/json"
    And I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/validate" with body:
      """
      {
        "url": "http://nonexistent-host-abc123.invalid/test",
        "other": "http://testbench:3000/health"
      }
      """
    Then the response status code should be 422
    And the JSON response field "type" should be "URL_GUARDRAIL"
    And the JSON response field "message.actionReason" should be "Violation of url validity detected."
    And the JSON response field "message.direction" should be "REQUEST"

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get" until status 404

  Scenario: Nested JSONPath-extracted URL is validated
    Given I generate a unique value from "ug-nested" and store it as "apiName"
    And I generate a unique API version from "ug-nested" and store it as "apiVersion"
    And I generate a unique API context from "/ug-nested" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}        |
      | name                   | ${CTX:apiName}                   |
      | spec.displayName       | ${CTX:apiName}                   |
      | spec.version           | ${CTX:apiVersion}                |
      | spec.context           | ${CTX:apiContext}/$version       |
      | spec.upstream.main.url | http://testbench:3000            |
      | spec.operations        | [{"method":"GET","path":"/get"},{"method":"POST","path":"/validate","policies":[{"name":"url-guardrail","version":"v1","params":{"request":{"enabled":true,"jsonPath":"$.data.link","timeout":5000}}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get" until status 200

    When I set header "Content-Type" to "application/json"
    And I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/validate" with body:
      """
      {
        "data": {
          "link": "http://testbench:3000/get",
          "timestamp": "2025-01-01"
        },
        "badUrl": "http://invalid.invalid/test"
      }
      """
    Then the response status code should be 200

    When I set header "Content-Type" to "application/json"
    And I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/validate" with body:
      """
      {
        "data": {
          "link": "http://nonexistent-domain-xyz.invalid/test",
          "timestamp": "2025-01-01"
        }
      }
      """
    Then the response status code should be 422
    And the JSON response field "type" should be "URL_GUARDRAIL"
    And the JSON response field "message.actionReason" should be "Violation of url validity detected."
    And the JSON response field "message.direction" should be "REQUEST"

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get" until status 404

  # The upstream is the capture service. The 204 lookup comes before any request passes, so the
  # rejected request never reached the upstream.
  Scenario: Configure a JSONPath that does not exist (request)
    Given I generate a unique value from "ug-invalid-path" and store it as "apiName"
    And I generate a unique API version from "ug-invalid-path" and store it as "apiVersion"
    And I generate a unique API context from "/ug-invalid-path" and store it as "apiContext"
    And I resolve the "capture" service URL at "" and store it as "captureUpstream"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | ${CTX:captureUpstream}/${CTX:apiName} |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"POST","path":"/validate","policies":[{"name":"url-guardrail","version":"v1","params":{"request":{"enabled":true,"jsonPath":"$.nonexistent.field","timeout":5000}}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I set header "Content-Type" to "application/json"
    And I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/validate" with body:
      """
      {
        "url": "http://testbench:3000/health"
      }
      """
    Then the response status code should be 422
    And the JSON response field "type" should be "URL_GUARDRAIL"
    And the JSON response field "message.actionReason" should be "Error extracting value from JSONPath"
    And the JSON response field "message.direction" should be "REQUEST"
    And the JSON response field "message.assessments" should not exist

    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:apiName}/validate"
    Then the response status code should be 204

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/validate" with body:
      """
      {"nonexistent": {"field": "http://testbench:3000/health"}}
      """
    Then the response status code should be 200

    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:apiName}/validate"
    Then the response status code should be 200
    And the JSON response field "method" should be "POST"

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  Scenario: A short custom timeout still allows a reachable URL through
    Given I generate a unique value from "ug-timeout" and store it as "apiName"
    And I generate a unique API version from "ug-timeout" and store it as "apiVersion"
    And I generate a unique API context from "/ug-timeout" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}        |
      | name                   | ${CTX:apiName}                   |
      | spec.displayName       | ${CTX:apiName}                   |
      | spec.version           | ${CTX:apiVersion}                |
      | spec.context           | ${CTX:apiContext}/$version       |
      | spec.upstream.main.url | http://testbench:3000            |
      | spec.operations        | [{"method":"GET","path":"/get"},{"method":"POST","path":"/validate","policies":[{"name":"url-guardrail","version":"v1","params":{"request":{"enabled":true,"jsonPath":"","timeout":1000}}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get" until status 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/validate" with body:
      """
      Check this URL: http://testbench:3000/health
      """
    Then the response status code should be 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/validate" with body:
      """
      Check this URL: http://testbench:3000/x?statusCode=404
      """
    Then the response status code should be 422
    And the JSON response field "type" should be "URL_GUARDRAIL"
    And the JSON response field "message.actionReason" should be "Violation of url validity detected."
    And the JSON response field "message.direction" should be "REQUEST"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get" until status 404

  Scenario: Enable showAssessment and trigger invalid URLs
    Given I generate a unique value from "ug-assessment" and store it as "apiName"
    And I generate a unique API version from "ug-assessment" and store it as "apiVersion"
    And I generate a unique API context from "/ug-assessment" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000 |
      | spec.operations        | [{"method":"GET","path":"/get"},{"method":"POST","path":"/validate","policies":[{"name":"url-guardrail","version":"v1","params":{"request":{"enabled":true,"jsonPath":"","showAssessment":true,"timeout":5000}}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get" until status 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/validate" with body:
      """
      Check http://ug-unresolvable.invalid/x and http://ug-second-missing.invalid/y
      """
    Then the response status code should be 422
    And the JSON response field "type" should be "URL_GUARDRAIL"
    And the JSON response field "message.actionReason" should be "Violation of url validity detected."
    And the JSON response field "message.direction" should be "REQUEST"
    And the JSON response field "message.assessments.invalidUrls[0]" should be "http://ug-unresolvable.invalid/x"
    And the JSON response field "message.assessments.invalidUrls[1]" should be "http://ug-second-missing.invalid/y"
    And the JSON response field "message.assessments.message" should be "One or more URLs in the payload failed validation."

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get" until status 404

  Scenario: Empty request body has no URLs to reject
    Given I generate a unique value from "ug-empty" and store it as "apiName"
    And I generate a unique API version from "ug-empty" and store it as "apiVersion"
    And I generate a unique API context from "/ug-empty" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}        |
      | name                   | ${CTX:apiName}                   |
      | spec.displayName       | ${CTX:apiName}                   |
      | spec.version           | ${CTX:apiVersion}                |
      | spec.context           | ${CTX:apiContext}/$version       |
      | spec.upstream.main.url | http://testbench:3000            |
      | spec.operations        | [{"method":"GET","path":"/get"},{"method":"POST","path":"/validate","policies":[{"name":"url-guardrail","version":"v1","params":{"request":{"enabled":true,"jsonPath":"","timeout":5000}}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get" until status 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/validate" with body:
      """
      """
    Then the response status code should be 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/validate" with body:
      """
      Check this URL: http://testbench:3000/x?statusCode=404
      """
    Then the response status code should be 422
    And the JSON response field "type" should be "URL_GUARDRAIL"
    And the JSON response field "message.actionReason" should be "Violation of url validity detected."
    And the JSON response field "message.direction" should be "REQUEST"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get" until status 404

  Scenario Outline: Include a non-HTTP scheme such as ftp:, file:, javascript:, or data: (<case>)
    Given I generate a unique value from "ug-malformed" and store it as "apiName"
    And I generate a unique API version from "ug-malformed" and store it as "apiVersion"
    And I generate a unique API context from "/ug-malformed" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000 |
      | spec.operations        | [{"method":"GET","path":"/get"},{"method":"POST","path":"/validate","policies":[{"name":"url-guardrail","version":"v1","params":{"request":{"enabled":true,"jsonPath":"","timeout":5000}}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get" until status 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/validate" with body:
      """
      This text names <text> and nothing else.
      """
    Then the response status code should be 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/validate" with body:
      """
      This text names http://testbench:3000/x?statusCode=404 and nothing else.
      """
    Then the response status code should be 422
    And the JSON response field "type" should be "URL_GUARDRAIL"
    And the JSON response field "message.actionReason" should be "Violation of url validity detected."
    And the JSON response field "message.direction" should be "REQUEST"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get" until status 404

    Examples:
      | case       | text                            |
      | ftp        | ftp://ug-unresolvable.invalid/x |
      | file       | file:///ug/missing              |
      | javascript | javascript:alert(1)             |
      | data       | data:text/plain,ug              |

  # The capture service answers /chat with the stored reply, which names the 404 URL. Responses are
  # not checked, so that reply reaches the client unchanged.
  Scenario: Configure request-only validation
    Given I generate a unique value from "ug-combined" and store it as "apiName"
    And I generate a unique API version from "ug-combined" and store it as "apiVersion"
    And I generate a unique API context from "/ug-combined" and store it as "apiContext"
    And I resolve the "capture" service URL at "" and store it as "captureUpstream"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | ${CTX:captureUpstream}/${CTX:apiName} |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"POST","path":"/chat","policies":[{"name":"url-guardrail","version":"v1","params":{"request":{"enabled":true,"timeout":5000},"response":{"enabled":false}}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I send a "PUT" request to the "capture" service at "/test/responses?path=/${CTX:apiName}/chat" with body:
      """
      {"status":200,"contentType":"application/json","body":"{\"choices\":[{\"message\":{\"role\":\"assistant\",\"content\":\"see http://testbench:3000/x?statusCode=404\"}}]}"}
      """
    Then the response status code should be 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"messages":[{"role":"user","content":"see http://testbench:3000/x?statusCode=404"}]}
      """
    Then the response status code should be 422
    And the JSON response field "type" should be "URL_GUARDRAIL"
    And the JSON response field "message.actionReason" should be "Violation of url validity detected."
    And the JSON response field "message.direction" should be "REQUEST"

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"messages":[{"role":"user","content":"hello"}]}
      """
    Then the response status code should be 200
    And the JSON response field "choices[0].message.content" should be "see http://testbench:3000/x?statusCode=404"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  # The URL that passes carries the capture service's port, a query and a fragment. The fragment is
  # not sent, so the recorded query has only a and b.
  Scenario: Include URL fragments, query strings, ports, IPv4 addresses, IPv6 literals, localhost, and internationalized hostnames (fragment, query string and port)
    Given I generate a unique value from "ug-special-chars" and store it as "apiName"
    And I generate a unique API version from "ug-special-chars" and store it as "apiVersion"
    And I generate a unique API context from "/ug-special-chars" and store it as "apiContext"
    And I resolve the "capture" service URL at "" and store it as "captureUpstream"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000 |
      | spec.operations        | [{"method":"GET","path":"/get"},{"method":"POST","path":"/validate","policies":[{"name":"url-guardrail","version":"v1","params":{"request":{"enabled":true,"jsonPath":"","timeout":5000}}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get" until status 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/validate" with body:
      """
      Check this URL: ${CTX:captureUpstream}/${CTX:apiName}/query?a=1&b=2#part
      """
    Then the response status code should be 200

    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:apiName}/query"
    Then the response status code should be 200
    And the JSON response field "method" should be "HEAD"
    And the JSON response field "query" should be "a=1&b=2"

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/validate" with body:
      """
      Check this URL: http://testbench:3000/x?a=1&statusCode=404#part
      """
    Then the response status code should be 422
    And the JSON response field "type" should be "URL_GUARDRAIL"
    And the JSON response field "message.actionReason" should be "Violation of url validity detected."
    And the JSON response field "message.direction" should be "REQUEST"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get" until status 404

  # With an empty jsonPath the whole body is searched, as plain text or as JSON, so a URL in a field
  # outside the messages is checked too.
  Scenario: Configure an empty JSONPath
    Given I generate a unique value from "ug-plaintext" and store it as "apiName"
    And I generate a unique API version from "ug-plaintext" and store it as "apiVersion"
    And I generate a unique API context from "/ug-plaintext" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000 |
      | spec.operations        | [{"method":"GET","path":"/get"},{"method":"POST","path":"/validate","policies":[{"name":"url-guardrail","version":"v1","params":{"request":{"enabled":true,"jsonPath":"","timeout":5000}}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get" until status 200

    When I set header "Content-Type" to "text/plain"
    And I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/validate" with body:
      """
      Please check http://testbench:3000/health for status
      """
    Then the response status code should be 200

    When I set header "Content-Type" to "text/plain"
    And I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/validate" with body:
      """
      Please check http://nonexistent-host-abc.invalid/health
      """
    Then the response status code should be 422
    And the JSON response field "type" should be "URL_GUARDRAIL"
    And the JSON response field "message.actionReason" should be "Violation of url validity detected."
    And the JSON response field "message.direction" should be "REQUEST"

    When I set header "Content-Type" to "application/json"
    And I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/validate" with body:
      """
      {"messages":[{"role":"user","content":"hello"}],"note":"see http://testbench:3000/x?statusCode=404"}
      """
    Then the response status code should be 422
    And the JSON response field "type" should be "URL_GUARDRAIL"
    And the JSON response field "message.actionReason" should be "Violation of url validity detected."
    And the JSON response field "message.direction" should be "REQUEST"

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get" until status 404

  Scenario: Blocked response carries the complete guardrail error contract
    Given I generate a unique value from "ug-error-structure" and store it as "apiName"
    And I generate a unique API version from "ug-error-structure" and store it as "apiVersion"
    And I generate a unique API context from "/ug-error-structure" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}        |
      | name                   | ${CTX:apiName}                   |
      | spec.displayName       | ${CTX:apiName}                   |
      | spec.version           | ${CTX:apiVersion}                |
      | spec.context           | ${CTX:apiContext}/$version       |
      | spec.upstream.main.url | http://testbench:3000            |
      | spec.operations        | [{"method":"GET","path":"/get"},{"method":"POST","path":"/validate","policies":[{"name":"url-guardrail","version":"v1","params":{"request":{"enabled":true,"jsonPath":"","showAssessment":true,"timeout":5000}}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get" until status 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/validate" with body:
      """
      Check this URL: http://invalid-domain-test123.invalid/test
      """
    Then the response status code should be 422
    And the response should be valid JSON
    And the response header "Content-Type" should be "application/json"
    And the JSON response field "type" should be "URL_GUARDRAIL"
    And the JSON response field "message.action" should be "GUARDRAIL_INTERVENED"
    And the JSON response field "message.interveningGuardrail" should be "url-guardrail"
    And the JSON response field "message.actionReason" should be "Violation of url validity detected."
    And the JSON response field "message.direction" should be "REQUEST"
    And the response body should contain "assessments"
    And the JSON response field "message.assessments.invalidUrls[0]" should be "http://invalid-domain-test123.invalid/test"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get" until status 404

  # The response must match the expected error response recorded from the policy before a
  # change (resources/expected-error-responses), so a change a client could observe fails.
  Scenario: url-guardrail rejects a request containing an unreachable URL
    Given I generate a unique value from "compat-ug-bad" and store it as "apiName"
    And I generate a unique API version from "compat-ug-bad" and store it as "apiVersion"
    And I generate a unique API context from "/compat-ug-bad" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}        |
      | name                   | ${CTX:apiName}                   |
      | spec.displayName       | ${CTX:apiName}                   |
      | spec.version           | ${CTX:apiVersion}                |
      | spec.context           | ${CTX:apiContext}/$version       |
      | spec.upstream.main.url | http://testbench:3000            |
      | spec.operations        | [{"method":"GET","path":"/get"},{"method":"POST","path":"/validate","policies":[{"name":"url-guardrail","version":"v1","params":{"request":{"enabled":true,"jsonPath":"","timeout":5000}}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get" until status 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/validate" with body:
      """
      Check this URL: http://nonexistent-host-12345.invalid/test
      """
    Then the response status code should be 422
    And the response should match the expected error response "url-guardrail-request-invalid-url"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get" until status 404
