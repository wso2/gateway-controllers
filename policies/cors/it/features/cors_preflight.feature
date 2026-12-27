# --------------------------------------------------------------------
# Copyright (c) 2026, Choreo Labs LLC. (https://choreolabs.com).
#
# Choreo Labs licenses this file to you under the Apache License,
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

@cors
Feature: CORS policy on preflight requests
  As an API developer
  I want the gateway to answer browser preflight requests for my API
  So that browsers send cross-origin requests only from allowed origins, with allowed methods and headers

  # Before some cross-origin requests, a browser sends a preflight: an OPTIONS request with an
  # Origin header, the method it wants to use in Access-Control-Request-Method, and the headers it
  # wants to send in Access-Control-Request-Headers. The policy answers a preflight itself with
  # 204 and an empty body. When the origin, the method and every header are allowed, the answer
  # carries the Access-Control-Allow-* headers; when any of them is not, it carries none, and the
  # browser blocks the request. The backend is the testbench service at port 3000, which answers
  # every request, OPTIONS included, with 200 and the request it received as JSON. So a 204 with
  # an empty body shows the policy answered and the backend was not called.

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"

  # COR01, COR29: The policy allows http://example.com, the methods GET and POST, and the
  # Content-Type header. A preflight from that origin for POST with Content-Type must be answered
  # by the policy with 204. Access-Control-Allow-Methods lists every allowed method, not only the
  # requested one, and Access-Control-Allow-Headers names the allowed header that was requested.
  Scenario: Allow a preflight for an allowed origin, method and header
    Given I generate a unique value from "cor-preflight-allowed" and store it as "apiName"
    And I generate a unique API version from "cor-preflight-allowed" and store it as "apiVersion"
    And I generate a unique API context from "/cor-preflight-allowed" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000      |
      | spec.policies          | [{"name":"cors","version":"v1","params":{"allowedOrigins":["http://example.com","https://*.example.com","http://localhost:5000"],"allowedMethods":["GET","POST"],"allowedHeaders":["Content-Type"],"exposedHeaders":["X-Content-Type-Options"]}}] |
      | spec.operations        | [{"method":"GET","path":"/items"},{"method":"OPTIONS","path":"/items"}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/items" until status 200

    When I set header "Origin" to "http://example.com"
    And I set header "Access-Control-Request-Method" to "POST"
    And I set header "Access-Control-Request-Headers" to "Content-Type"
    And I send a "OPTIONS" request to "${CTX:apiContext}/${CTX:apiVersion}/items"
    Then the response status code should be 204
    And the response body should be empty
    And the response header "Access-Control-Allow-Origin" should be "http://example.com"
    And the response header "Access-Control-Allow-Methods" should be "GET,POST"
    And the response header "Access-Control-Allow-Headers" should be "Content-Type"
    And the response header "Vary" should be "Origin"

    When I reset the request
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/items" until status 404

  # COR02, COR03, COR04, COR05: The policy allows http://example.com, the methods GET and POST,
  # and the Content-Type header. Each example breaks one of these: another origin, the PUT method,
  # the Authorization header, or two requested headers of which only one is allowed. The policy
  # must still answer with 204 and an empty body, but with no Access-Control-Allow-* header at
  # all, so the browser blocks the request. An allowed preflight is sent first on the same API, to
  # show the configuration does produce the Access-Control-Allow-* headers.
  Scenario Outline: Reject a preflight that asks for something not allowed (<case>)
    Given I generate a unique value from "cor-preflight-rejected-<key>" and store it as "apiName"
    And I generate a unique API version from "cor-preflight-rejected-<key>" and store it as "apiVersion"
    And I generate a unique API context from "/cor-preflight-rejected-<key>" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000      |
      | spec.policies          | [{"name":"cors","version":"v1","params":{"allowedOrigins":["http://example.com","https://*.example.com","http://localhost:5000"],"allowedMethods":["GET","POST"],"allowedHeaders":["Content-Type"],"exposedHeaders":["X-Content-Type-Options"]}}] |
      | spec.operations        | [{"method":"GET","path":"/items"},{"method":"OPTIONS","path":"/items"}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/items" until status 200

    When I set header "Origin" to "http://example.com"
    And I set header "Access-Control-Request-Method" to "POST"
    And I set header "Access-Control-Request-Headers" to "Content-Type"
    And I send a "OPTIONS" request to "${CTX:apiContext}/${CTX:apiVersion}/items"
    Then the response status code should be 204
    And the response header "Access-Control-Allow-Origin" should be "http://example.com"

    When I reset the request
    And I set header "Origin" to "<origin>"
    And I set header "Access-Control-Request-Method" to "<method>"
    And I set header "Access-Control-Request-Headers" to "<requestHeaders>"
    And I send a "OPTIONS" request to "${CTX:apiContext}/${CTX:apiVersion}/items"
    Then the response status code should be 204
    And the response body should be empty
    And the response header "Access-Control-Allow-Origin" should not exist
    And the response header "Access-Control-Allow-Methods" should not exist
    And the response header "Access-Control-Allow-Headers" should not exist

    When I reset the request
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/items" until status 404

    Examples:
      | case                           | key        | origin             | method | requestHeaders              |
      | origin not allowed             | origin     | http://evil.com    | GET    | Content-Type                |
      | method not allowed             | method     | http://example.com | PUT    | Content-Type                |
      | header not allowed             | header     | http://example.com | GET    | Authorization               |
      | one of two headers not allowed | one-of-two | http://example.com | GET    | Content-Type, Authorization |

  # COR06: A preflight may leave out Access-Control-Request-Headers when the request sends only
  # CORS-safelisted headers (such as Accept). A preflight from http://example.com for GET without
  # that header must still be allowed, with the origin and the methods. No header was requested,
  # so the answer names none in Access-Control-Allow-Headers.
  Scenario: Allow a preflight that requests no headers
    Given I generate a unique value from "cor-preflight-no-headers" and store it as "apiName"
    And I generate a unique API version from "cor-preflight-no-headers" and store it as "apiVersion"
    And I generate a unique API context from "/cor-preflight-no-headers" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000      |
      | spec.policies          | [{"name":"cors","version":"v1","params":{"allowedOrigins":["http://example.com"],"allowedMethods":["GET","POST"],"allowedHeaders":["Content-Type"]}}] |
      | spec.operations        | [{"method":"GET","path":"/items"},{"method":"OPTIONS","path":"/items"}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/items" until status 200

    When I set header "Origin" to "http://example.com"
    And I set header "Access-Control-Request-Method" to "GET"
    And I send a "OPTIONS" request to "${CTX:apiContext}/${CTX:apiVersion}/items"
    Then the response status code should be 204
    And the response body should be empty
    And the response header "Access-Control-Allow-Origin" should be "http://example.com"
    And the response header "Access-Control-Allow-Methods" should be "GET,POST"
    And the response header "Access-Control-Allow-Headers" should not exist
    And the response header "Vary" should be "Origin"

    When I reset the request
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/items" until status 404

  # COR07 (specific origins): An OPTIONS request without an Origin header does not come from a
  # browser's CORS check, so it is an ordinary request, like a GET. It must reach the backend, which
  # replies 200 with the method it received; the "method" field shows the reply came from the
  # backend. The policy allows specific origins only, so the response carries no
  # Access-Control-Allow-* headers. A GET from the allowed http://example.com is sent first, to show
  # the policy is active on this API and adds CORS headers for an allowed origin.
  # Known issue https://github.com/wso2/api-platform/issues/4785: today the policy answers every
  # OPTIONS request itself with 204 and an empty body, so the request never reaches the backend.
  @known-issue
  Scenario: Forward an OPTIONS request without an Origin header (specific origins)
    Given I generate a unique value from "cor-options-no-origin-specific" and store it as "apiName"
    And I generate a unique API version from "cor-options-no-origin-specific" and store it as "apiVersion"
    And I generate a unique API context from "/cor-options-no-origin-specific" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000      |
      | spec.policies          | [{"name":"cors","version":"v1","params":{"allowedOrigins":["http://example.com"],"allowedMethods":["GET","POST"],"allowedHeaders":["Content-Type"]}}] |
      | spec.operations        | [{"method":"GET","path":"/items"},{"method":"OPTIONS","path":"/items"}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/items" until status 200

    When I set header "Origin" to "http://example.com"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/items"
    Then the response status code should be 200
    And the response header "Access-Control-Allow-Origin" should be "http://example.com"

    When I reset the request
    And I send a "OPTIONS" request to "${CTX:apiContext}/${CTX:apiVersion}/items"
    Then the response status code should be 200
    And the JSON response field "method" should be "OPTIONS"
    And the response header "Access-Control-Allow-Origin" should not exist
    And the response header "Access-Control-Allow-Methods" should not exist
    And the response header "Access-Control-Allow-Headers" should not exist

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/items" until status 404

  # COR07 (every origin): An OPTIONS request without an Origin header does not come from a
  # browser's CORS check, so it is an ordinary request, like a GET. It must reach the backend, which
  # replies 200 with the method it received; the "method" field shows the reply came from the
  # backend. The policy allows every origin ("*"), so the response carries
  # Access-Control-Allow-Origin: *, as any response on this API does, which also shows the policy
  # ran. It must not carry Access-Control-Allow-Methods or Access-Control-Allow-Headers, which only
  # answer a preflight.
  # Known issue https://github.com/wso2/api-platform/issues/4785: today the policy answers every
  # OPTIONS request itself with 204 and an empty body, so the request never reaches the backend.
  @known-issue
  Scenario: Forward an OPTIONS request without an Origin header (every origin)
    Given I generate a unique value from "cor-options-no-origin-wildcard" and store it as "apiName"
    And I generate a unique API version from "cor-options-no-origin-wildcard" and store it as "apiVersion"
    And I generate a unique API context from "/cor-options-no-origin-wildcard" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000      |
      | spec.policies          | [{"name":"cors","version":"v1","params":{"allowedOrigins":["*"],"allowedMethods":["GET","POST"],"allowedHeaders":["Content-Type"]}}] |
      | spec.operations        | [{"method":"GET","path":"/items"},{"method":"OPTIONS","path":"/items"}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/items" until status 200

    When I send a "OPTIONS" request to "${CTX:apiContext}/${CTX:apiVersion}/items"
    Then the response status code should be 200
    And the JSON response field "method" should be "OPTIONS"
    And the response header "Access-Control-Allow-Origin" should be "*"
    And the response header "Access-Control-Allow-Methods" should not exist
    And the response header "Access-Control-Allow-Headers" should not exist

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/items" until status 404
