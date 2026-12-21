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
Feature: CORS policy on actual requests
  As an API developer
  I want the gateway to add CORS headers to the responses of cross-origin requests
  So that browsers let allowed web pages read my API's responses, and no others

  # An actual request is any request that is not an OPTIONS preflight. The policy lets it through
  # to the backend and, when its Origin is allowed, adds the Access-Control-* headers to the
  # backend's response. The backend is the testbench service at port 3000. It replies with the
  # request it received as JSON ({"method","path","query","headers","body"}), so a "method" field
  # in the reply shows the request reached the backend. It never sends Access-Control-* or Vary
  # headers itself, so any such header on a response was added by the gateway.

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"

  # COR08, COR09, COR10: The policy allows http://example.com and exposes X-Custom-Header. A GET
  # from http://example.com must reach the backend and come back with the backend's reply, with
  # Access-Control-Allow-Origin set to that origin, Access-Control-Expose-Headers set to the
  # configured header, and Vary: Origin, which tells caches the reply depends on the origin.
  Scenario: Add CORS headers to the response of a GET from an allowed origin
    Given I generate a unique value from "cor-allowed-get" and store it as "apiName"
    And I generate a unique API version from "cor-allowed-get" and store it as "apiVersion"
    And I generate a unique API context from "/cor-allowed-get" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000      |
      | spec.policies          | [{"name":"cors","version":"v1","params":{"allowedOrigins":["http://example.com","https://*.example.com"],"allowedMethods":["GET","POST"],"exposedHeaders":["X-Custom-Header"]}}] |
      | spec.operations        | [{"method":"GET","path":"/items"}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/items" until status 200

    When I set header "Origin" to "http://example.com"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/items"
    Then the response status code should be 200
    And the JSON response field "method" should be "GET"
    And the response header "Access-Control-Allow-Origin" should be "http://example.com"
    And the response header "Access-Control-Expose-Headers" should be "X-Custom-Header"
    And the response header "Vary" should be "Origin"

    When I reset the request
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/items" until status 404

  # COR11: A GET from http://evil.com, an origin the policy does not allow, still reaches the
  # backend, but the response must carry no CORS headers, so the browser keeps the reply from the
  # page. A GET from the allowed http://example.com on the same API is sent first, to show the
  # policy does add the headers when the origin is allowed.
  Scenario: Add no CORS headers to the response of a GET from a disallowed origin
    Given I generate a unique value from "cor-disallowed-get" and store it as "apiName"
    And I generate a unique API version from "cor-disallowed-get" and store it as "apiVersion"
    And I generate a unique API context from "/cor-disallowed-get" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000      |
      | spec.policies          | [{"name":"cors","version":"v1","params":{"allowedOrigins":["http://example.com","https://*.example.com"],"allowedMethods":["GET","POST"],"exposedHeaders":["X-Custom-Header"],"allowCredentials":true}}] |
      | spec.operations        | [{"method":"GET","path":"/items"}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/items" until status 200

    When I set header "Origin" to "http://example.com"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/items"
    Then the response status code should be 200
    And the response header "Access-Control-Allow-Origin" should be "http://example.com"
    And the response header "Access-Control-Allow-Credentials" should be "true"
    And the response header "Access-Control-Expose-Headers" should be "X-Custom-Header"
    And the response header "Vary" should be "Origin"

    When I set header "Origin" to "http://evil.com"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/items"
    Then the response status code should be 200
    And the JSON response field "method" should be "GET"
    And the response header "Access-Control-Allow-Origin" should not exist
    And the response header "Access-Control-Allow-Credentials" should not exist
    And the response header "Access-Control-Expose-Headers" should not exist
    And the response header "Vary" should not exist

    When I reset the request
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/items" until status 404

  # COR12: The policy allows a list of specific origins. A GET without an Origin header is not a
  # cross-origin request, so it reaches the backend and the response carries no CORS headers. A
  # GET from the allowed http://example.com on the same API is sent first, to show the policy
  # does add the headers when an allowed origin is sent.
  Scenario: Add no CORS headers to the response of a GET without an Origin header
    Given I generate a unique value from "cor-no-origin" and store it as "apiName"
    And I generate a unique API version from "cor-no-origin" and store it as "apiVersion"
    And I generate a unique API context from "/cor-no-origin" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000      |
      | spec.policies          | [{"name":"cors","version":"v1","params":{"allowedOrigins":["http://example.com","https://*.example.com"],"allowedMethods":["GET","POST"],"exposedHeaders":["X-Custom-Header"],"allowCredentials":true}}] |
      | spec.operations        | [{"method":"GET","path":"/items"}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/items" until status 200

    When I set header "Origin" to "http://example.com"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/items"
    Then the response status code should be 200
    And the response header "Access-Control-Allow-Origin" should be "http://example.com"
    And the response header "Access-Control-Allow-Credentials" should be "true"
    And the response header "Access-Control-Expose-Headers" should be "X-Custom-Header"
    And the response header "Vary" should be "Origin"

    # Drops the Origin header set above; the basic auth header stays.
    When I reset the request
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/items"
    Then the response status code should be 200
    And the JSON response field "method" should be "GET"
    And the response header "Access-Control-Allow-Origin" should not exist
    And the response header "Access-Control-Allow-Credentials" should not exist
    And the response header "Access-Control-Expose-Headers" should not exist
    And the response header "Vary" should not exist

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/items" until status 404

  # COR13, COR14: The policy allows every origin ("*"). A GET from any origin, and a GET with no
  # Origin header at all, must both get Access-Control-Allow-Origin: *. With "*" the reply is the
  # same for every origin, so the policy must not add Vary: Origin. The "*" on the same response
  # shows the policy ran, so the missing Vary comes from the policy.
  Scenario: Allow every origin with a wildcard, with or without an Origin header
    Given I generate a unique value from "cor-wildcard" and store it as "apiName"
    And I generate a unique API version from "cor-wildcard" and store it as "apiVersion"
    And I generate a unique API context from "/cor-wildcard" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000      |
      | spec.policies          | [{"name":"cors","version":"v1","params":{"allowedOrigins":["*"],"allowedMethods":["GET","POST"]}}] |
      | spec.operations        | [{"method":"GET","path":"/items"}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/items" until status 200

    When I set header "Origin" to "http://anysite.com"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/items"
    Then the response status code should be 200
    And the JSON response field "method" should be "GET"
    And the response header "Access-Control-Allow-Origin" should be "*"
    And the response header "Vary" should not exist

    When I reset the request
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/items"
    Then the response status code should be 200
    And the JSON response field "method" should be "GET"
    And the response header "Access-Control-Allow-Origin" should be "*"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/items" until status 404

  # COR15: A browser sends a preflight before a cross-origin POST or PUT. A preflight from
  # http://example.com asking for POST (or PUT) is allowed: 204 with Access-Control-Allow-Origin.
  # The actual request that follows must reach the backend with its method unchanged, and its
  # response must carry the CORS headers too.
  Scenario Outline: Forward an actual request after an allowed preflight (<case>)
    Given I generate a unique value from "cor-after-preflight-<key>" and store it as "apiName"
    And I generate a unique API version from "cor-after-preflight-<key>" and store it as "apiVersion"
    And I generate a unique API context from "/cor-after-preflight-<key>" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000      |
      | spec.policies          | [{"name":"cors","version":"v1","params":{"allowedOrigins":["http://example.com"],"allowedMethods":["GET","POST","PUT"],"allowedHeaders":["Content-Type"]}}] |
      | spec.operations        | [{"method":"GET","path":"/items"},{"method":"POST","path":"/items"},{"method":"PUT","path":"/items"},{"method":"OPTIONS","path":"/items"}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/items" until status 200

    When I set header "Origin" to "http://example.com"
    And I set header "Access-Control-Request-Method" to "<method>"
    And I set header "Access-Control-Request-Headers" to "Content-Type"
    And I send a "OPTIONS" request to "${CTX:apiContext}/${CTX:apiVersion}/items"
    Then the response status code should be 204
    And the response header "Access-Control-Allow-Origin" should be "http://example.com"

    # Drops the preflight's Access-Control-Request-* headers; the actual request sends Origin and
    # Content-Type (the basic auth header stays).
    When I reset the request
    And I set header "Origin" to "http://example.com"
    And I set header "Content-Type" to "application/json"
    And I send a "<method>" request to "${CTX:apiContext}/${CTX:apiVersion}/items" with body:
      """
      {"name":"cor"}
      """
    Then the response status code should be 200
    And the JSON response field "method" should be "<method>"
    And the JSON response field "body" should be:
      """
      {"name":"cor"}
      """
    And the response header "Access-Control-Allow-Origin" should be "http://example.com"
    And the response header "Vary" should be "Origin"

    When I reset the request
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/items" until status 404

    Examples:
      | case | key  | method |
      | POST | post | POST   |
      | PUT  | put  | PUT    |

  # COR16: The backend answers 404 and then 500 (the testbench answers the status given in its
  # statusCode query parameter). A browser only lets the page read an error reply that carries
  # CORS headers, so both error responses must still carry them. The "query" field shows each
  # reply came from the backend and not from the gateway.
  Scenario: Add CORS headers to error responses from the backend
    Given I generate a unique value from "cor-backend-error" and store it as "apiName"
    And I generate a unique API version from "cor-backend-error" and store it as "apiVersion"
    And I generate a unique API context from "/cor-backend-error" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000      |
      | spec.policies          | [{"name":"cors","version":"v1","params":{"allowedOrigins":["http://example.com"],"allowedMethods":["GET","POST"],"exposedHeaders":["X-Custom-Header"]}}] |
      | spec.operations        | [{"method":"GET","path":"/items"}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/items" until status 200

    When I set header "Origin" to "http://example.com"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/items?statusCode=404"
    Then the response status code should be 404
    And the JSON response field "query" should be "statusCode=404"
    And the response header "Access-Control-Allow-Origin" should be "http://example.com"
    And the response header "Access-Control-Expose-Headers" should be "X-Custom-Header"
    And the response header "Vary" should be "Origin"

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/items?statusCode=500"
    Then the response status code should be 500
    And the JSON response field "query" should be "statusCode=500"
    And the response header "Access-Control-Allow-Origin" should be "http://example.com"
    And the response header "Access-Control-Expose-Headers" should be "X-Custom-Header"
    And the response header "Vary" should be "Origin"

    When I reset the request
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/items" until status 404
