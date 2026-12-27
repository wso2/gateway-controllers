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
Feature: CORS policy settings
  As an API developer
  I want to tune which methods and headers browsers may use, credentials, preflight caching and forwarding
  So that the CORS answers of my API match how its web clients call it

  # A preflight is an OPTIONS request with Origin, Access-Control-Request-Method and, when the
  # request will send extra headers, Access-Control-Request-Headers. The policy answers it itself
  # with 204 and an empty body. When the origin, the method and the headers are allowed, the answer
  # carries the Access-Control-Allow-* headers; when any is not, it carries none. The one exception
  # is forwardPreflight, which sends a refused preflight on to the backend instead. The backend is
  # the testbench service at port 3000, which answers every request, OPTIONS included, with 200
  # and the request it received as JSON, so a reply with a "method" field came from the backend.

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"

  # COR30: allowedMethods is left out, so the policy allows its default methods: GET, POST, PUT,
  # DELETE and OPTIONS. A preflight for PUT must be allowed, and Access-Control-Allow-Methods must
  # name all five default methods. A preflight for PATCH, which is not in the list, must get no CORS
  # headers.
  Scenario: Allow only the default methods when allowedMethods is not set
    Given I generate a unique value from "cor-default-methods" and store it as "apiName"
    And I generate a unique API version from "cor-default-methods" and store it as "apiVersion"
    And I generate a unique API context from "/cor-default-methods" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000      |
      | spec.policies          | [{"name":"cors","version":"v1","params":{"allowedOrigins":["http://example.com"]}}] |
      | spec.operations        | [{"method":"GET","path":"/items"},{"method":"OPTIONS","path":"/items"}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/items" until status 200

    When I set header "Origin" to "http://example.com"
    And I set header "Access-Control-Request-Method" to "PUT"
    And I send a "OPTIONS" request to "${CTX:apiContext}/${CTX:apiVersion}/items"
    Then the response status code should be 204
    And the response header "Access-Control-Allow-Origin" should be "http://example.com"
    And the response header "Access-Control-Allow-Methods" should be "GET,POST,PUT,DELETE,OPTIONS"

    When I set header "Access-Control-Request-Method" to "PATCH"
    And I send a "OPTIONS" request to "${CTX:apiContext}/${CTX:apiVersion}/items"
    Then the response status code should be 204
    And the response header "Access-Control-Allow-Origin" should not exist
    And the response header "Access-Control-Allow-Methods" should not exist

    When I reset the request
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/items" until status 404

  # COR31: allowedMethods and allowedHeaders are both "*". A preflight for PATCH with two custom
  # headers must be allowed. Access-Control-Allow-Methods is "*", and Access-Control-Allow-Headers
  # repeats the headers the preflight asked for, exactly as they were sent.
  Scenario: Allow any method and any header with wildcards
    Given I generate a unique value from "cor-wildcard-methods" and store it as "apiName"
    And I generate a unique API version from "cor-wildcard-methods" and store it as "apiVersion"
    And I generate a unique API context from "/cor-wildcard-methods" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000      |
      | spec.policies          | [{"name":"cors","version":"v1","params":{"allowedOrigins":["http://example.com"],"allowedMethods":["*"],"allowedHeaders":["*"]}}] |
      | spec.operations        | [{"method":"GET","path":"/items"},{"method":"OPTIONS","path":"/items"}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/items" until status 200

    When I set header "Origin" to "http://example.com"
    And I set header "Access-Control-Request-Method" to "PATCH"
    And I set header "Access-Control-Request-Headers" to "X-Custom-A, X-Custom-B"
    And I send a "OPTIONS" request to "${CTX:apiContext}/${CTX:apiVersion}/items"
    Then the response status code should be 204
    And the response header "Access-Control-Allow-Origin" should be "http://example.com"
    And the response header "Access-Control-Allow-Methods" should be "*"
    And the response header "Access-Control-Allow-Headers" should be "X-Custom-A, X-Custom-B"

    When I reset the request
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/items" until status 404

  # COR32: allowCredentials is true, so the browser may send cookies and read the reply. Both the
  # answer to a preflight and the response to a GET from the allowed http://example.com must carry
  # Access-Control-Allow-Credentials: true.
  Scenario: Send Allow-Credentials on preflights and actual requests when credentials are allowed
    Given I generate a unique value from "cor-credentials" and store it as "apiName"
    And I generate a unique API version from "cor-credentials" and store it as "apiVersion"
    And I generate a unique API context from "/cor-credentials" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000      |
      | spec.policies          | [{"name":"cors","version":"v1","params":{"allowedOrigins":["http://example.com"],"allowedMethods":["GET","POST"],"allowedHeaders":["Content-Type"],"allowCredentials":true}}] |
      | spec.operations        | [{"method":"GET","path":"/items"},{"method":"OPTIONS","path":"/items"}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/items" until status 200

    When I set header "Origin" to "http://example.com"
    And I set header "Access-Control-Request-Method" to "POST"
    And I set header "Access-Control-Request-Headers" to "Content-Type"
    And I send a "OPTIONS" request to "${CTX:apiContext}/${CTX:apiVersion}/items"
    Then the response status code should be 204
    And the response header "Access-Control-Allow-Origin" should be "http://example.com"
    And the response header "Access-Control-Allow-Credentials" should be "true"

    When I reset the request
    And I set header "Origin" to "http://example.com"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/items"
    Then the response status code should be 200
    And the JSON response field "method" should be "GET"
    And the response header "Access-Control-Allow-Origin" should be "http://example.com"
    And the response header "Access-Control-Allow-Credentials" should be "true"

    When I reset the request
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/items" until status 404

  # COR33: maxAge tells the browser how many seconds it may reuse a preflight answer. When it is
  # set to 600, an allowed preflight must carry Access-Control-Max-Age: 600. When it is left out,
  # the answer must carry the default the policy definition declares, 3600.
  # Known issue https://github.com/wso2/api-platform/issues/4786: today, with maxAge left out, the
  # answer carries no Access-Control-Max-Age header at all.
  Scenario Outline: Tell the browser how long to cache a preflight answer (<case>)
    Given I generate a unique value from "cor-max-age-<key>" and store it as "apiName"
    And I generate a unique API version from "cor-max-age-<key>" and store it as "apiVersion"
    And I generate a unique API context from "/cor-max-age-<key>" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000      |
      | spec.policies          | [{"name":"cors","version":"v1","params":<params>}] |
      | spec.operations        | [{"method":"GET","path":"/items"},{"method":"OPTIONS","path":"/items"}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/items" until status 200

    When I set header "Origin" to "http://example.com"
    And I set header "Access-Control-Request-Method" to "GET"
    And I send a "OPTIONS" request to "${CTX:apiContext}/${CTX:apiVersion}/items"
    Then the response status code should be 204
    And the response header "Access-Control-Allow-Origin" should be "http://example.com"
    And the response header "Access-Control-Max-Age" should be "<maxAge>"

    When I reset the request
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/items" until status 404

    Examples: set
      | case            | key     | params                                                                          | maxAge |
      | set to 600      | set     | {"allowedOrigins":["http://example.com"],"allowedMethods":["GET"],"maxAge":600} | 600    |

    @known-issue
    Examples: left at default
      | case            | key     | params                                                             | maxAge |
      | left at default | default | {"allowedOrigins":["http://example.com"],"allowedMethods":["GET"]} | 3600   |

  # COR34: forwardPreflight is true. A preflight from http://evil.com, an origin that is not
  # allowed, must then be passed on to the backend instead of being answered by the policy: the
  # backend replies 200 with the method it received, and the gateway adds no CORS headers. An
  # allowed preflight on the same API is sent first: the policy still answers it itself, which
  # also shows the configuration produces CORS headers.
  Scenario: Forward a rejected preflight to the backend when forwardPreflight is on
    Given I generate a unique value from "cor-forward-on" and store it as "apiName"
    And I generate a unique API version from "cor-forward-on" and store it as "apiVersion"
    And I generate a unique API context from "/cor-forward-on" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000      |
      | spec.policies          | [{"name":"cors","version":"v1","params":{"allowedOrigins":["http://example.com"],"allowedMethods":["GET","POST"],"forwardPreflight":true}}] |
      | spec.operations        | [{"method":"GET","path":"/items"},{"method":"OPTIONS","path":"/items"}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/items" until status 200

    When I set header "Origin" to "http://example.com"
    And I set header "Access-Control-Request-Method" to "GET"
    And I send a "OPTIONS" request to "${CTX:apiContext}/${CTX:apiVersion}/items"
    Then the response status code should be 204
    And the response body should be empty
    And the response header "Access-Control-Allow-Origin" should be "http://example.com"

    When I set header "Origin" to "http://evil.com"
    And I send a "OPTIONS" request to "${CTX:apiContext}/${CTX:apiVersion}/items"
    Then the response status code should be 200
    And the JSON response field "method" should be "OPTIONS"
    And the response header "Access-Control-Allow-Origin" should not exist
    And the response header "Access-Control-Allow-Methods" should not exist

    When I reset the request
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/items" until status 404

  # COR34: forwardPreflight is false. A preflight from http://evil.com, an origin that is not
  # allowed, must be answered by the policy itself with 204, an empty body and no CORS headers;
  # the backend never sees it. An allowed preflight on the same API is sent first, to show the
  # configuration does produce CORS headers.
  Scenario: Answer a rejected preflight at the gateway when forwardPreflight is off
    Given I generate a unique value from "cor-forward-off" and store it as "apiName"
    And I generate a unique API version from "cor-forward-off" and store it as "apiVersion"
    And I generate a unique API context from "/cor-forward-off" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000      |
      | spec.policies          | [{"name":"cors","version":"v1","params":{"allowedOrigins":["http://example.com"],"allowedMethods":["GET","POST"],"forwardPreflight":false}}] |
      | spec.operations        | [{"method":"GET","path":"/items"},{"method":"OPTIONS","path":"/items"}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/items" until status 200

    When I set header "Origin" to "http://example.com"
    And I set header "Access-Control-Request-Method" to "GET"
    And I send a "OPTIONS" request to "${CTX:apiContext}/${CTX:apiVersion}/items"
    Then the response status code should be 204
    And the response body should be empty
    And the response header "Access-Control-Allow-Origin" should be "http://example.com"

    When I set header "Origin" to "http://evil.com"
    And I send a "OPTIONS" request to "${CTX:apiContext}/${CTX:apiVersion}/items"
    Then the response status code should be 204
    And the response body should be empty
    And the response header "Access-Control-Allow-Origin" should not exist
    And the response header "Access-Control-Allow-Methods" should not exist

    When I reset the request
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/items" until status 404
