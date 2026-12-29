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
Feature: CORS policy origin matching
  As an API developer
  I want the gateway to match the Origin header exactly against the origins I allow
  So that only the web pages I listed can read my API's responses, and no lookalike origin can

  # allowedOrigins accepts three forms. An exact origin (https://example.com) matches only itself;
  # letter case should not matter (RFC 6454). A subdomain wildcard (https://*.example.com) matches
  # any subdomain, at any depth, with the same scheme and port, but not the bare domain. A value
  # with regular expression characters (\ ^ $ | ? * + ( ) { }) is a Go regular expression that must match the whole origin.
  #
  # Most scenarios send a GET, the simplest cross-origin request: an allowed origin gets
  # Access-Control-Allow-Origin set to that origin, and a rejected one gets no CORS headers while
  # its request still reaches the backend. The backend is the testbench service at port 3000,
  # which replies with the request it received as JSON and never sends CORS headers itself.

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"

  # COR18, COR19, COR20: The policy allows the exact origin https://example.com. Each example
  # sends an origin that differs from it in one way: scheme, port, a trailing slash, or a lookalike
  # host that contains it or ends with it. The policy must not treat any of them as allowed, so the
  # response carries no CORS headers. A GET from https://example.com on the same API is sent first,
  # to show the policy does allow the exact origin.
  Scenario Outline: Reject an origin that is not exactly the allowed one (<case>)
    Given I generate a unique value from "cor-exact-<key>" and store it as "apiName"
    And I generate a unique API version from "cor-exact-<key>" and store it as "apiVersion"
    And I generate a unique API context from "/cor-exact-<key>" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000      |
      | spec.policies          | [{"name":"cors","version":"v1","params":{"allowedOrigins":["https://example.com"],"allowedMethods":["GET","POST"]}}] |
      | spec.operations        | [{"method":"GET","path":"/items"}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/items" until status 200

    When I set header "Origin" to "https://example.com"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/items"
    Then the response status code should be 200
    And the response header "Access-Control-Allow-Origin" should be "https://example.com"
    And the response header "Vary" should be "Origin"

    When I set header "Origin" to "<origin>"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/items"
    Then the response status code should be 200
    And the JSON response field "method" should be "GET"
    And the response header "Access-Control-Allow-Origin" should not exist
    And the response header "Vary" should not exist

    When I reset the request
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/items" until status 404

    Examples:
      | case                      | key    | origin                      |
      | other scheme              | scheme | http://example.com          |
      | other port                | port   | https://example.com:8443    |
      | trailing slash            | slash  | https://example.com/        |
      | extra domain after host   | after  | https://example.com.evil.io |
      | extra letters before host | before | https://evilexample.com     |

  # COR17: The scheme and the host of an origin do not depend on letter case (RFC 6454, section 4),
  # so an origin that differs from an allowed one only in letter case is the same origin and must
  # be allowed. One example sends an upper-case origin; the other allows an origin written with a
  # capital letter and sends it in lower case, as a browser always does. The response must carry
  # Vary: Origin and Access-Control-Allow-Origin set to the origin exactly as the request sent it,
  # because the browser compares that header with its own origin character by character.
  # Known issue https://github.com/wso2/api-platform/issues/4796: today the policy compares origins
  # with letter case, so neither request gets CORS headers.
  @known-issue
  Scenario Outline: Allow an origin that differs from the allowed one only in letter case (<case>)
    Given I generate a unique value from "cor-case-<key>" and store it as "apiName"
    And I generate a unique API version from "cor-case-<key>" and store it as "apiVersion"
    And I generate a unique API context from "/cor-case-<key>" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000      |
      | spec.policies          | [{"name":"cors","version":"v1","params":{"allowedOrigins":["<allowed>"],"allowedMethods":["GET","POST"]}}] |
      | spec.operations        | [{"method":"GET","path":"/items"}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/items" until status 200

    When I set header "Origin" to "<origin>"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/items"
    Then the response status code should be 200
    And the JSON response field "method" should be "GET"
    And the response header "Access-Control-Allow-Origin" should be "<origin>"
    And the response header "Vary" should be "Origin"

    When I reset the request
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/items" until status 404

    Examples:
      | case                            | key           | allowed             | origin              |
      | upper case in the request       | request       | https://example.com | https://EXAMPLE.COM |
      | upper case in the configuration | configuration | https://Example.com | https://example.com |

  # COR21, COR23: The policy allows the subdomain wildcard https://*.example.com. A subdomain one
  # level deep and one two levels deep must both be allowed: the response echoes the origin in
  # Access-Control-Allow-Origin and adds Vary: Origin, because the answer depends on the origin.
  Scenario Outline: Allow a subdomain of a wildcard origin (<case>)
    Given I generate a unique value from "cor-wildcard-allowed-<key>" and store it as "apiName"
    And I generate a unique API version from "cor-wildcard-allowed-<key>" and store it as "apiVersion"
    And I generate a unique API context from "/cor-wildcard-allowed-<key>" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000      |
      | spec.policies          | [{"name":"cors","version":"v1","params":{"allowedOrigins":["https://*.example.com"],"allowedMethods":["GET","POST"]}}] |
      | spec.operations        | [{"method":"GET","path":"/items"}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/items" until status 200

    When I set header "Origin" to "<origin>"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/items"
    Then the response status code should be 200
    And the response header "Access-Control-Allow-Origin" should be "<origin>"
    And the response header "Vary" should be "Origin"

    When I reset the request
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/items" until status 404

    Examples:
      | case       | key | origin                  |
      | one level  | one | https://app.example.com |
      | two levels | two | https://a.b.example.com |

  # COR22, COR24: The policy allows the subdomain wildcard https://*.example.com. The bare domain,
  # a subdomain over http, and a subdomain with a port are not covered by it, so the response must
  # carry no CORS headers. A GET from https://app.example.com on the same API is sent first, to
  # show the wildcard does allow a matching subdomain.
  Scenario Outline: Reject an origin that a wildcard origin does not cover (<case>)
    Given I generate a unique value from "cor-wildcard-rejected-<key>" and store it as "apiName"
    And I generate a unique API version from "cor-wildcard-rejected-<key>" and store it as "apiVersion"
    And I generate a unique API context from "/cor-wildcard-rejected-<key>" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000      |
      | spec.policies          | [{"name":"cors","version":"v1","params":{"allowedOrigins":["https://*.example.com"],"allowedMethods":["GET","POST"]}}] |
      | spec.operations        | [{"method":"GET","path":"/items"}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/items" until status 200

    When I set header "Origin" to "https://app.example.com"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/items"
    Then the response status code should be 200
    And the response header "Access-Control-Allow-Origin" should be "https://app.example.com"
    And the response header "Vary" should be "Origin"

    When I set header "Origin" to "<origin>"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/items"
    Then the response status code should be 200
    And the JSON response field "method" should be "GET"
    And the response header "Access-Control-Allow-Origin" should not exist
    And the response header "Vary" should not exist

    When I reset the request
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/items" until status 404

    Examples:
      | case                | key    | origin                       |
      | bare domain         | apex   | https://example.com          |
      | subdomain over http | scheme | http://app.example.com       |
      | subdomain with port | port   | https://app.example.com:8443 |

  # COR25: The policy allows https://*.example.com:8443, a subdomain wildcard with a port. A
  # subdomain on that port must be allowed. The same subdomain without the port must not be,
  # since a wildcard matches only the port it names.
  Scenario: Allow a subdomain on the port a wildcard origin names
    Given I generate a unique value from "cor-wildcard-port" and store it as "apiName"
    And I generate a unique API version from "cor-wildcard-port" and store it as "apiVersion"
    And I generate a unique API context from "/cor-wildcard-port" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000      |
      | spec.policies          | [{"name":"cors","version":"v1","params":{"allowedOrigins":["https://*.example.com:8443"],"allowedMethods":["GET","POST"]}}] |
      | spec.operations        | [{"method":"GET","path":"/items"}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/items" until status 200

    When I set header "Origin" to "https://app.example.com:8443"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/items"
    Then the response status code should be 200
    And the response header "Access-Control-Allow-Origin" should be "https://app.example.com:8443"
    And the response header "Vary" should be "Origin"

    When I set header "Origin" to "https://app.example.com"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/items"
    Then the response status code should be 200
    And the JSON response field "method" should be "GET"
    And the response header "Access-Control-Allow-Origin" should not exist
    And the response header "Vary" should not exist

    When I reset the request
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/items" until status 404

  # COR26 (any port): The policy allows the regular expression http://localhost:[0-9]+, which
  # matches a local development server on any port. A preflight from http://localhost:5173 must be
  # allowed: 204 with the origin echoed and every allowed method listed.
  Scenario: Allow a preflight from an origin that matches a regular expression (any port)
    Given I generate a unique value from "cor-regex-localhost" and store it as "apiName"
    And I generate a unique API version from "cor-regex-localhost" and store it as "apiVersion"
    And I generate a unique API context from "/cor-regex-localhost" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000      |
      | spec.policies          | [{"name":"cors","version":"v1","params":{"allowedOrigins":["http://example.com","https://*.example.com","http://localhost:[0-9]+"],"allowedMethods":["GET","POST"],"allowedHeaders":["Content-Type"]}}] |
      | spec.operations        | [{"method":"GET","path":"/items"},{"method":"OPTIONS","path":"/items"}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/items" until status 200

    When I set header "Origin" to "http://localhost:5173"
    And I set header "Access-Control-Request-Method" to "POST"
    And I set header "Access-Control-Request-Headers" to "Content-Type"
    And I send a "OPTIONS" request to "${CTX:apiContext}/${CTX:apiVersion}/items"
    Then the response status code should be 204
    And the response header "Access-Control-Allow-Origin" should be "http://localhost:5173"
    And the response header "Access-Control-Allow-Methods" should be "GET,POST"

    When I reset the request
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/items" until status 404

  # COR26 (escaped dots): The policy allows the regular expression ^https://[^.]+\.example\.com$,
  # where "\." is a literal dot. The "\\\\." in the table cell reaches the policy as "\." (Gherkin
  # turns "\\" into "\", then YAML does the same), so this also checks that a backslash survives API
  # deployment. A preflight from https://app.example.com must be allowed. A preflight from
  # https://appXexample.com must be rejected (204 with no CORS headers): it would match only if the
  # "\." had arrived as ".", which matches any character.
  Scenario: Match a regular expression origin (escaped dots)
    Given I generate a unique value from "cor-regex-escaped" and store it as "apiName"
    And I generate a unique API version from "cor-regex-escaped" and store it as "apiVersion"
    And I generate a unique API context from "/cor-regex-escaped" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000      |
      | spec.policies          | [{"name":"cors","version":"v1","params":{"allowedOrigins":["http://example.com","^https://[^.]+\\\\.example\\\\.com$","http://localhost:5000"],"allowedMethods":["GET","POST"],"allowedHeaders":["Content-Type"],"exposedHeaders":["X-Content-Type-Options"]}}] |
      | spec.operations        | [{"method":"GET","path":"/items"},{"method":"OPTIONS","path":"/items"}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/items" until status 200

    When I set header "Origin" to "https://app.example.com"
    And I set header "Access-Control-Request-Method" to "GET"
    And I set header "Access-Control-Request-Headers" to "Content-Type"
    And I send a "OPTIONS" request to "${CTX:apiContext}/${CTX:apiVersion}/items"
    Then the response status code should be 204
    And the response header "Access-Control-Allow-Origin" should be "https://app.example.com"
    And the response header "Access-Control-Allow-Methods" should be "GET,POST"
    And the response header "Access-Control-Allow-Headers" should be "Content-Type"

    When I set header "Origin" to "https://appXexample.com"
    And I send a "OPTIONS" request to "${CTX:apiContext}/${CTX:apiVersion}/items"
    Then the response status code should be 204
    And the response header "Access-Control-Allow-Origin" should not exist
    And the response header "Access-Control-Allow-Methods" should not exist
    And the response header "Access-Control-Allow-Headers" should not exist

    When I reset the request
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/items" until status 404

  # A regular expression origin gets the same response headers on a GET as an exact origin: the
  # echoed origin, Vary: Origin, Access-Control-Allow-Credentials and Access-Control-Expose-Headers.
  # The expression is ^https://[^.]+\.example\.com$, where "\." is a literal dot.
  Scenario: Add every configured CORS header for an origin that matches a regular expression
    Given I generate a unique value from "cor-regex-headers" and store it as "apiName"
    And I generate a unique API version from "cor-regex-headers" and store it as "apiVersion"
    And I generate a unique API context from "/cor-regex-headers" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000      |
      | spec.policies          | [{"name":"cors","version":"v1","params":{"allowedOrigins":["http://example.com","^https://[^.]+\\\\.example\\\\.com$"],"allowedMethods":["GET","POST"],"allowedHeaders":["Content-Type"],"exposedHeaders":["X-Custom-Header"],"allowCredentials":true}}] |
      | spec.operations        | [{"method":"GET","path":"/items"}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/items" until status 200

    When I set header "Origin" to "https://app.example.com"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/items"
    Then the response status code should be 200
    And the response header "Access-Control-Allow-Origin" should be "https://app.example.com"
    And the response header "Vary" should be "Origin"
    And the response header "Access-Control-Allow-Credentials" should be "true"
    And the response header "Access-Control-Expose-Headers" should be "X-Custom-Header"

    When I reset the request
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/items" until status 404

  # COR27: The policy allows the regular expression https://[a-z]+-[0-9]+[.]regex[.]example[.]org,
  # written with "[.]" for a literal dot. A GET from https://qa-1.regex.example.org must be
  # allowed. A GET from https://qa-1.regex.example.org.evil.io, which only starts with an allowed
  # origin, must get no CORS headers: the expression must match the whole origin, not a part of it.
  Scenario: Match a regular expression origin against the whole origin
    Given I generate a unique value from "cor-regex-whole" and store it as "apiName"
    And I generate a unique API version from "cor-regex-whole" and store it as "apiVersion"
    And I generate a unique API context from "/cor-regex-whole" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000      |
      | spec.policies          | [{"name":"cors","version":"v1","params":{"allowedOrigins":["http://example.com","https://[a-z]+-[0-9]+[.]regex[.]example[.]org"],"allowedMethods":["GET","POST"]}}] |
      | spec.operations        | [{"method":"GET","path":"/items"}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/items" until status 200

    When I set header "Origin" to "https://qa-1.regex.example.org"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/items"
    Then the response status code should be 200
    And the response header "Access-Control-Allow-Origin" should be "https://qa-1.regex.example.org"
    And the response header "Vary" should be "Origin"

    When I set header "Origin" to "https://qa-1.regex.example.org.evil.io"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/items"
    Then the response status code should be 200
    And the JSON response field "method" should be "GET"
    And the response header "Access-Control-Allow-Origin" should not exist
    And the response header "Vary" should not exist

    When I reset the request
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/items" until status 404

  # COR28: https://(broken.example.com contains "(", so the policy reads it as a regular
  # expression, but it does not compile. Instead of refusing the configuration, the policy matches
  # the value as an exact origin, as policy v1.0.2 did, so the API deploys. A GET from that exact
  # string must be allowed, and so must a GET from the other configured origin, http://example.com.
  # A GET from https://(brokenXexample.com must get no CORS headers: it shows the dots are matched
  # as dots, and that the broken entry does not allow every origin.
  Scenario: Match an origin that is not a valid regular expression literally
    Given I generate a unique value from "cor-invalid-regex" and store it as "apiName"
    And I generate a unique API version from "cor-invalid-regex" and store it as "apiVersion"
    And I generate a unique API context from "/cor-invalid-regex" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000      |
      | spec.policies          | [{"name":"cors","version":"v1","params":{"allowedOrigins":["https://(broken.example.com","http://example.com"],"allowedMethods":["GET","POST"]}}] |
      | spec.operations        | [{"method":"GET","path":"/items"}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/items" until status 200

    When I set header "Origin" to "https://(broken.example.com"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/items"
    Then the response status code should be 200
    And the response header "Access-Control-Allow-Origin" should be "https://(broken.example.com"

    When I set header "Origin" to "http://example.com"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/items"
    Then the response status code should be 200
    And the response header "Access-Control-Allow-Origin" should be "http://example.com"

    When I set header "Origin" to "https://(brokenXexample.com"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/items"
    Then the response status code should be 200
    And the JSON response field "method" should be "GET"
    And the response header "Access-Control-Allow-Origin" should not exist
    And the response header "Vary" should not exist

    When I reset the request
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/items" until status 404
