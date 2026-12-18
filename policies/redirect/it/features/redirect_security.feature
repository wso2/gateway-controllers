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

@redirect
Feature: Redirect policy and untrusted request input
  As an API developer
  I want the redirect target to come only from the API configuration
  So that a request cannot send clients somewhere else

  # Query parameters, headers, the body and encoded line breaks in a request, a trusted external
  # target, and credentials in the request.

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"

  # The query names the policy parameters. In Location, it stays a query after the configured
  # target.
  Scenario: Attempt to override the redirect destination using query parameters, headers, or request body
    Given I generate a unique value from "rd-override" and store it as "apiName"
    And I generate a unique API version from "rd-override" and store it as "apiVersion"
    And I generate a unique API context from "/rd-override" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000 |
      | spec.operations        | [{"method":"GET","path":"/go","policies":[{"name":"redirect","version":"v0","params":{"statusCode":302,"scheme":"https","hostname":"shop.example.org","path":{"mode":"full","value":"/fixed"}}}]},{"method":"POST","path":"/go","policies":[{"name":"redirect","version":"v0","params":{"statusCode":302,"scheme":"https","hostname":"shop.example.org","path":{"mode":"full","value":"/fixed"}}}]},{"method":"GET","path":"/plain"}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/plain" until status 200

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/go?hostname=other.example.net&scheme=http&port=8080&path=/other"
    Then the response status code should be 302
    And the response header "Location" should be "https://shop.example.org/fixed?hostname=other.example.net&scheme=http&port=8080&path=/other"

    When I set header "X-Redirect-Hostname" to "other.example.net"
    And I set header "X-Original-URL" to "https://other.example.net/other"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/go"
    Then the response status code should be 302
    And the response header "Location" should be "https://shop.example.org/fixed"

    When I clear all headers
    And I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/go" with body:
      """
      {"hostname":"other.example.net","scheme":"http","port":8080,"path":"/other"}
      """
    Then the response status code should be 302
    And the response header "Location" should be "https://shop.example.org/fixed"

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/plain" until status 404

  Scenario: Send a malicious Host, X-Forwarded-Host, or Forwarded header
    Given I generate a unique value from "rd-host-headers" and store it as "apiName"
    And I generate a unique API version from "rd-host-headers" and store it as "apiVersion"
    And I generate a unique API context from "/rd-host-headers" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000 |
      | spec.operations        | [{"method":"GET","path":"/go","policies":[{"name":"redirect","version":"v0","params":{"statusCode":302,"scheme":"https","hostname":"shop.example.org","path":{"mode":"full","value":"/fixed"}}}]},{"method":"GET","path":"/plain"}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/plain" until status 200

    When I set header "X-Forwarded-Host" to "other.example.net"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/go"
    Then the response status code should be 302
    And the response header "Location" should be "https://shop.example.org/fixed"

    When I clear all headers
    And I set header "Forwarded" to "host=other.example.net"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/go"
    Then the response status code should be 302
    And the response header "Location" should be "https://shop.example.org/fixed"

    When I clear all headers
    And I set request host to "other.example.net"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/go"
    Then the response status code should be 302
    And the response header "Location" should be "https://shop.example.org/fixed"

    When I reset the request
    And I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/plain" until status 404

  # Location carries the request query after the configured target, so the external URL stays a
  # query value.
  Scenario: Test open-redirect attempts by supplying an attacker-controlled external URL in request input
    Given I generate a unique value from "rd-external-url" and store it as "apiName"
    And I generate a unique API version from "rd-external-url" and store it as "apiVersion"
    And I generate a unique API context from "/rd-external-url" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000 |
      | spec.operations        | [{"method":"GET","path":"/go","policies":[{"name":"redirect","version":"v0","params":{"statusCode":302,"scheme":"https","hostname":"shop.example.org","path":{"mode":"full","value":"/landing"}}}]},{"method":"POST","path":"/go","policies":[{"name":"redirect","version":"v0","params":{"statusCode":302,"scheme":"https","hostname":"shop.example.org","path":{"mode":"full","value":"/landing"}}}]},{"method":"GET","path":"/plain"}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/plain" until status 200

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/go?next=https://other.example.net/"
    Then the response status code should be 302
    And the response header "Location" should be "https://shop.example.org/landing?next=https://other.example.net/"

    When I set header "Referer" to "https://other.example.net/"
    And I set header "X-Redirect-To" to "https://other.example.net/"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/go"
    Then the response status code should be 302
    And the response header "Location" should be "https://shop.example.org/landing"

    When I clear all headers
    And I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/go" with body:
      """
      {"returnTo":"https://other.example.net/"}
      """
    Then the response status code should be 302
    And the response header "Location" should be "https://shop.example.org/landing"

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/plain" until status 404

  Scenario: Configure a redirect to an external or sensitive domain intentionally
    Given I generate a unique value from "rd-trusted-domain" and store it as "apiName"
    And I generate a unique API version from "rd-trusted-domain" and store it as "apiVersion"
    And I generate a unique API context from "/rd-trusted-domain" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000 |
      | spec.operations        | [{"method":"GET","path":"/go","policies":[{"name":"redirect","version":"v0","params":{"statusCode":302,"scheme":"https","hostname":"partner.example.net","path":{"mode":"full","value":"/welcome"}}}]},{"method":"GET","path":"/plain"}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/plain" until status 200

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/go"
    Then the response status code should be 302
    And the response header "Location" should be "https://partner.example.net/welcome"

    When I set header "X-Redirect-To" to "https://other.example.net/"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/go"
    Then the response status code should be 302
    And the response header "Location" should be "https://partner.example.net/welcome"

    When I clear all headers
    And I set request host to "other.example.net"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/go"
    Then the response status code should be 302
    And the response header "Location" should be "https://partner.example.net/welcome"

    When I reset the request
    And I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/plain" until status 404

  # %0d%0a is an encoded line break. Decoded, it would end Location and start an X-Injected header.
  # The redirect of /kept/* sets no path, so Location keeps the path of the request.
  Scenario: Attempt CRLF/header-injection characters through redirect-related request values
    Given I generate a unique value from "rd-crlf" and store it as "apiName"
    And I generate a unique API version from "rd-crlf" and store it as "apiVersion"
    And I generate a unique API context from "/rd-crlf" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000 |
      | spec.operations        | [{"method":"GET","path":"/go","policies":[{"name":"redirect","version":"v0","params":{"statusCode":302,"scheme":"https","hostname":"shop.example.org","path":{"mode":"full","value":"/fixed"}}}]},{"method":"GET","path":"/kept/*","policies":[{"name":"redirect","version":"v0","params":{"statusCode":302,"scheme":"https","hostname":"shop.example.org"}}]},{"method":"GET","path":"/plain"}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/plain" until status 200

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/go?next=%0d%0aX-Injected:%20yes"
    Then the response status code should be 302
    And the response header "Location" should have only the value "https://shop.example.org/fixed?next=%0d%0aX-Injected:%20yes"
    And the response header "X-Injected" should not exist

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/kept/%0d%0aX-Injected:%20yes"
    Then the response status code should be 302
    And the response header "Location" should have only the value "https://shop.example.org${CTX:apiContext}/${CTX:apiVersion}/kept/%0d%0aX-Injected:%20yes"
    And the response header "X-Injected" should not exist

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/plain" until status 404

  # Only this request has the last path segment, since the operation is /secrets/*. The log event
  # steps wait for its line, so the checks of the whole logs run after the request is logged.
  Scenario: Inspect redirect responses and logs for sensitive query parameters, credentials, or tokens
    Given I generate a unique value from "rd-secrets" and store it as "apiName"
    And I generate a unique API version from "rd-secrets" and store it as "apiVersion"
    And I generate a unique API context from "/rd-secrets" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000 |
      | spec.operations        | [{"method":"POST","path":"/secrets/*","policies":[{"name":"redirect","version":"v0","params":{"statusCode":302,"scheme":"https","hostname":"shop.example.org","path":{"mode":"full","value":"/fixed"}}}]},{"method":"GET","path":"/plain"}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/plain" until status 200

    When I set header "Authorization" to "Bearer rd-hidden-bearer-0123"
    And I set header "Cookie" to "session=rd-hidden-cookie-0123"
    And I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/secrets/${CTX:apiName}" with body:
      """
      {"token":"rd-hidden-body-0123"}
      """
    Then the response status code should be 302
    And the response header "Location" should be "https://shop.example.org/fixed"
    And the response body should be empty
    And the "gateway-runtime" service log event containing "/secrets/${CTX:apiName}" should not contain "rd-hidden-bearer-0123"
    And the "gateway-runtime" service log event containing "/secrets/${CTX:apiName}" should not contain "rd-hidden-cookie-0123"
    And the "gateway-runtime" service log event containing "/secrets/${CTX:apiName}" should not contain "rd-hidden-body-0123"
    And the "gateway-runtime" service logs should not contain "rd-hidden-bearer-0123"
    And the "gateway-runtime" service logs should not contain "rd-hidden-cookie-0123"
    And the "gateway-runtime" service logs should not contain "rd-hidden-body-0123"
    And the "gateway-controller" service logs should not contain "rd-hidden-bearer-0123"
    And the "gateway-controller" service logs should not contain "rd-hidden-cookie-0123"
    And the "gateway-controller" service logs should not contain "rd-hidden-body-0123"

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/plain" until status 404
