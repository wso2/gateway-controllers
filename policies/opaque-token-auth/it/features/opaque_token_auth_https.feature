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

# The scenario uses the main block's ota-tls-* providers, which only this runner uses. They call
# the gateway's own HTTPS listener, which forwards to the fault-injection service through a proxy
# API the scenario deploys at the fixed context the providers name.
@opaque-token-auth-https
Feature: Opaque token auth verifies the introspection endpoint's certificate
  As an API developer
  I want the gateway to refuse an introspection endpoint whose certificate it cannot verify
  So that tokens are never checked by a server the gateway has not authenticated

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"

  # OTA15: An HTTPS endpoint with an untrusted self-signed certificate fails closed with 401,
  # including with a certificatePath CA that did not issue it, and succeeds with skipTlsVerify.
  Scenario: Introspection over HTTPS fails closed unless the certificate is verified or skipped
    Given I generate a unique value from "ota-https" and store it as "apiName"
    And I generate a unique API version from "ota-https" and store it as "apiVersion"
    And I generate a unique API context from "/ota-https" and store it as "apiContext"
    And I generate a unique value from "otatok" and store it as "token"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ota-tls-proxy |
      | spec.displayName       | ota-tls-proxy |
      | spec.version           | v1.0 |
      | spec.context           | /ota-tls-proxy/$version |
      | spec.upstream.main.url | http://testbench:3026 |
      | spec.operations        | [{"method":"GET","path":"/testbench/health"},{"method":"POST","path":"/{block}/{id}/{partition}/introspect/{name}"}] |
    Then the resource creation response should indicate successful deployment
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000 |
      | spec.operations        | [{"method":"GET","path":"/get"},{"method":"GET","path":"/untrusted","policies":[{"name":"opaque-token-auth","version":"v1","params":{"issuers":["ota-tls-untrusted"]}}]},{"method":"GET","path":"/wrong-ca","policies":[{"name":"opaque-token-auth","version":"v1","params":{"issuers":["ota-tls-wrong-ca"]}}]},{"method":"GET","path":"/skip","policies":[{"name":"opaque-token-auth","version":"v1","params":{"issuers":["ota-tls-skip"]}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "/ota-tls-proxy/v1.0/testbench/health" until status 200
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get" until status 200

    When I send a "PUT" request to the "fault-injection" service at "/test/scripts/ota-tls-untrusted" with body:
      """
      {"forwardPort":3010,"steps":[]}
      """
    Then the response status code should be 200
    When I send a "PUT" request to the "capture" service at "/test/responses?path=/introspect/ota-tls-untrusted" with body:
      """
      {"status":200,"contentType":"application/json","body":"{\"active\":true,\"sub\":\"ota-user\"}"}
      """
    Then the response status code should be 200
    When I send a "PUT" request to the "fault-injection" service at "/test/scripts/ota-tls-wrong-ca" with body:
      """
      {"forwardPort":3010,"steps":[]}
      """
    Then the response status code should be 200
    When I send a "PUT" request to the "capture" service at "/test/responses?path=/introspect/ota-tls-wrong-ca" with body:
      """
      {"status":200,"contentType":"application/json","body":"{\"active\":true,\"sub\":\"ota-user\"}"}
      """
    Then the response status code should be 200
    When I send a "PUT" request to the "fault-injection" service at "/test/scripts/ota-tls-skip" with body:
      """
      {"forwardPort":3010,"steps":[]}
      """
    Then the response status code should be 200
    When I send a "PUT" request to the "capture" service at "/test/responses?path=/introspect/ota-tls-skip" with body:
      """
      {"status":200,"contentType":"application/json","body":"{\"active\":true,\"sub\":\"ota-user\"}"}
      """
    Then the response status code should be 200

    When I clear all headers
    And I set header "Authorization" to "Bearer ${CTX:token}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/untrusted"
    Then the response status code should be 401
    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/wrong-ca"
    Then the response status code should be 401
    When I send a "GET" request to the "fault-injection" service at "/test/scripts/ota-tls-untrusted"
    Then the JSON response field "received" should be 0
    When I send a "GET" request to the "fault-injection" service at "/test/scripts/ota-tls-wrong-ca"
    Then the JSON response field "received" should be 0

    When I clear all headers
    And I set header "Authorization" to "Bearer ${CTX:token}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/skip"
    Then the response status code should be 200
    When I send a "GET" request to the "fault-injection" service at "/test/scripts/ota-tls-skip"
    Then the JSON response field "received" should be 1

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I delete the API "ota-tls-proxy"
    Then the response should be successful
