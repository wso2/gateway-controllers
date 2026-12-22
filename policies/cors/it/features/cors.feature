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
# KIND, either express or implied. See the License for the
# specific language governing permissions and limitations
# under the License.
# --------------------------------------------------------------------

@cors
Feature: CORS policy behavior
  As an API developer
  I want CORS policy decisions to control cross-origin requests
  So that allowed requests receive the correct headers and disallowed requests do not

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"


  Scenario: Simple GET from allowed origin gets Allow-Credentials header
    Given I generate a unique value from "cors-9" and store it as "apiName9"
    And I generate a unique API context from "/cors-9" and store it as "apiContext9"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}        |
      | name                   | ${CTX:apiName9}                  |
      | spec.displayName       | CORS Simple Request API           |
      | spec.version           | v1.0                              |
      | spec.context           | ${CTX:apiContext9}/$version      |
      | spec.upstream.main.url | http://testbench:3000/api/v1     |
      | spec.policies          | [{"name":"cors","version":"v1","params":{"allowedOrigins":["http://example.com","https://*.example.com"],"allowedMethods":["GET","POST"],"allowedHeaders":["Content-Type"],"exposedHeaders":["X-Custom-Header"],"allowCredentials":true}}] |
      | spec.operations        | [{"method":"GET","path":"/{country_code}/{city}"},{"method":"GET","path":"/alerts/active"}] |
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext9}/v1.0/test/test" until status 200

    When I set header "Origin" to "http://example.com"
    And I send a "GET" request to "${CTX:apiContext9}/v1.0/us/seattle"
    Then the response status code should be 200
    And the response header "Access-Control-Allow-Credentials" should be "true"
    When I delete the API "${CTX:apiName9}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext9}/v1.0/test/test" until status 404
