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
Feature: Redirect policy configuration validation
  As an API developer
  I want an invalid redirect configuration rejected when I create the API
  So that clients are never sent to a broken target

  # Configurations rejected when the API is created, from the parameter schema of the policy. Each
  # one has a single fault, and the error names the faulty parameter.

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"

  Scenario Outline: Configure a missing or empty redirect location (<case>)
    Given I generate a unique value from "rd-empty-<key>" and store it as "apiName"
    And I generate a unique API version from "rd-empty-<key>" and store it as "apiVersion"
    And I generate a unique API context from "/rd-empty-<key>" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000 |
      | spec.operations        | [{"method":"GET","path":"/go","policies":[{"name":"redirect","version":"v0","params":<params>}]}] |
    Then the response status code should be 400
    And the response should be valid JSON
    And the JSON response field "status" should be "error"
    And the response body should contain "Configuration validation failed"
    And the response body should contain "<field>"

    Examples:
      | case             | key  | field             | params                                                                        |
      | empty hostname   | host | params.hostname   | {"scheme":"https","hostname":""}                                              |
      | empty path value | path | params.path.value | {"scheme":"https","hostname":"example.org","path":{"mode":"full","value":""}} |

  Scenario Outline: Configure an unsupported or invalid redirect status code (<case>)
    Given I generate a unique value from "rd-status-<key>" and store it as "apiName"
    And I generate a unique API version from "rd-status-<key>" and store it as "apiVersion"
    And I generate a unique API context from "/rd-status-<key>" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000 |
      | spec.operations        | [{"method":"GET","path":"/go","policies":[{"name":"redirect","version":"v0","params":<params>}]}] |
    Then the response status code should be 400
    And the response should be valid JSON
    And the JSON response field "status" should be "error"
    And the response body should contain "Configuration validation failed"
    And the response body should contain "<field>"

    Examples:
      | case                  | key          | field             | params                                                       |
      | 200 is not a redirect | ok           | params.statusCode | {"scheme":"https","hostname":"example.org","statusCode":200} |
      | 304 is not supported  | not-modified | params.statusCode | {"scheme":"https","hostname":"example.org","statusCode":304} |
      | 500 is not a redirect | error        | params.statusCode | {"scheme":"https","hostname":"example.org","statusCode":500} |

  Scenario Outline: Configure malformed redirect URLs (<case>)
    Given I generate a unique value from "rd-url-<key>" and store it as "apiName"
    And I generate a unique API version from "rd-url-<key>" and store it as "apiVersion"
    And I generate a unique API context from "/rd-url-<key>" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000 |
      | spec.operations        | [{"method":"GET","path":"/go","policies":[{"name":"redirect","version":"v0","params":<params>}]}] |
    Then the response status code should be 400
    And the response should be valid JSON
    And the JSON response field "status" should be "error"
    And the response body should contain "Configuration validation failed"
    And the response body should contain "<field>"

    Examples:
      | case                               | key         | field             | params                                                                               |
      | hostname with a scheme             | host-scheme | params.hostname   | {"scheme":"https","hostname":"https://example.org"}                                  |
      | hostname with a space              | host-space  | params.hostname   | {"scheme":"https","hostname":"exam ple.org"}                                         |
      | unsupported scheme                 | scheme      | params.scheme     | {"scheme":"ftp","hostname":"example.org"}                                            |
      | port above 65535                   | port        | params.port       | {"scheme":"https","hostname":"example.org","port":65536}                             |
      | path value without a leading slash | path        | params.path.value | {"scheme":"https","hostname":"example.org","path":{"mode":"full","value":"new"}}     |
      | unknown path mode                  | mode        | params.path.mode  | {"scheme":"https","hostname":"example.org","path":{"mode":"partial","value":"/new"}} |
