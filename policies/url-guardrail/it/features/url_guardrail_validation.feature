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
Feature: URL guardrail policy configuration validation
  As an API developer
  I want an invalid URL guardrail configuration to be rejected when the API is created
  So that a mistake in the policy settings never reaches the gateway

  # Configurations rejected when the API is created, from the policy's parameter schema. Most have a
  # single invalid value, and the error names its field. The last one has no settings at all.

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"

  Scenario Outline: Configure request or response as a non-object (<case>)
    Given I generate a unique value from "ug-non-object" and store it as "apiName"
    And I generate a unique API version from "ug-non-object" and store it as "apiVersion"
    And I generate a unique API context from "/ug-non-object" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000 |
      | spec.operations        | [{"method":"POST","path":"/validate","policies":[{"name":"url-guardrail","version":"v1","params":<params>}]}] |
    Then the response status code should be 400
    And the response should be valid JSON
    And the JSON response field "status" should be "error"
    And the response body should contain "Configuration validation failed"
    And the response body should contain "<field>"

    Examples:
      | case                 | field    | params            |
      | request as a string  | request  | {"request":"abc"} |
      | request as an array  | request  | {"request":[]}    |
      | response as a number | response | {"response":5}    |

  # Each value is the text "yes". Gateways from 1.2.0 turn only "true" and "false" into booleans.
  Scenario Outline: Configure enabled, onlyDNS, or showAssessment as a non-boolean (<case>)
    Given I generate a unique value from "ug-non-boolean" and store it as "apiName"
    And I generate a unique API version from "ug-non-boolean" and store it as "apiVersion"
    And I generate a unique API context from "/ug-non-boolean" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000 |
      | spec.operations        | [{"method":"POST","path":"/validate","policies":[{"name":"url-guardrail","version":"v1","params":<params>}]}] |
    Then the response status code should be 400
    And the response should be valid JSON
    And the JSON response field "status" should be "error"
    And the response body should contain "Configuration validation failed"
    And the response body should contain "<field>"

    Examples:
      | case                    | field                   | params                                               |
      | request.enabled         | request.enabled         | {"request":{"enabled":"yes"}}                        |
      | request.onlyDNS         | request.onlyDNS         | {"request":{"enabled":true,"onlyDNS":"yes"}}         |
      | request.showAssessment  | request.showAssessment  | {"request":{"enabled":true,"showAssessment":"yes"}}  |
      | response.enabled        | response.enabled        | {"response":{"enabled":"yes"}}                       |
      | response.onlyDNS        | response.onlyDNS        | {"response":{"enabled":true,"onlyDNS":"yes"}}        |
      | response.showAssessment | response.showAssessment | {"response":{"enabled":true,"showAssessment":"yes"}} |

  Scenario Outline: Configure jsonPath or streamingJsonPath as a non-string (<case>)
    Given I generate a unique value from "ug-non-string" and store it as "apiName"
    And I generate a unique API version from "ug-non-string" and store it as "apiVersion"
    And I generate a unique API context from "/ug-non-string" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000 |
      | spec.operations        | [{"method":"POST","path":"/validate","policies":[{"name":"url-guardrail","version":"v1","params":<params>}]}] |
    Then the response status code should be 400
    And the response should be valid JSON
    And the JSON response field "status" should be "error"
    And the response body should contain "Configuration validation failed"
    And the response body should contain "<field>"

    Examples:
      | case                       | field                      | params                                              |
      | request.jsonPath           | request.jsonPath           | {"request":{"enabled":true,"jsonPath":5}}           |
      | response.jsonPath          | response.jsonPath          | {"response":{"enabled":true,"jsonPath":5}}          |
      | response.streamingJsonPath | response.streamingJsonPath | {"response":{"enabled":true,"streamingJsonPath":5}} |

  Scenario Outline: Configure a negative, fractional, or nonnumeric timeout (<case>)
    Given I generate a unique value from "ug-bad-timeout" and store it as "apiName"
    And I generate a unique API version from "ug-bad-timeout" and store it as "apiVersion"
    And I generate a unique API context from "/ug-bad-timeout" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000 |
      | spec.operations        | [{"method":"POST","path":"/validate","policies":[{"name":"url-guardrail","version":"v1","params":<params>}]}] |
    Then the response status code should be 400
    And the response should be valid JSON
    And the JSON response field "status" should be "error"
    And the response body should contain "Configuration validation failed"
    And the response body should contain "<field>"

    Examples:
      | case                 | field            | params                                        |
      | request, negative    | request.timeout  | {"request":{"enabled":true,"timeout":-1}}     |
      | request, fractional  | request.timeout  | {"request":{"enabled":true,"timeout":1.5}}    |
      | request, nonnumeric  | request.timeout  | {"request":{"enabled":true,"timeout":"abc"}}  |
      | response, negative   | response.timeout | {"response":{"enabled":true,"timeout":-1}}    |
      | response, fractional | response.timeout | {"response":{"enabled":true,"timeout":1.5}}   |
      | response, nonnumeric | response.timeout | {"response":{"enabled":true,"timeout":"abc"}} |

  # The policy needs a request or a response object, so empty params are rejected.
  Scenario: Configure neither request nor response
    Given I generate a unique value from "ug-no-flows" and store it as "apiName"
    And I generate a unique API version from "ug-no-flows" and store it as "apiVersion"
    And I generate a unique API context from "/ug-no-flows" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000 |
      | spec.operations        | [{"method":"POST","path":"/validate","policies":[{"name":"url-guardrail","version":"v1","params":{}}]}] |
    Then the response status code should be 400
    And the response should be valid JSON
    And the JSON response field "status" should be "error"
    And the response body should contain "Configuration validation failed"
