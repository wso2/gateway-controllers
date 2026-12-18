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

@byo-guardrail
Feature: BYO guardrail policy configuration validation
  # Configurations the policy's parameter schema rejects when the API is created.

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"
    And I resolve the "capture" service URL at "" and store it as "captureUpstream"

  Scenario Outline: A configuration that does not match the schema is rejected (<case>)
    Given I generate a unique value from "byog-config" and store it as "apiName"
    And I generate a unique API version from "byog-config" and store it as "apiVersion"
    And I generate a unique API context from "/byog-config" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000 |
      | spec.operations        | [{"method":"POST","path":"/chat","policies":[{"name":"byo-guardrail","version":"v0","params":<params>}]}] |
    Then the response status code should be 400
    And the response should be valid JSON
    And the JSON response field "status" should be "error"
    And the response body should contain "Configuration validation failed"

    Examples:
      | case | params |
      | no endpoint | {"request":{}} |
      | no phase | {"endpoint":"http://testbench:3000"} |
      | unknown mode | {"endpoint":"http://testbench:3000","mode":"audit","request":{}} |
      | unknown onError | {"endpoint":"http://testbench:3000","onError":"ignore","request":{}} |
      | auth without token | {"endpoint":"http://testbench:3000","auth":{"type":"raw"},"request":{}} |
      | unknown auth type | {"endpoint":"http://testbench:3000","auth":{"type":"basic","token":"t"},"request":{}} |
