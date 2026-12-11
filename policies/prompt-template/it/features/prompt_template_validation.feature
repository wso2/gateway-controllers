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

@prompt-template
Feature: Prompt template configuration validation
  As an API developer
  I want an invalid prompt template configuration to be rejected when the API is created
  So that a misconfigured template policy is never deployed

  # The gateway controller checks the policy's params against its schema
  # (policy-definition.yaml) when the API is created. An invalid configuration gets a 400 that
  # lists each error with the parameter's path and the schema validator's message (not the
  # policy's own wording, which some rows quote), and no API is stored.
  #
  # Each example breaks exactly one rule of an otherwise valid configuration, and checks the path
  # and the message together. Valid configurations of the same shape deploy in the other feature
  # files of this policy.
  #
  # The schema decides what is valid, even where the policy's code would accept more: templates
  # given as a JSON string (PT04) and mixed-case setting values such as "ERROR" (PT14) are
  # refused. A malformed JSON string (PT05) is refused by the same type rule.
  #
  # Two templates with the same name (PT09) and template text that is only whitespace (PT10) pass
  # the schema today, so the API deploys, but the policy's own code refuses them and every request
  # to the operation then gets the gateway's generic 500. The scenario for them expects a refusal
  # at deploy and is tagged @known-issue.
  #
  # A name that is only whitespace (PT07) is different: the name pattern refuses it at deploy.

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"

  # PT02-PT08, PT10 (empty), PT11-PT15: each example breaks one schema rule. The API is not
  # created: the response is a 400 that names the parameter and the rule, and the API
  # cannot be found afterwards.
  # The setting examples (PT12-PT14) check only the start of the message. The full message ends
  # with the allowed values in double quotes, and a step argument cannot contain double quotes.
  Scenario Outline: Reject an invalid prompt template configuration (<case>)
    Given I generate a unique value from "pt-invalid-<key>" and store it as "apiName"
    And I generate a unique API version from "pt-invalid-<key>" and store it as "apiVersion"
    And I generate a unique API context from "/pt-invalid-<key>" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}                                                                                       |
      | name                   | ${CTX:apiName}                                                                                                  |
      | spec.displayName       | ${CTX:apiName}                                                                                                  |
      | spec.version           | ${CTX:apiVersion}                                                                                               |
      | spec.context           | ${CTX:apiContext}/$version                                                                                      |
      | spec.upstream.main.url | http://testbench:3002                                                                                           |
      | spec.operations        | [{"method":"POST","path":"/complete","policies":[{"name":"prompt-template","version":"v1","params":<params>}]}] |
    Then the response status code should be 400
    And the response should list a validation error for field "spec.operations[0].policies[0].params<field>" <match> "<message>"

    When I get the API "${CTX:apiName}"
    Then the response status code should be 404

    Examples:
      | case                                | key                | field                    | match        | message                                               | params                                                                                          |
      | templates omitted                   | missing-templates  |                          | with message | templates is required                                 | {"jsonPath":"$.prompt"}                                                                         |
      | empty templates array               | empty-templates    | .templates               | with message | Array must have at least 1 items                      | {"templates":[]}                                                                                |
      | templates as a JSON string          | templates-string   | .templates               | with message | Invalid type. Expected: array, given: string          | {"templates":"[{\"name\":\"greet\",\"template\":\"Hello [[name]].\"}]"}                         |
      | templates as malformed JSON         | templates-bad-json | .templates               | with message | Invalid type. Expected: array, given: string          | {"templates":"[{\"name\":"}                                                                     |
      | entry not an object                 | entry-string       | .templates.0             | with message | Invalid type. Expected: object, given: string         | {"templates":["greet"]}                                                                         |
      | empty name                          | empty-name         | .templates.0.name        | with message | String length must be greater than or equal to 1      | {"templates":[{"name":"","template":"Hello [[name]]."}]}                                        |
      | whitespace-only name                | whitespace-name    | .templates.0.name        | with message | Does not match pattern '^[a-zA-Z0-9_-]+$'             | {"templates":[{"name":"   ","template":"Hello [[name]]."}]}                                     |
      | name with a space                   | name-space         | .templates.0.name        | with message | Does not match pattern '^[a-zA-Z0-9_-]+$'             | {"templates":[{"name":"my template","template":"Hello [[name]]."}]}                             |
      | name with a dot                     | name-dot           | .templates.0.name        | with message | Does not match pattern '^[a-zA-Z0-9_-]+$'             | {"templates":[{"name":"tmpl.v1","template":"Hello [[name]]."}]}                                 |
      | empty template text                 | empty-text         | .templates.0.template    | with message | String length must be greater than or equal to 1      | {"templates":[{"name":"greet","template":""}]}                                                  |
      | unknown field in a template         | extra-field        | .templates.0             | with message | Additional property description is not allowed        | {"templates":[{"name":"greet","template":"Hello [[name]].","description":"x"}]}                 |
      | onMissingTemplate ignore            | missing-ignore     | .onMissingTemplate       | containing   | onMissingTemplate must be one of the following:       | {"templates":[{"name":"greet","template":"Hello [[name]]."}],"onMissingTemplate":"ignore"}      |
      | onUnresolvedPlaceholder drop        | unresolved-drop    | .onUnresolvedPlaceholder | containing   | onUnresolvedPlaceholder must be one of the following: | {"templates":[{"name":"greet","template":"Hello [[name]]."}],"onUnresolvedPlaceholder":"drop"}  |
      | onMissingTemplate in mixed case     | missing-mixed      | .onMissingTemplate       | containing   | onMissingTemplate must be one of the following:       | {"templates":[{"name":"greet","template":"Hello [[name]]."}],"onMissingTemplate":"Passthrough"} |
      | onUnresolvedPlaceholder in capitals | unresolved-upper   | .onUnresolvedPlaceholder | containing   | onUnresolvedPlaceholder must be one of the following: | {"templates":[{"name":"greet","template":"Hello [[name]]."}],"onUnresolvedPlaceholder":"ERROR"} |
      | jsonPath not a string               | jsonpath-number    | .jsonPath                | with message | Invalid type. Expected: string, given: integer        | {"templates":[{"name":"greet","template":"Hello [[name]]."}],"jsonPath":123}                    |

  # PT09, PT10 (whitespace): two templates with the same name, and template text that is only
  # spaces, should be refused at deploy like the rows above. Only the field is checked: the
  # message depends on how the fix words it.
  # Known issue: https://github.com/wso2/api-platform/issues/4571 (today: 201, the API deploys and
  # every request to it gets the gateway's generic 500)
  @known-issue
  Scenario Outline: Reject duplicate template names or whitespace-only template text (<case>)
    Given I generate a unique value from "pt-invalid-<key>" and store it as "apiName"
    And I generate a unique API version from "pt-invalid-<key>" and store it as "apiVersion"
    And I generate a unique API context from "/pt-invalid-<key>" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}                                                                                       |
      | name                   | ${CTX:apiName}                                                                                                  |
      | spec.displayName       | ${CTX:apiName}                                                                                                  |
      | spec.version           | ${CTX:apiVersion}                                                                                               |
      | spec.context           | ${CTX:apiContext}/$version                                                                                      |
      | spec.upstream.main.url | http://testbench:3002                                                                                           |
      | spec.operations        | [{"method":"POST","path":"/complete","policies":[{"name":"prompt-template","version":"v1","params":<params>}]}] |
    Then the response status code should be 400
    And the response should list a validation error for field "spec.operations[0].policies[0].params<field>"

    When I get the API "${CTX:apiName}"
    Then the response status code should be 404

    Examples:
      | case                     | key             | field                 | params                                                                                                   |
      | duplicate template names | duplicate-names | .templates            | {"templates":[{"name":"greet","template":"Hello [[name]]."},{"name":"greet","template":"Hi [[name]]."}]} |
      | whitespace-only text     | whitespace-text | .templates.0.template | {"templates":[{"name":"greet","template":"   "}]}                                                        |
