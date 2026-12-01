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

@prompt-decorator
Feature: Prompt decorator configuration validation
  As an API developer
  I want an invalid prompt decorator configuration to be rejected when the API is created
  So that a misconfigured decorator is never deployed

  # The gateway controller checks the policy's params against its schema
  # (policy-definition.yaml) when the API is created. An invalid configuration gets a 400 that
  # lists each error with the parameter's path and a message, and no API is stored.
  #
  # Each example breaks exactly one rule of an otherwise valid configuration. The path alone
  # often names only the parent object (several rules report "promptDecoratorConfig"), so each
  # example checks the path and the message together. Valid configurations of the same shape
  # deploy in prompt_decorator_text.feature and prompt_decorator_messages.feature.
  #
  # Not tested yet, waiting on the policy owner: whitespace-only text or content (PD06, PD11)
  # deploys and then fails at runtime; a mixed-case role (PD10) and the config as a JSON string
  # (PD15) are refused, though the scenarios expect them accepted; append "true" (PD14) is
  # converted to a boolean and accepted; PD16 depends on PD15.

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"

  # PD03-PD05, PD06 and PD11 (empty), PD07-PD09, PD12, PD13, PD14 ("yes"): each example breaks
  # one schema rule. The API is not created: the response is a 400 that names the parameter and
  # the rule, and the API cannot be found afterwards.
  # The role examples (PD09) check only the start of the message. The full message ends with the
  # allowed roles in double quotes, and a step argument cannot contain double quotes.
  Scenario Outline: Reject an invalid prompt decorator configuration (<case>)
    Given I generate a unique value from "pd-invalid-<key>" and store it as "apiName"
    And I generate a unique API version from "pd-invalid-<key>" and store it as "apiVersion"
    And I generate a unique API context from "/pd-invalid-<key>" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3002      |
      | spec.operations        | [{"method":"POST","path":"/chat","policies":[{"name":"prompt-decorator","version":"v1","params":<params>}]}] |
    Then the response status code should be 400
    And the response should list a validation error for field "spec.operations[0].policies[0].params<field>" <match> "<message>"

    When I get the API "${CTX:apiName}"
    Then the response status code should be 404

    Examples:
      | case                        | key                 | field                                     | match        | message                                          | params                                                                                                  |
      | config omitted              | missing-config      |                                           | with message | promptDecoratorConfig is required                | {"jsonPath":"$.messages[-1].content"}                                                                   |
      | both text and messages      | both-modes          | .promptDecoratorConfig                    | with message | Must validate one and only one schema (oneOf)    | {"promptDecoratorConfig":{"text":"Be concise.","messages":[{"role":"system","content":"Be concise."}]}} |
      | neither text nor messages   | empty-config        | .promptDecoratorConfig                    | with message | Must validate one and only one schema (oneOf)    | {"promptDecoratorConfig":{}}                                                                            |
      | empty text                  | empty-text          | .promptDecoratorConfig.text               | with message | String length must be greater than or equal to 1 | {"promptDecoratorConfig":{"text":""}}                                                                   |
      | empty messages array        | empty-messages      | .promptDecoratorConfig.messages           | with message | Array must have at least 1 items                 | {"promptDecoratorConfig":{"messages":[]}}                                                               |
      | message without role        | no-role             | .promptDecoratorConfig.messages.0         | with message | role is required                                 | {"promptDecoratorConfig":{"messages":[{"content":"Be concise."}]}}                                      |
      | message without content     | no-content          | .promptDecoratorConfig.messages.0         | with message | content is required                              | {"promptDecoratorConfig":{"messages":[{"role":"system"}]}}                                              |
      | role developer              | role-developer      | .promptDecoratorConfig.messages.0.role    | containing   | role must be one of the following:               | {"promptDecoratorConfig":{"messages":[{"role":"developer","content":"Be concise."}]}}                   |
      | role bot                    | role-bot            | .promptDecoratorConfig.messages.0.role    | containing   | role must be one of the following:               | {"promptDecoratorConfig":{"messages":[{"role":"bot","content":"Be concise."}]}}                         |
      | empty message content       | empty-content       | .promptDecoratorConfig.messages.0.content | with message | String length must be greater than or equal to 1 | {"promptDecoratorConfig":{"messages":[{"role":"system","content":""}]}}                                 |
      | unknown field in the config | extra-config-field  | .promptDecoratorConfig                    | with message | Additional property tone is not allowed          | {"promptDecoratorConfig":{"text":"Be concise.","tone":"formal"}}                                        |
      | unknown field in a message  | extra-message-field | .promptDecoratorConfig.messages.0         | with message | Additional property name is not allowed          | {"promptDecoratorConfig":{"messages":[{"role":"system","content":"Be concise.","name":"x"}]}}           |
      | jsonPath not a string       | jsonpath-number     | .jsonPath                                 | with message | Invalid type. Expected: string, given: integer   | {"promptDecoratorConfig":{"text":"Be concise."},"jsonPath":123}                                         |
      | append not a boolean        | append-string       | .append                                   | with message | Invalid type. Expected: boolean, given: string   | {"promptDecoratorConfig":{"text":"Be concise."},"append":"yes"}                                         |
