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
  # The schema decides what is valid, even where the policy's code would accept more: a
  # mixed-case role (PD10) and the config given as a JSON string (PD15) are refused. A malformed
  # JSON string (PD16) is refused by the same type rule.
  #
  # Not tested: whitespace-only text or content (PD06, PD11) deploys, and then every request to
  # the API fails (https://github.com/wso2/api-platform/issues/4545).

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"

  # PD03-PD05, PD06 and PD11 (empty), PD07-PD10, PD12-PD16: each example breaks one schema rule.
  # The API is not created: the response is a 400 that names the parameter and the rule, and the
  # API cannot be found afterwards.
  # The role examples (PD09, PD10) check only the start of the message. The full message ends
  # with the allowed roles in double quotes, and a step argument cannot contain double quotes.
  # From gateway 1.2.0, append also accepts the exact strings "true" and "false" (see the next two
  # scenarios), so "yes" and "TRUE" are refused.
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
      | append TRUE in capitals     | append-upper        | .append                                   | with message | Invalid type. Expected: boolean, given: string   | {"promptDecoratorConfig":{"text":"Be concise."},"append":"TRUE"}                                        |
      | role System in mixed case   | role-mixed-case     | .promptDecoratorConfig.messages.0.role    | containing   | role must be one of the following:               | {"promptDecoratorConfig":{"messages":[{"role":"System","content":"Be concise."}]}}                      |
      | config as a JSON string     | config-string       | .promptDecoratorConfig                    | with message | Invalid type. Expected: object, given: string    | {"promptDecoratorConfig":"{\"text\":\"Be concise.\"}"}                                                  |
      | config as malformed JSON    | config-bad-json     | .promptDecoratorConfig                    | with message | Invalid type. Expected: object, given: string    | {"promptDecoratorConfig":"{\"text\":"}                                                                  |

  # PD14: append also accepts the strings "true" and "false", which the gateway converts to
  # booleans before checking the schema. Each string is deployed and a request is sent: the text
  # goes after the prompt for "true" and before it for "false", the same as the boolean values
  # in prompt_decorator_text.feature. Gateway 1.1.0 does not convert these strings and refuses
  # them (next scenario), so this runs from 1.2.0.
  Scenario Outline: Accept append given as a string (<case>)
    Given the gateway version satisfies ">=1.2.0"
    And I generate a unique value from "pd-append-<key>" and store it as "apiName"
    And I generate a unique API version from "pd-append-<key>" and store it as "apiVersion"
    And I generate a unique API context from "/pd-append-<key>" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3002      |
      | spec.operations        | [{"method":"POST","path":"/chat","policies":[{"name":"prompt-decorator","version":"v1","params":{"promptDecoratorConfig":{"text":"Be concise."},"jsonPath":"$.messages[0].content","append":"<append>"}}]},{"method":"GET","path":"/health"}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" until status 200 with body:
      """
      {"messages":[{"role":"user","content":"Name a fruit."}]}
      """
    Then the response should be valid JSON
    And the JSON response field "json.messages[0].content" should be "<content>"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

    Examples:
      | case         | key          | append | content                   |
      | string true  | string-true  | true   | Name a fruit. Be concise. |
      | string false | string-false | false  | Be concise. Name a fruit. |

  # PD14 on gateway 1.1.0: there the string "true" is not converted, so it is refused like any
  # other string.
  Scenario: Reject append given as the string "true" before gateway 1.2.0
    Given the gateway version satisfies "<1.2.0"
    And I generate a unique value from "pd-append-old" and store it as "apiName"
    And I generate a unique API version from "pd-append-old" and store it as "apiVersion"
    And I generate a unique API context from "/pd-append-old" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3002      |
      | spec.operations        | [{"method":"POST","path":"/chat","policies":[{"name":"prompt-decorator","version":"v1","params":{"promptDecoratorConfig":{"text":"Be concise."},"append":"true"}}]}] |
    Then the response status code should be 400
    And the response should list a validation error for field "spec.operations[0].policies[0].params.append" with message "Invalid type. Expected: boolean, given: string"

    When I get the API "${CTX:apiName}"
    Then the response status code should be 404
