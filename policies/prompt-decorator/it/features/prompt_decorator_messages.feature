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
Feature: Prompt decorator messages decoration
  As an API developer
  I want fixed messages added to the conversation of every LLM request
  So that each conversation reaches the model with the same guidance

  # The backend is the testbench echo service (http://testbench:3002), which replies with the
  # request it received. The body it received is under "json", so the assertions read
  # "json.<path>" to see the conversation after the policy decorated it.

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"

  # PD30, PD31: One system message is configured. The policy adds it to the front of $.messages
  # when append is false, and to the back when append is true. The conversation already has a
  # system and a user message, so the array must have exactly three items, with the two original
  # messages still in their original order. Role and content are checked for every item, so a
  # wrong role or a message added twice makes the test fail.
  Scenario Outline: Decorate the messages array with one system message (<case>)
    Given I generate a unique value from "pd-one-msg-<key>" and store it as "apiName"
    And I generate a unique API version from "pd-one-msg-<key>" and store it as "apiVersion"
    And I generate a unique API context from "/pd-one-msg-<key>" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3002      |
      | spec.operations        | [{"method":"POST","path":"/chat","policies":[{"name":"prompt-decorator","version":"v1","params":{"promptDecoratorConfig":{"messages":[{"role":"system","content":"Always be concise."}]},"jsonPath":"$.messages","append":<append>}}]},{"method":"GET","path":"/health"}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" until status 200 with body:
      """
      {"messages":[{"role":"system","content":"You are a translator."},{"role":"user","content":"Translate to French: Hello"}]}
      """
    Then the response should be valid JSON
    And the JSON response array field "json.messages" should have 3 items
    And the JSON response field "json.messages[<decoration>].role" should be "system"
    And the JSON response field "json.messages[<decoration>].content" should be "Always be concise."
    And the JSON response field "json.messages[<first>].role" should be "system"
    And the JSON response field "json.messages[<first>].content" should be "You are a translator."
    And the JSON response field "json.messages[<second>].role" should be "user"
    And the JSON response field "json.messages[<second>].content" should be "Translate to French: Hello"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

    Examples:
      | case    | key     | append | decoration | first | second |
      | prepend | prepend | false  | 0          | 1     | 2      |
      | append  | append  | true   | 2          | 0     | 1      |

  # PD02, PD17: Without a usable jsonPath, a messages decoration goes to the default path,
  # $.messages. jsonPath is left out in one case and set to "" in the other, so the whole params
  # object is the Examples column; append is left out in both, so its default, prepend, applies
  # too. The body also has a "history" array shaped like "messages". It must arrive unchanged,
  # which shows the policy decorated $.messages and no other array.
  Scenario Outline: Decorate the messages array by default (<case>)
    Given I generate a unique value from "pd-msg-default-<key>" and store it as "apiName"
    And I generate a unique API version from "pd-msg-default-<key>" and store it as "apiVersion"
    And I generate a unique API context from "/pd-msg-default-<key>" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3002      |
      | spec.operations        | [{"method":"POST","path":"/chat","policies":[{"name":"prompt-decorator","version":"v1","params":<params>}]},{"method":"GET","path":"/health"}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" until status 200 with body:
      """
      {"messages":[{"role":"user","content":"Name a fruit."}],"history":[{"role":"user","content":"Name a colour."}]}
      """
    Then the response should be valid JSON
    And the JSON response array field "json.messages" should have 2 items
    And the JSON response field "json.messages[0].role" should be "system"
    And the JSON response field "json.messages[0].content" should be "Answer in one word."
    And the JSON response field "json.messages[1].role" should be "user"
    And the JSON response field "json.messages[1].content" should be "Name a fruit."
    And the JSON response array field "json.history" should have 1 item
    And the JSON response field "json.history[0].role" should be "user"
    And the JSON response field "json.history[0].content" should be "Name a colour."

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

    Examples:
      | case             | key     | params                                                                                                   |
      | jsonPath omitted | omitted | {"promptDecoratorConfig":{"messages":[{"role":"system","content":"Answer in one word."}]}}               |
      | jsonPath empty   | empty   | {"promptDecoratorConfig":{"messages":[{"role":"system","content":"Answer in one word."}]},"jsonPath":""} |

  # PD32, PD33: Two messages are configured. The policy adds both to $.messages, in the configured
  # order: at the front when append is false, at the back when append is true. The role and
  # content of every message are checked, so a swap or a wrong role fails the test. The last case
  # uses the assistant and tool roles, which must reach the backend unchanged. The array must
  # have exactly three items.
  Scenario Outline: Decorate the messages array with several messages (<case>)
    Given I generate a unique value from "pd-multi-<key>" and store it as "apiName"
    And I generate a unique API version from "pd-multi-<key>" and store it as "apiVersion"
    And I generate a unique API context from "/pd-multi-<key>" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3002      |
      | spec.operations        | [{"method":"POST","path":"/chat","policies":[{"name":"prompt-decorator","version":"v1","params":{"promptDecoratorConfig":{"messages":[{"role":"<role1>","content":"You are an expert."},{"role":"<role2>","content":"Always verify facts."}]},"jsonPath":"$.messages","append":<append>}}]},{"method":"GET","path":"/health"}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" until status 200 with body:
      """
      {"messages":[{"role":"user","content":"What is AI?"}]}
      """
    Then the response should be valid JSON
    And the JSON response array field "json.messages" should have 3 items
    And the JSON response field "json.messages[<decoration1>].role" should be "<role1>"
    And the JSON response field "json.messages[<decoration1>].content" should be "You are an expert."
    And the JSON response field "json.messages[<decoration2>].role" should be "<role2>"
    And the JSON response field "json.messages[<decoration2>].content" should be "Always verify facts."
    And the JSON response field "json.messages[<original>].role" should be "user"
    And the JSON response field "json.messages[<original>].content" should be "What is AI?"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

    Examples:
      | case                        | key     | append | role1     | role2 | decoration1 | decoration2 | original |
      | system and user, prepend    | prepend | false  | system    | user  | 0           | 1           | 2        |
      | system and user, append     | append  | true   | system    | user  | 1           | 2           | 0        |
      | assistant and tool, prepend | roles   | false  | assistant | tool  | 0           | 1           | 2        |

  # PD34: The client sends an empty messages array. The policy adds its system message, so the
  # array must have exactly one item: the configured message. Prepend and append give the same
  # result here, so only prepend is tested.
  Scenario: Decorate an empty messages array
    Given I generate a unique value from "pd-empty-msgs" and store it as "apiName"
    And I generate a unique API version from "pd-empty-msgs" and store it as "apiVersion"
    And I generate a unique API context from "/pd-empty-msgs" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3002      |
      | spec.operations        | [{"method":"POST","path":"/chat","policies":[{"name":"prompt-decorator","version":"v1","params":{"promptDecoratorConfig":{"messages":[{"role":"system","content":"Answer in one word."}]},"jsonPath":"$.messages","append":false}}]},{"method":"GET","path":"/health"}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" until status 200 with body:
      """
      {"messages":[]}
      """
    Then the response should be valid JSON
    And the JSON response array field "json.messages" should have 1 item
    And the JSON response field "json.messages[0].role" should be "system"
    And the JSON response field "json.messages[0].content" should be "Answer in one word."

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  # PD35: jsonPath points to a custom array, $.conversation.history. The policy adds its system
  # message to the front of that array. The body also has a top-level messages array, which
  # must arrive unchanged, so the policy did not fall back to the default path.
  Scenario: Decorate a messages array at a custom path
    Given I generate a unique value from "pd-custom-path" and store it as "apiName"
    And I generate a unique API version from "pd-custom-path" and store it as "apiVersion"
    And I generate a unique API context from "/pd-custom-path" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3002      |
      | spec.operations        | [{"method":"POST","path":"/chat","policies":[{"name":"prompt-decorator","version":"v1","params":{"promptDecoratorConfig":{"messages":[{"role":"system","content":"Answer in one word."}]},"jsonPath":"$.conversation.history","append":false}}]},{"method":"GET","path":"/health"}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" until status 200 with body:
      """
      {"conversation":{"history":[{"role":"user","content":"Name a fruit."}]},"messages":[{"role":"user","content":"Name a colour."}]}
      """
    Then the response should be valid JSON
    And the JSON response array field "json.conversation.history" should have 2 items
    And the JSON response field "json.conversation.history[0].role" should be "system"
    And the JSON response field "json.conversation.history[0].content" should be "Answer in one word."
    And the JSON response field "json.conversation.history[1].role" should be "user"
    And the JSON response field "json.conversation.history[1].content" should be "Name a fruit."
    And the JSON response array field "json.messages" should have 1 item
    And the JSON response field "json.messages[0].role" should be "user"
    And the JSON response field "json.messages[0].content" should be "Name a colour."

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  # PD36: The client sends a long conversation of 20 messages, and the policy appends one system
  # message. The whole array is compared at once: all 20 messages must arrive in their original
  # order, and the system message must come after the last one. The JSON is written one message
  # per line so the order is easy to read; both sides are parsed as JSON, so the line breaks
  # don't matter.
  Scenario: Decorate a long conversation and keep its order
    Given I generate a unique value from "pd-long-conv" and store it as "apiName"
    And I generate a unique API version from "pd-long-conv" and store it as "apiVersion"
    And I generate a unique API context from "/pd-long-conv" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3002      |
      | spec.operations        | [{"method":"POST","path":"/chat","policies":[{"name":"prompt-decorator","version":"v1","params":{"promptDecoratorConfig":{"messages":[{"role":"system","content":"Answer in one word."}]},"jsonPath":"$.messages","append":true}}]},{"method":"GET","path":"/health"}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" until status 200 with body:
      """
      {"messages":[
        {"role":"user","content":"Message 1"},
        {"role":"assistant","content":"Message 2"},
        {"role":"user","content":"Message 3"},
        {"role":"assistant","content":"Message 4"},
        {"role":"user","content":"Message 5"},
        {"role":"assistant","content":"Message 6"},
        {"role":"user","content":"Message 7"},
        {"role":"assistant","content":"Message 8"},
        {"role":"user","content":"Message 9"},
        {"role":"assistant","content":"Message 10"},
        {"role":"user","content":"Message 11"},
        {"role":"assistant","content":"Message 12"},
        {"role":"user","content":"Message 13"},
        {"role":"assistant","content":"Message 14"},
        {"role":"user","content":"Message 15"},
        {"role":"assistant","content":"Message 16"},
        {"role":"user","content":"Message 17"},
        {"role":"assistant","content":"Message 18"},
        {"role":"user","content":"Message 19"},
        {"role":"assistant","content":"Message 20"}
      ]}
      """
    Then the response should be valid JSON
    And the JSON response field "json.messages" should equal JSON:
      """
      [
        {"role":"user","content":"Message 1"},
        {"role":"assistant","content":"Message 2"},
        {"role":"user","content":"Message 3"},
        {"role":"assistant","content":"Message 4"},
        {"role":"user","content":"Message 5"},
        {"role":"assistant","content":"Message 6"},
        {"role":"user","content":"Message 7"},
        {"role":"assistant","content":"Message 8"},
        {"role":"user","content":"Message 9"},
        {"role":"assistant","content":"Message 10"},
        {"role":"user","content":"Message 11"},
        {"role":"assistant","content":"Message 12"},
        {"role":"user","content":"Message 13"},
        {"role":"assistant","content":"Message 14"},
        {"role":"user","content":"Message 15"},
        {"role":"assistant","content":"Message 16"},
        {"role":"user","content":"Message 17"},
        {"role":"assistant","content":"Message 18"},
        {"role":"user","content":"Message 19"},
        {"role":"assistant","content":"Message 20"},
        {"role":"system","content":"Answer in one word."}
      ]
      """

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404
