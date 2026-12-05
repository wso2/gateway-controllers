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
Feature: Prompt decorator with other policies
  As an API developer
  I want to combine the prompt decorator with other policies on one operation
  So that I can control which policy sees the decorated prompt

  # The backend is the testbench echo service (http://testbench:3002), which replies with the
  # request it received. The body it received is under "json", so the assertions read
  # "json.<path>" to see the prompt after every policy has run.
  #
  # The gateway runs an operation's policies on the request in the order they are listed, and
  # each policy gets the body as the previous policy left it.

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"

  # PD50: The decorator and the prompt template policy are on the same operation, in both
  # orders. The prompt is the reference "template://fruits?count=3", and the decoration is the
  # reference "template://style", so the template policy can resolve both. When the decorator
  # runs first, both references are resolved. When the template policy runs first, only the
  # prompt is resolved, and the decoration reaches the backend unresolved, still
  # "template://style".
  Scenario Outline: Chain the decorator with the prompt template policy (<case>)
    Given I generate a unique value from "pd-template-<key>" and store it as "apiName"
    And I generate a unique API version from "pd-template-<key>" and store it as "apiVersion"
    And I generate a unique API context from "/pd-template-<key>" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}                                                                  |
      | name                   | ${CTX:apiName}                                                                             |
      | spec.displayName       | ${CTX:apiName}                                                                             |
      | spec.version           | ${CTX:apiVersion}                                                                          |
      | spec.context           | ${CTX:apiContext}/$version                                                                 |
      | spec.upstream.main.url | http://testbench:3002                                                                      |
      | spec.operations        | [{"method":"POST","path":"/chat","policies":<policies>},{"method":"GET","path":"/health"}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" until status 200 with body:
      """
      {"messages":[{"role":"user","content":"template://fruits?count=3"}]}
      """
    Then the JSON response field "json.messages[0].content" should be "<received>"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

    Examples:
      | case            | key             | policies                                                                                                                                                                                                                                                                                                                                                             | received                                   |
      | decorator first | decorator-first | [{"name":"prompt-decorator","version":"v1","params":{"promptDecoratorConfig":{"text":"template://style"},"jsonPath":"$.messages[0].content"}},{"name":"prompt-template","version":"v1","params":{"templates":[{"name":"fruits","template":"Name [[count]] fruits."},{"name":"style","template":"Reply with a numbered list."}],"jsonPath":"$.messages[0].content"}}] | Reply with a numbered list. Name 3 fruits. |
      | template first  | template-first  | [{"name":"prompt-template","version":"v1","params":{"templates":[{"name":"fruits","template":"Name [[count]] fruits."},{"name":"style","template":"Reply with a numbered list."}],"jsonPath":"$.messages[0].content"}},{"name":"prompt-decorator","version":"v1","params":{"promptDecoratorConfig":{"text":"template://style"},"jsonPath":"$.messages[0].content"}}] | template://style Name 3 fruits.            |

  # PD51: The decorator and the prompt compressor are on the same operation, in both orders.
  # When the decorator runs first, the compressor also shortens the added text. When the
  # compressor runs first, the added text reaches the backend whole. The expected texts are the
  # compressor's real output; it always gives the same output for the same input, so each
  # result is checked exactly.
  Scenario Outline: Chain the decorator with the prompt compressor (<case>)
    Given I generate a unique value from "pd-compressor-<key>" and store it as "apiName"
    And I generate a unique API version from "pd-compressor-<key>" and store it as "apiVersion"
    And I generate a unique API context from "/pd-compressor-<key>" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}                                                                  |
      | name                   | ${CTX:apiName}                                                                             |
      | spec.displayName       | ${CTX:apiName}                                                                             |
      | spec.version           | ${CTX:apiVersion}                                                                          |
      | spec.context           | ${CTX:apiContext}/$version                                                                 |
      | spec.upstream.main.url | http://testbench:3002                                                                      |
      | spec.operations        | [{"method":"POST","path":"/chat","policies":<policies>},{"method":"GET","path":"/health"}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" until status 200 with body:
      """
      {"messages":[{"role":"user","content":"Artificial intelligence and machine learning have transformed the technology landscape significantly over the past decade. Deep learning models now power everything from natural language processing to computer vision applications. The advancement of transformer architectures has enabled breakthrough capabilities in text generation and understanding."}]}
      """
    Then the JSON response field "json.messages[0].content" should be "<received>"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

    Examples:
      | case             | key              | policies                                                                                                                                                                                                                                                                                                                           | received                                                                                                                                                                                                                                                                                   |
      | decorator first  | decorator-first  | [{"name":"prompt-decorator","version":"v1","params":{"promptDecoratorConfig":{"text":"Answer the question in a short and simple way."},"jsonPath":"$.messages[0].content"}},{"name":"prompt-compressor","version":"v0","params":{"jsonPath":"$.messages[0].content","rules":[{"upperTokenLimit":-1,"type":"ratio","value":0.5}]}}] | Answer question a short simple way. Artificial intelligence machine transformed technology decade. Deep models everything natural language processing computer applications. advancement architectures enabled breakthrough capabilities text generation understanding.                    |
      | compressor first | compressor-first | [{"name":"prompt-compressor","version":"v0","params":{"jsonPath":"$.messages[0].content","rules":[{"upperTokenLimit":-1,"type":"ratio","value":0.5}]}},{"name":"prompt-decorator","version":"v1","params":{"promptDecoratorConfig":{"text":"Answer the question in a short and simple way."},"jsonPath":"$.messages[0].content"}}] | Answer the question in a short and simple way. Artificial intelligence machine transformed technology landscape decade. Deep models everything natural language processing computer applications. advancement transformer enabled breakthrough capabilities text generation understanding. |

  # PD52: The decorator runs first and a regex guardrail second, on the same field. The guardrail
  # blocks any prompt that contains "concise". The prompt "Name a fruit." does not, but the added
  # text "Be concise." does, so the guardrail checks the decorated prompt and blocks it with its
  # 422 error. The client gets the guardrail's error, not the backend's reply.
  Scenario: Block a request when the guardrail checks the decorated prompt
    Given I generate a unique value from "pd-guardrail-after" and store it as "apiName"
    And I generate a unique API version from "pd-guardrail-after" and store it as "apiVersion"
    And I generate a unique API context from "/pd-guardrail-after" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}                                                                                                                                                                                                                                                                                                                                     |
      | name                   | ${CTX:apiName}                                                                                                                                                                                                                                                                                                                                                |
      | spec.displayName       | ${CTX:apiName}                                                                                                                                                                                                                                                                                                                                                |
      | spec.version           | ${CTX:apiVersion}                                                                                                                                                                                                                                                                                                                                             |
      | spec.context           | ${CTX:apiContext}/$version                                                                                                                                                                                                                                                                                                                                    |
      | spec.upstream.main.url | http://testbench:3002                                                                                                                                                                                                                                                                                                                                         |
      | spec.operations        | [{"method":"POST","path":"/chat","policies":[{"name":"prompt-decorator","version":"v1","params":{"promptDecoratorConfig":{"text":"Be concise."},"jsonPath":"$.messages[0].content"}},{"name":"regex-guardrail","version":"v1","params":{"request":{"regex":"concise","invert":true,"jsonPath":"$.messages[0].content"}}}]},{"method":"GET","path":"/health"}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" until status 422 with body:
      """
      {"messages":[{"role":"user","content":"Name a fruit."}]}
      """
    Then the JSON response field "type" should be "REGEX_GUARDRAIL"
    And the JSON response field "message.action" should be "GUARDRAIL_INTERVENED"
    And the JSON response field "message.interveningGuardrail" should be "regex-guardrail"
    And the JSON response field "message.actionReason" should be "Violation of regular expression detected."

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  # PD52: The same two policies with the same settings, in the other order: the guardrail runs
  # before the decorator. It checks "Name a fruit." before "Be concise." is added, so the request
  # passes and the backend receives the decorated prompt. A prompt that contains "concise" itself
  # is then blocked, which shows the guardrail is active on this route.
  Scenario: Allow a request when the guardrail checks the prompt before decoration
    Given I generate a unique value from "pd-guardrail-before" and store it as "apiName"
    And I generate a unique API version from "pd-guardrail-before" and store it as "apiVersion"
    And I generate a unique API context from "/pd-guardrail-before" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}                                                                                                                                                                                                                                                                                                                                     |
      | name                   | ${CTX:apiName}                                                                                                                                                                                                                                                                                                                                                |
      | spec.displayName       | ${CTX:apiName}                                                                                                                                                                                                                                                                                                                                                |
      | spec.version           | ${CTX:apiVersion}                                                                                                                                                                                                                                                                                                                                             |
      | spec.context           | ${CTX:apiContext}/$version                                                                                                                                                                                                                                                                                                                                    |
      | spec.upstream.main.url | http://testbench:3002                                                                                                                                                                                                                                                                                                                                         |
      | spec.operations        | [{"method":"POST","path":"/chat","policies":[{"name":"regex-guardrail","version":"v1","params":{"request":{"regex":"concise","invert":true,"jsonPath":"$.messages[0].content"}}},{"name":"prompt-decorator","version":"v1","params":{"promptDecoratorConfig":{"text":"Be concise."},"jsonPath":"$.messages[0].content"}}]},{"method":"GET","path":"/health"}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" until status 200 with body:
      """
      {"messages":[{"role":"user","content":"Name a fruit."}]}
      """
    Then the JSON response field "json.messages[0].content" should be "Be concise. Name a fruit."

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"messages":[{"role":"user","content":"Be concise and name a fruit."}]}
      """
    Then the response status code should be 422
    And the JSON response field "type" should be "REGEX_GUARDRAIL"
    And the JSON response field "message.actionReason" should be "Violation of regular expression detected."

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404
