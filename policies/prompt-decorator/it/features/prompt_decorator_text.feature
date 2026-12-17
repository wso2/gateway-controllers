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
Feature: Prompt decorator text decoration
  As an API developer
  I want a fixed instruction added to a text field of every LLM request
  So that each prompt reaches the model with the same guidance

  # The backend is the testbench echo service (http://testbench:3002), which replies with the
  # request it received. The body it received is under "json", so the assertions read
  # "json.<path>" to see the prompt after the policy decorated it.

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"

  # PD01, PD17, PD20: Without a usable jsonPath, a text decoration goes to the default path,
  # $.messages[-1].content. jsonPath is left out in one case and set to "" in the other, so the
  # whole params object is the Examples column; append is left out in both, so its default,
  # prepend, applies too. The conversation has three messages: only the last gets the text,
  # joined with exactly one space, and the first two must reach the backend unchanged.
  Scenario Outline: Decorate the last message by default (<case>)
    Given I generate a unique value from "pd-default-<key>" and store it as "apiName"
    And I generate a unique API version from "pd-default-<key>" and store it as "apiVersion"
    And I generate a unique API context from "/pd-default-<key>" and store it as "apiContext"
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
      {"messages":[{"role":"system","content":"You are helpful."},{"role":"assistant","content":"How can I help?"},{"role":"user","content":"Name a fruit."}]}
      """
    Then the response should be valid JSON
    And the JSON response field "json.messages[0].content" should be "You are helpful."
    And the JSON response field "json.messages[1].content" should be "How can I help?"
    And the JSON response field "json.messages[2].content" should be "Be concise. Name a fruit."

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

    Examples:
      | case             | key     | params                                                         |
      | jsonPath omitted | omitted | {"promptDecoratorConfig":{"text":"Be concise."}}               |
      | jsonPath empty   | empty   | {"promptDecoratorConfig":{"text":"Be concise."},"jsonPath":""} |

  # PD18, PD19: The policy decorates the first message of a chat payload, $.messages[0].content,
  # with the configured text: before the content when append is false, after it when append is
  # true. Both cases send the same text and messages, so append is the only difference. The text
  # and the content are joined with exactly one space, so the whole field is checked, not only the
  # order. The second message is not targeted, so it must reach the backend unchanged; this shows
  # that index 0 selects the first message only.
  Scenario Outline: Decorate the first message's content (<case>)
    Given I generate a unique value from "pd-first-<key>" and store it as "apiName"
    And I generate a unique API version from "pd-first-<key>" and store it as "apiVersion"
    And I generate a unique API context from "/pd-first-<key>" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3002      |
      | spec.operations        | [{"method":"POST","path":"/chat","policies":[{"name":"prompt-decorator","version":"v1","params":{"promptDecoratorConfig":{"text":"Summarize the following:"},"jsonPath":"$.messages[0].content","append":<append>}}]},{"method":"GET","path":"/health"}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" until status 200 with body:
      """
      {"messages":[{"role":"user","content":"AI is artificial intelligence."},{"role":"user","content":"Keep it short."}]}
      """
    Then the response should be valid JSON
    And the JSON response field "json.messages[0].content" should be "<expected>"
    And the JSON response field "json.messages[1].content" should be "Keep it short."

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

    Examples:
      | case    | key     | append | expected                                                |
      | prepend | prepend | false  | Summarize the following: AI is artificial intelligence. |
      | append  | append  | true   | AI is artificial intelligence. Summarize the following: |

  # PD21: The policy prepends "Answer concisely:" to a nested, non-chat field, $.request.prompt,
  # joined with one space. The temperature next to it is not targeted, so it must still arrive
  # with its value 0.7: the policy changes only the field jsonPath names.
  Scenario: Decorate a nested prompt field
    Given I generate a unique value from "pd-nested" and store it as "apiName"
    And I generate a unique API version from "pd-nested" and store it as "apiVersion"
    And I generate a unique API context from "/pd-nested" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3002      |
      | spec.operations        | [{"method":"POST","path":"/complete","policies":[{"name":"prompt-decorator","version":"v1","params":{"promptDecoratorConfig":{"text":"Answer concisely:"},"jsonPath":"$.request.prompt","append":false}}]},{"method":"GET","path":"/health"}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/complete" until status 200 with body:
      """
      {"request":{"prompt":"What is machine learning?","temperature":0.7}}
      """
    Then the response should be valid JSON
    And the JSON response field "json.request.prompt" should be "Answer concisely: What is machine learning?"
    And the JSON response field "json.request.temperature" should be "0.7"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  # PD22: The policy targets the last message with a negative index, $.messages[-1].content, and
  # decorates it in both directions. The payload has two messages, so the last is not also the
  # first: the second message gets the text joined with exactly one space, and the first must
  # reach the backend unchanged, which shows that -1 counts from the end of the array.
  Scenario Outline: Decorate the last message's content (<case>)
    Given I generate a unique value from "pd-last-<key>" and store it as "apiName"
    And I generate a unique API version from "pd-last-<key>" and store it as "apiVersion"
    And I generate a unique API context from "/pd-last-<key>" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3002      |
      | spec.operations        | [{"method":"POST","path":"/chat","policies":[{"name":"prompt-decorator","version":"v1","params":{"promptDecoratorConfig":{"text":"Format your answer in JSON."},"jsonPath":"$.messages[-1].content","append":<append>}}]},{"method":"GET","path":"/health"}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" until status 200 with body:
      """
      {"messages":[{"role":"system","content":"You are helpful."},{"role":"user","content":"List 3 colors"}]}
      """
    Then the response should be valid JSON
    And the JSON response field "json.messages[0].content" should be "You are helpful."
    And the JSON response field "json.messages[1].content" should be "<expected>"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

    Examples:
      | case    | key     | append | expected                                  |
      | prepend | prepend | false  | Format your answer in JSON. List 3 colors |
      | append  | append  | true   | List 3 colors Format your answer in JSON. |

  # PD23: The policy targets the second-to-last message, $.messages[-2].content, in a conversation
  # of three messages, so -2 must land on the middle one. The middle message gets the text, joined
  # with exactly one space. The last must be unchanged, which shows -2 is not treated as -1, and
  # the first must be unchanged, which shows the index counts from the end and only one message
  # is decorated.
  Scenario: Decorate the second-to-last message's content
    Given I generate a unique value from "pd-second-last" and store it as "apiName"
    And I generate a unique API version from "pd-second-last" and store it as "apiVersion"
    And I generate a unique API context from "/pd-second-last" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3002      |
      | spec.operations        | [{"method":"POST","path":"/chat","policies":[{"name":"prompt-decorator","version":"v1","params":{"promptDecoratorConfig":{"text":"Answer in one word."},"jsonPath":"$.messages[-2].content"}}]},{"method":"GET","path":"/health"}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" until status 200 with body:
      """
      {"messages":[{"role":"system","content":"You are helpful."},{"role":"user","content":"Name a fruit."},{"role":"user","content":"Name a colour."}]}
      """
    Then the response should be valid JSON
    And the JSON response field "json.messages[0].content" should be "You are helpful."
    And the JSON response field "json.messages[1].content" should be "Answer in one word. Name a fruit."
    And the JSON response field "json.messages[2].content" should be "Name a colour."

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  # PD24: The last message's content is an empty string. The policy still joins the text and the
  # content with one space, so the backend receives the text followed by a single trailing space;
  # the request is forwarded, not rejected.
  Scenario: Decorate an empty message content
    Given I generate a unique value from "pd-empty-content" and store it as "apiName"
    And I generate a unique API version from "pd-empty-content" and store it as "apiVersion"
    And I generate a unique API context from "/pd-empty-content" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3002      |
      | spec.operations        | [{"method":"POST","path":"/chat","policies":[{"name":"prompt-decorator","version":"v1","params":{"promptDecoratorConfig":{"text":"Be concise."}}}]},{"method":"GET","path":"/health"}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" until status 200 with body:
      """
      {"messages":[{"role":"user","content":""}]}
      """
    Then the response should be valid JSON
    And the JSON response field "json.messages[0].content" should be "Be concise. "

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  # PD25: The last message's content holds newlines, double quotes and a backslash, written with
  # JSON escapes in the request. The policy must decode the body, add the text and encode it again
  # before forwarding. The backend's echo is decoded before the check, so the expected value is
  # written as the real characters, across lines, in a doc string: it can only match if the
  # gateway forwarded valid, correctly escaped JSON.
  Scenario: Decorate content that contains newlines, quotes and backslashes
    Given I generate a unique value from "pd-escaped-content" and store it as "apiName"
    And I generate a unique API version from "pd-escaped-content" and store it as "apiVersion"
    And I generate a unique API context from "/pd-escaped-content" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3002      |
      | spec.operations        | [{"method":"POST","path":"/chat","policies":[{"name":"prompt-decorator","version":"v1","params":{"promptDecoratorConfig":{"text":"Be concise."}}}]},{"method":"GET","path":"/health"}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" until status 200 with body:
      """
      {"messages":[{"role":"user","content":"First line\nShe said \"hi\"\nC:\\temp"}]}
      """
    Then the response should be valid JSON
    And the JSON response field "json.messages[0].content" should be:
      """
      Be concise. First line
      She said "hi"
      C:\temp
      """

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  # PD26: The last message's content holds an accented letter, Japanese text and emoji, which take
  # two to four bytes per character in UTF-8. The backend must receive "Be concise. " followed by
  # the original characters unchanged; a gateway that handled the text byte by byte could break
  # them.
  Scenario: Decorate content that contains unicode characters and emoji
    Given I generate a unique value from "pd-unicode-content" and store it as "apiName"
    And I generate a unique API version from "pd-unicode-content" and store it as "apiVersion"
    And I generate a unique API context from "/pd-unicode-content" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3002      |
      | spec.operations        | [{"method":"POST","path":"/chat","policies":[{"name":"prompt-decorator","version":"v1","params":{"promptDecoratorConfig":{"text":"Be concise."}}}]},{"method":"GET","path":"/health"}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" until status 200 with body:
      """
      {"messages":[{"role":"user","content":"Café ☕ 日本語 🎉"}]}
      """
    Then the response should be valid JSON
    And the JSON response field "json.messages[0].content" should be "Be concise. Café ☕ 日本語 🎉"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  # PD27: The decoration text itself holds a newline and double quotes. It sits in a table cell,
  # where Gherkin turns \n into a real line break, so the cell uses \\n to pass JSON's \n through;
  # \" needs no change. The backend must receive the text exactly as configured, line break and
  # quotes included, before the original content.
  Scenario: Decorate with a text that contains newlines and quotes
    Given I generate a unique value from "pd-escaped-text" and store it as "apiName"
    And I generate a unique API version from "pd-escaped-text" and store it as "apiVersion"
    And I generate a unique API context from "/pd-escaped-text" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3002      |
      | spec.operations        | [{"method":"POST","path":"/chat","policies":[{"name":"prompt-decorator","version":"v1","params":{"promptDecoratorConfig":{"text":"Be polite.\\nSay \"please\"."}}}]},{"method":"GET","path":"/health"}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" until status 200 with body:
      """
      {"messages":[{"role":"user","content":"Name a fruit."}]}
      """
    Then the response should be valid JSON
    And the JSON response field "json.messages[0].content" should be:
      """
      Be polite.
      Say "please". Name a fruit.
      """

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  # PD28: The same request is sent twice, and each must arrive decorated exactly once, so the
  # policy keeps no state between requests. The second request is sent once, without polling:
  # the route is already up, and a retry could hide a failure. Its exact check would catch an
  # accumulated "Be concise. Be concise. Hello".
  Scenario: Decorate a repeated request once each time
    Given I generate a unique value from "pd-repeat" and store it as "apiName"
    And I generate a unique API version from "pd-repeat" and store it as "apiVersion"
    And I generate a unique API context from "/pd-repeat" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3002      |
      | spec.operations        | [{"method":"POST","path":"/chat","policies":[{"name":"prompt-decorator","version":"v1","params":{"promptDecoratorConfig":{"text":"Be concise."}}}]},{"method":"GET","path":"/health"}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" until status 200 with body:
      """
      {"messages":[{"role":"user","content":"Hello"}]}
      """
    Then the response should be valid JSON
    And the JSON response field "json.messages[0].content" should be "Be concise. Hello"

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"messages":[{"role":"user","content":"Hello"}]}
      """
    Then the response status code should be 200
    And the response should be valid JSON
    And the JSON response field "json.messages[0].content" should be "Be concise. Hello"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  # PD29: The decoration text is 8 KiB long, generated at run time instead of pasted in. The
  # schema sets no length limit, so the API must deploy, and the backend must receive the whole
  # text before the original content: the check compares the full field, so a text cut short
  # anywhere would fail it.
  Scenario: Decorate with a text of several kilobytes
    Given I generate a value of 8 KiB of "Be brief" and store it as "longText"
    And I generate a unique value from "pd-long-text" and store it as "apiName"
    And I generate a unique API version from "pd-long-text" and store it as "apiVersion"
    And I generate a unique API context from "/pd-long-text" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3002      |
      | spec.operations        | [{"method":"POST","path":"/chat","policies":[{"name":"prompt-decorator","version":"v1","params":{"promptDecoratorConfig":{"text":"${CTX:longText}"}}}]},{"method":"GET","path":"/health"}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" until status 200 with body:
      """
      {"messages":[{"role":"user","content":"Hello"}]}
      """
    Then the response should be valid JSON
    And the JSON response field "json.messages[0].content" should be "${CTX:longText} Hello"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404
