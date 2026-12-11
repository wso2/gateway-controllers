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
Feature: Prompt template resolution
  As an API developer
  I want clients to send a short template reference instead of a full prompt
  So that every request uses the same prompt text, filled with the client's values

  # A client writes template://<name>?<key>=<value>&... in the request body. The policy looks up
  # the template with that name in its configuration, puts each value in place of the matching
  # [[key]] placeholder, and replaces the reference with the result.
  #
  # The backend is the testbench echo service (http://testbench:3002), which replies with the
  # request it received. Its "data" field holds the received body exactly as text, and its "json"
  # field holds the same body parsed. The policy's jsonPath parameter, which would limit it to one
  # field, is not set in this file, so the policy edits the whole body as text and changes only the
  # references. That is why most scenarios compare the whole of "data": it shows the reference was
  # resolved and that nothing else in the body changed.
  #
  # Values that contain a space are URL-encoded (%20) in every reference: a raw space ends the
  # reference, so the rest of the value would not be substituted.

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"

  # PT01, PT17: One template with three placeholders. The reference fills all three, so the
  # backend receives the finished sentence in place of the reference. The model field next to it
  # must arrive unchanged.
  Scenario: Resolve a template reference with query parameters
    Given I generate a unique value from "pt-simple" and store it as "apiName"
    And I generate a unique API version from "pt-simple" and store it as "apiVersion"
    And I generate a unique API context from "/pt-simple" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}                                                                                                                                                                            |
      | name                   | ${CTX:apiName}                                                                                                                                                                                       |
      | spec.displayName       | ${CTX:apiName}                                                                                                                                                                                       |
      | spec.version           | ${CTX:apiVersion}                                                                                                                                                                                    |
      | spec.context           | ${CTX:apiContext}/$version                                                                                                                                                                           |
      | spec.upstream.main.url | http://testbench:3002                                                                                                                                                                                |
      | spec.operations        | [{"method":"POST","path":"/complete","policies":[{"name":"prompt-template","version":"v1","params":{"templates":[{"name":"translate","template":"Translate from [[from]] to [[to]]: [[text]]"}]}}]}] |
    Then the resource creation response should indicate successful deployment

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/complete" until status 200 with body:
      """
      {"model":"gpt-4o-mini","prompt":"template://translate?from=english&to=spanish&text=Hello"}
      """
    Then the JSON response field "data" should be:
      """
      {"model":"gpt-4o-mini","prompt":"Translate from english to spanish: Hello"}
      """

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/complete" until status 404

  # PT16: Two templates are configured on the same operation. Each one is referenced by its own
  # name in a separate request, and each request must get its own template's text: the policy
  # keeps every template, not only the first or the last.
  Scenario: Resolve each of several configured templates by name
    Given I generate a unique value from "pt-several" and store it as "apiName"
    And I generate a unique API version from "pt-several" and store it as "apiVersion"
    And I generate a unique API context from "/pt-several" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}                                                                                                                                                                                                                                                             |
      | name                   | ${CTX:apiName}                                                                                                                                                                                                                                                                        |
      | spec.displayName       | ${CTX:apiName}                                                                                                                                                                                                                                                                        |
      | spec.version           | ${CTX:apiVersion}                                                                                                                                                                                                                                                                     |
      | spec.context           | ${CTX:apiContext}/$version                                                                                                                                                                                                                                                            |
      | spec.upstream.main.url | http://testbench:3002                                                                                                                                                                                                                                                                 |
      | spec.operations        | [{"method":"POST","path":"/complete","policies":[{"name":"prompt-template","version":"v1","params":{"templates":[{"name":"translate","template":"Translate from [[from]] to [[to]]: [[text]]"},{"name":"summarize","template":"Summarize in [[length]] sentences: [[content]]"}]}}]}] |
    Then the resource creation response should indicate successful deployment

    # The first template.
    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/complete" until status 200 with body:
      """
      {"prompt":"template://translate?from=english&to=french&text=Good%20morning"}
      """
    Then the JSON response field "json.prompt" should be "Translate from english to french: Good morning"

    # The second template, on the same route. The route already answered above, so this request
    # is not retried.
    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/complete" with body:
      """
      {"prompt":"template://summarize?length=3&content=This%20is%20a%20long%20article"}
      """
    Then the response status code should be 200
    And the JSON response field "json.prompt" should be "Summarize in 3 sentences: This is a long article"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/complete" until status 404

  # PT18: The reference names a template but has no query string at all. The template has no
  # placeholders, so its text is put in place of the reference as it is. What happens to
  # placeholders that get no value is tested with PT38.
  Scenario: Resolve a template reference without query parameters
    Given I generate a unique value from "pt-no-query" and store it as "apiName"
    And I generate a unique API version from "pt-no-query" and store it as "apiVersion"
    And I generate a unique API context from "/pt-no-query" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}                                                                                                                                                                                    |
      | name                   | ${CTX:apiName}                                                                                                                                                                                               |
      | spec.displayName       | ${CTX:apiName}                                                                                                                                                                                               |
      | spec.version           | ${CTX:apiVersion}                                                                                                                                                                                            |
      | spec.context           | ${CTX:apiContext}/$version                                                                                                                                                                                   |
      | spec.upstream.main.url | http://testbench:3002                                                                                                                                                                                        |
      | spec.operations        | [{"method":"POST","path":"/complete","policies":[{"name":"prompt-template","version":"v1","params":{"templates":[{"name":"greeting","template":"You are a friendly assistant. Greet the user warmly."}]}}]}] |
    Then the resource creation response should indicate successful deployment

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/complete" until status 200 with body:
      """
      {"prompt":"template://greeting"}
      """
    Then the JSON response field "data" should be:
      """
      {"prompt":"You are a friendly assistant. Greet the user warmly."}
      """

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/complete" until status 404

  # PT19, PT20: One request holds more than one reference, and every one of them must be
  # resolved. In the first case two different templates are referenced from two system messages;
  # the user message has no reference and must arrive unchanged. In the second case the same
  # reference appears twice in one prompt (the space after "Ann" ends the first one), and both
  # copies must be replaced.
  Scenario Outline: Resolve every template reference in a request (<case>)
    Given I generate a unique value from "pt-many-refs-<key>" and store it as "apiName"
    And I generate a unique API version from "pt-many-refs-<key>" and store it as "apiVersion"
    And I generate a unique API context from "/pt-many-refs-<key>" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}                                                                                                    |
      | name                   | ${CTX:apiName}                                                                                                               |
      | spec.displayName       | ${CTX:apiName}                                                                                                               |
      | spec.version           | ${CTX:apiVersion}                                                                                                            |
      | spec.context           | ${CTX:apiContext}/$version                                                                                                   |
      | spec.upstream.main.url | http://testbench:3002                                                                                                        |
      | spec.operations        | [{"method":"POST","path":"/chat","policies":[{"name":"prompt-template","version":"v1","params":{"templates":<templates>}}]}] |
    Then the resource creation response should indicate successful deployment

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" until status 200 with body:
      """
      <body>
      """
    Then the JSON response field "data" should be:
      """
      <forwarded>
      """

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" until status 404

    Examples:
      | case                    | key       | templates                                                                                                               | body                                                                                                                                                                                  | forwarded                                                                                                                                                                   |
      | two different templates | different | [{"name":"system","template":"You are a [[role]] assistant."},{"name":"task","template":"Your task is to [[action]]."}] | {"messages":[{"role":"system","content":"template://system?role=helpful"},{"role":"system","content":"template://task?action=answer%20questions"},{"role":"user","content":"Hello"}]} | {"messages":[{"role":"system","content":"You are a helpful assistant."},{"role":"system","content":"Your task is to answer questions."},{"role":"user","content":"Hello"}]} |
      | same reference twice    | repeated  | [{"name":"greet","template":"Hello [[name]]."}]                                                                         | {"prompt":"template://greet?name=Ann Then again: template://greet?name=Ann"}                                                                                                          | {"prompt":"Hello Ann. Then again: Hello Ann."}                                                                                                                              |

  # PT21, PT22: With jsonPath not set, the policy looks for references in the whole body, not
  # only in the prompt. In the first case the reference is in a chat message's content; in the
  # second it is in a metadata field that is not a prompt at all, and it is resolved there too.
  # Every other field, including "temperature" in the first case, must reach the backend exactly
  # as it was sent.
  Scenario Outline: Resolve a template reference wherever it is in the body (<case>)
    Given I generate a unique value from "pt-where-<key>" and store it as "apiName"
    And I generate a unique API version from "pt-where-<key>" and store it as "apiVersion"
    And I generate a unique API context from "/pt-where-<key>" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}                                                                                                                                                    |
      | name                   | ${CTX:apiName}                                                                                                                                                               |
      | spec.displayName       | ${CTX:apiName}                                                                                                                                                               |
      | spec.version           | ${CTX:apiVersion}                                                                                                                                                            |
      | spec.context           | ${CTX:apiContext}/$version                                                                                                                                                   |
      | spec.upstream.main.url | http://testbench:3002                                                                                                                                                        |
      | spec.operations        | [{"method":"POST","path":"/chat","policies":[{"name":"prompt-template","version":"v1","params":{"templates":[{"name":"intro","template":"I need help with [[topic]]."}]}}]}] |
    Then the resource creation response should indicate successful deployment

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" until status 200 with body:
      """
      <body>
      """
    Then the JSON response field "data" should be:
      """
      <forwarded>
      """

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" until status 404

    Examples:
      | case                 | key      | body                                                                                                                                                            | forwarded                                                                                                                                                  |
      | chat message content | message  | {"model":"gpt-4o-mini","temperature":0.2,"messages":[{"role":"system","content":"You are helpful."},{"role":"user","content":"template://intro?topic=coding"}]} | {"model":"gpt-4o-mini","temperature":0.2,"messages":[{"role":"system","content":"You are helpful."},{"role":"user","content":"I need help with coding."}]} |
      | non-prompt field     | metadata | {"metadata":{"note":"template://intro?topic=billing"},"messages":[{"role":"user","content":"Hi"}]}                                                              | {"metadata":{"note":"I need help with billing."},"messages":[{"role":"user","content":"Hi"}]}                                                              |

  # PT32: A body without any template reference must reach the backend unchanged, byte for byte.
  # It is written with spaces after the colons on purpose: the policy leaves a body without
  # references untouched, so even its spacing must arrive as it was sent. Checking an unchanged
  # body alone would also pass if the policy never ran, so a request with a reference is sent
  # first to the same route, and it must be resolved.
  Scenario: Forward a body without a template reference unchanged
    Given I generate a unique value from "pt-no-ref" and store it as "apiName"
    And I generate a unique API version from "pt-no-ref" and store it as "apiVersion"
    And I generate a unique API context from "/pt-no-ref" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}                                                                                                                                          |
      | name                   | ${CTX:apiName}                                                                                                                                                     |
      | spec.displayName       | ${CTX:apiName}                                                                                                                                                     |
      | spec.version           | ${CTX:apiVersion}                                                                                                                                                  |
      | spec.context           | ${CTX:apiContext}/$version                                                                                                                                         |
      | spec.upstream.main.url | http://testbench:3002                                                                                                                                              |
      | spec.operations        | [{"method":"POST","path":"/complete","policies":[{"name":"prompt-template","version":"v1","params":{"templates":[{"name":"test","template":"Test [[param]]"}]}}]}] |
    Then the resource creation response should indicate successful deployment

    # First show the policy runs on this route: a reference here is resolved.
    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/complete" until status 200 with body:
      """
      {"prompt":"template://test?param=one"}
      """
    Then the JSON response field "json.prompt" should be "Test one"

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/complete" with body:
      """
      {"model": "gpt-4o-mini", "prompt": "This is a regular prompt without a template reference"}
      """
    Then the response status code should be 200
    And the JSON response field "data" should be:
      """
      {"model": "gpt-4o-mini", "prompt": "This is a regular prompt without a template reference"}
      """

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/complete" until status 404
