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
Feature: Prompt template jsonPath mode
  As an API developer
  I want to limit template resolution to one field of the request body
  So that a template reference elsewhere in the body is left alone

  # When the jsonPath parameter is set, the policy reads the body as JSON, resolves references in
  # the one string field the path points at, and writes the whole body back as JSON. References in
  # any other field are not touched. Writing the body back can change the order of its keys, so
  # the scenarios where the body is rewritten check fields one by one rather than comparing the
  # whole forwarded body.
  #
  # The scenarios where the request succeeds use the testbench echo service
  # (http://testbench:3002), which replies with the request it received: "data" holds the body
  # exactly as text, and "json" holds it parsed.
  #
  # A request the policy cannot process gets a 500 with a
  # {"type":"PROMPT_TEMPLATE_ERROR","message":"..."} body and must not reach the backend. Those
  # scenarios use the testbench capture service, which keeps the last request it received on each
  # path. Each of them first sends a valid request until it is resolved and reaches capture, which
  # shows the policy is loaded, then sends the failing request once. Afterwards capture must still
  # hold the valid request: a forwarded failing request would have replaced it. Capture's memory is
  # shared by all scenarios in the block, so each scenario uses its own path.

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"
    And I resolve the "capture" service URL at "" and store it as "captureUpstream"

  # PT43, PT44: jsonPath points at the first message's content. The body holds the same kind of
  # reference in three places: the first message, the second message and a metadata field. Only
  # the first is resolved; the other two reach the backend as they were sent. Every other field
  # keeps its value too.
  Scenario: Resolve only the reference in the field jsonPath points at
    Given I generate a unique value from "pt-jsonpath" and store it as "apiName"
    And I generate a unique API version from "pt-jsonpath" and store it as "apiVersion"
    And I generate a unique API context from "/pt-jsonpath" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}                                                                                                                                                                           |
      | name                   | ${CTX:apiName}                                                                                                                                                                                      |
      | spec.displayName       | ${CTX:apiName}                                                                                                                                                                                      |
      | spec.version           | ${CTX:apiVersion}                                                                                                                                                                                   |
      | spec.context           | ${CTX:apiContext}/$version                                                                                                                                                                          |
      | spec.upstream.main.url | http://testbench:3002                                                                                                                                                                               |
      | spec.operations        | [{"method":"POST","path":"/chat","policies":[{"name":"prompt-template","version":"v1","params":{"templates":[{"name":"greet","template":"Hello [[name]]."}],"jsonPath":"$.messages[0].content"}}]}] |
    Then the resource creation response should indicate successful deployment

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" until status 200 with body:
      """
      {"model":"gpt-4o","temperature":0.2,"messages":[{"role":"user","content":"template://greet?name=Ann"},{"role":"assistant","content":"template://greet?name=Bob"}],"metadata":{"note":"template://greet?name=Cy"}}
      """
    Then the JSON response field "json.messages[0].content" should be "Hello Ann."
    And the JSON response field "json.messages[1].content" should be "template://greet?name=Bob"
    And the JSON response field "json.metadata.note" should be "template://greet?name=Cy"
    And the JSON response field "json.messages[0].role" should be "user"
    And the JSON response field "json.messages[1].role" should be "assistant"
    And the JSON response array field "json.messages" should have 2 items
    And the JSON response field "json.model" should be "gpt-4o"
    And the JSON response field "json.temperature" should be "0.2"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" until status 404

  # PT47: jsonPath picks an array item by index, counted from the start ([1]) or from the end
  # ([-1]). Both pick the second of two messages, so its reference is resolved, while the first
  # message holds a reference of its own that must stay as it is, which shows the wrong item was
  # not picked.
  Scenario Outline: Resolve the array item a jsonPath index picks (<case>)
    Given I generate a unique value from "pt-index-<key>" and store it as "apiName"
    And I generate a unique API version from "pt-index-<key>" and store it as "apiVersion"
    And I generate a unique API context from "/pt-index-<key>" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}                                                                                                                                                                |
      | name                   | ${CTX:apiName}                                                                                                                                                                           |
      | spec.displayName       | ${CTX:apiName}                                                                                                                                                                           |
      | spec.version           | ${CTX:apiVersion}                                                                                                                                                                        |
      | spec.context           | ${CTX:apiContext}/$version                                                                                                                                                               |
      | spec.upstream.main.url | http://testbench:3002                                                                                                                                                                    |
      | spec.operations        | [{"method":"POST","path":"/chat","policies":[{"name":"prompt-template","version":"v1","params":{"templates":[{"name":"greet","template":"Hello [[name]]."}],"jsonPath":"<jsonPath>"}}]}] |
    Then the resource creation response should indicate successful deployment

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" until status 200 with body:
      """
      {"messages":[{"role":"system","content":"template://greet?name=Bob"},{"role":"user","content":"template://greet?name=Ann"}]}
      """
    Then the JSON response field "json.messages[1].content" should be "Hello Ann."
    And the JSON response field "json.messages[0].content" should be "template://greet?name=Bob"
    And the JSON response array field "json.messages" should have 2 items

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" until status 404

    Examples:
      | case           | key      | jsonPath               |
      | from the start | positive | $.messages[1].content  |
      | from the end   | negative | $.messages[-1].content |

  # PT49: When the field jsonPath points at holds no reference, the body is forwarded exactly as
  # it was sent, byte for byte, without being written back as JSON. The body has spaces after the
  # colons, which a rewrite would drop, and a reference in another field, which must not be
  # resolved. A request with a reference in the field is sent first to show the policy runs here.
  Scenario: Forward the body unchanged when the jsonPath field has no reference
    Given I generate a unique value from "pt-jsonpath-no-ref" and store it as "apiName"
    And I generate a unique API version from "pt-jsonpath-no-ref" and store it as "apiVersion"
    And I generate a unique API context from "/pt-jsonpath-no-ref" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}                                                                                                                                                                  |
      | name                   | ${CTX:apiName}                                                                                                                                                                             |
      | spec.displayName       | ${CTX:apiName}                                                                                                                                                                             |
      | spec.version           | ${CTX:apiVersion}                                                                                                                                                                          |
      | spec.context           | ${CTX:apiContext}/$version                                                                                                                                                                 |
      | spec.upstream.main.url | http://testbench:3002                                                                                                                                                                      |
      | spec.operations        | [{"method":"POST","path":"/complete","policies":[{"name":"prompt-template","version":"v1","params":{"templates":[{"name":"greet","template":"Hello [[name]]."}],"jsonPath":"$.prompt"}}]}] |
    Then the resource creation response should indicate successful deployment

    # First show the policy runs on this route: a reference in the field is resolved.
    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/complete" until status 200 with body:
      """
      {"prompt":"template://greet?name=Ann"}
      """
    Then the JSON response field "json.prompt" should be "Hello Ann."

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/complete" with body:
      """
      {"model": "gpt-4o", "prompt": "No reference here", "note": "template://greet?name=Ann"}
      """
    Then the response status code should be 200
    And the JSON response field "data" should be:
      """
      {"model": "gpt-4o", "prompt": "No reference here", "note": "template://greet?name=Ann"}
      """

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/complete" until status 404

  # PT50: The template from PT23 (prompt_template_parameters.feature), with double quotes, a
  # backslash and a line break, is resolved once with jsonPath set and once without it. In both
  # modes the backend must get the same body, byte for byte, and it must be valid JSON whose
  # prompt is the template's own text. The body has a single key, so writing it back as JSON in
  # jsonPath mode cannot change any key order. In the table, every backslash of the JSON is
  # written twice, because a table cell reads "\\" as one backslash and "\n" as a line break. The
  # setting column is added to the policy's params as it is, so an empty cell means it is not
  # set.
  Scenario Outline: Forward a template with quotes and line breaks as the same prompt (<case>)
    Given I generate a unique value from "pt-escape-<key>" and store it as "apiName"
    And I generate a unique API version from "pt-escape-<key>" and store it as "apiVersion"
    And I generate a unique API context from "/pt-escape-<key>" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}                                                                                                                                                                                      |
      | name                   | ${CTX:apiName}                                                                                                                                                                                                 |
      | spec.displayName       | ${CTX:apiName}                                                                                                                                                                                                 |
      | spec.version           | ${CTX:apiVersion}                                                                                                                                                                                              |
      | spec.context           | ${CTX:apiContext}/$version                                                                                                                                                                                     |
      | spec.upstream.main.url | http://testbench:3002                                                                                                                                                                                          |
      | spec.operations        | [{"method":"POST","path":"/complete","policies":[{"name":"prompt-template","version":"v1","params":{"templates":[{"name":"quote","template":"He said \\"hi\\" to C:\\\\temp\\nLine two: [[x]]"}]<setting>}}]}] |
    Then the resource creation response should indicate successful deployment

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/complete" until status 200 with body:
      """
      {"prompt":"template://quote?x=done"}
      """
    Then the JSON response field "data" should be:
      """
      {"prompt":"He said \"hi\" to C:\\temp\nLine two: done"}
      """
    And the JSON response field "json.prompt" should be:
      """
      He said "hi" to C:\temp
      Line two: done
      """

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/complete" until status 404

    Examples:
      | case          | key           | setting                |
      | jsonPath set  | jsonpath      | ,"jsonPath":"$.prompt" |
      | whole payload | whole-payload |                        |

  # PT45, PT46: jsonPath is $.prompt, and the request has no string there: the key is missing, or
  # it holds an object or an array. The policy cannot read the field, so it rejects the request
  # with a message that says why, and the request is not forwarded.
  Scenario Outline: Reject a request whose jsonPath field cannot be read (<case>)
    Given I generate a unique value from "pt-bad-field-<key>" and store it as "apiName"
    And I generate a unique API version from "pt-bad-field-<key>" and store it as "apiVersion"
    And I generate a unique API context from "/pt-bad-field-<key>" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}                                                                                                                                                                        |
      | name                   | ${CTX:apiName}                                                                                                                                                                                   |
      | spec.displayName       | ${CTX:apiName}                                                                                                                                                                                   |
      | spec.version           | ${CTX:apiVersion}                                                                                                                                                                                |
      | spec.context           | ${CTX:apiContext}/$version                                                                                                                                                                       |
      | spec.upstream.main.url | ${CTX:captureUpstream}                                                                                                                                                                           |
      | spec.operations        | [{"method":"POST","path":"/<key>/complete","policies":[{"name":"prompt-template","version":"v1","params":{"templates":[{"name":"greet","template":"Hello [[name]]."}],"jsonPath":"$.prompt"}}]}] |
    Then the resource creation response should indicate successful deployment

    # Valid request first: it is resolved and forwarded, so the policy is loaded.
    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/<key>/complete" until status 200 with body:
      """
      {"prompt":"template://greet?name=Ann"}
      """
    And I send a "GET" request to the "capture" service at "/test/captured?path=/<key>/complete" until status 200
    Then the JSON response field "body" should be:
      """
      {"prompt":"Hello Ann."}
      """

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/<key>/complete" with body:
      """
      <body>
      """
    Then the response status code should be 500
    And the JSON response field "type" should be "PROMPT_TEMPLATE_ERROR"
    And the JSON response field "message" should be "<message>"

    # Capture still holds the valid request: the rejected one never reached the backend.
    When I send a "GET" request to the "capture" service at "/test/captured?path=/<key>/complete"
    Then the response status code should be 200
    And the JSON response field "body" should be:
      """
      {"prompt":"Hello Ann."}
      """

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/<key>/complete" until status 404

    Examples:
      | case           | key          | body                                                                 | message                                                                           |
      | missing key    | pt45-missing | {"messages":[{"role":"user","content":"template://greet?name=Ann"}]} | Error extracting value from JSONPath: key not found: prompt                       |
      | object at path | pt46-object  | {"prompt":{"text":"template://greet?name=Ann"}}                      | Error extracting value from JSONPath: value at JSONPath is not a string or number |
      | array at path  | pt46-array   | {"prompt":["template://greet?name=Ann"]}                             | Error extracting value from JSONPath: value at JSONPath is not a string or number |

  # PT48: With jsonPath set, the body must be JSON. A body cut off before its closing brace is
  # rejected before any field is read, and it is not forwarded. Only the fixed part of the message
  # is checked: the rest is Go's own parser error, whose wording depends on the Go version the
  # gateway was built with.
  Scenario: Reject a body that is not valid JSON when jsonPath is set
    Given I generate a unique value from "pt-not-json" and store it as "apiName"
    And I generate a unique API version from "pt-not-json" and store it as "apiVersion"
    And I generate a unique API context from "/pt-not-json" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}                                                                                                                                                                       |
      | name                   | ${CTX:apiName}                                                                                                                                                                                  |
      | spec.displayName       | ${CTX:apiName}                                                                                                                                                                                  |
      | spec.version           | ${CTX:apiVersion}                                                                                                                                                                               |
      | spec.context           | ${CTX:apiContext}/$version                                                                                                                                                                      |
      | spec.upstream.main.url | ${CTX:captureUpstream}                                                                                                                                                                          |
      | spec.operations        | [{"method":"POST","path":"/pt48/complete","policies":[{"name":"prompt-template","version":"v1","params":{"templates":[{"name":"greet","template":"Hello [[name]]."}],"jsonPath":"$.prompt"}}]}] |
    Then the resource creation response should indicate successful deployment

    # Valid request first: it is resolved and forwarded, so the policy is loaded.
    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/pt48/complete" until status 200 with body:
      """
      {"prompt":"template://greet?name=Ann"}
      """
    And I send a "GET" request to the "capture" service at "/test/captured?path=/pt48/complete" until status 200
    Then the JSON response field "body" should be:
      """
      {"prompt":"Hello Ann."}
      """

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/pt48/complete" with body:
      """
      {"prompt":"template://greet?name=Ann"
      """
    Then the response status code should be 500
    And the JSON response field "type" should be "PROMPT_TEMPLATE_ERROR"
    And the JSON response field "message" should contain "Error parsing JSON payload: "

    # Capture still holds the valid request: the rejected one never reached the backend.
    When I send a "GET" request to the "capture" service at "/test/captured?path=/pt48/complete"
    Then the response status code should be 200
    And the JSON response field "body" should be:
      """
      {"prompt":"Hello Ann."}
      """

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/pt48/complete" until status 404
