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
Feature: Prompt decorator request-time errors
  As an API developer
  I want a request the policy cannot decorate to be rejected with a clear error
  So that the backend never receives a request without its decoration

  # When the policy cannot decorate a request, it replies to the client itself with a 500 and a
  # {"type":"PROMPT_DECORATOR_ERROR","message":"..."} body, and does not forward the request.
  #
  # The backend is the testbench capture service. It keeps the last request it received on each
  # path, and a test can ask for it later. Each scenario first sends a valid request until it is
  # decorated and reaches capture, which shows the policy is loaded and the route reaches capture.
  # It then sends the failing request once. Afterwards capture must still hold a decorated request:
  # a forwarded failing request would have replaced it with an undecorated one. PD47 is the one
  # exception; its comment says why.
  #
  # The scenarios wait on the valid request, not the failing one: while a route is new, the
  # gateway itself answers 500 until the policy is loaded, so a 500 alone does not show that the
  # policy is running.
  #
  # Capture's memory is shared by all scenarios in the block, so each scenario uses its own
  # operation paths (/pd42/..., /<key>/...).

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"
    And I resolve the "capture" service URL at "" and store it as "captureUpstream"

  # PD40, PD41: jsonPath points at something the request does not have: a missing key, or an
  # index one past the end of the array. A request that has it is decorated and forwarded. One
  # that lacks it is rejected with a message that says what is missing, and is not forwarded.
  Scenario Outline: Reject a request whose jsonPath does not resolve (<case>)
    Given I generate a unique value from "pd-no-target-<key>" and store it as "apiName"
    And I generate a unique API version from "pd-no-target-<key>" and store it as "apiVersion"
    And I generate a unique API context from "/pd-no-target-<key>" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | ${CTX:captureUpstream}     |
      | spec.operations        | [{"method":"POST","path":"/<key>/chat","policies":[{"name":"prompt-decorator","version":"v1","params":{"promptDecoratorConfig":{<decoration>},"jsonPath":"<jsonPath>","append":false}}]},{"method":"GET","path":"/<key>/health"}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/<key>/health" until status 200

    # Valid request first: it is decorated and forwarded, so the policy is loaded.
    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/<key>/chat" until status 200 with body:
      """
      <controlBody>
      """
    And I send a "GET" request to the "capture" service at "/test/captured?path=/<key>/chat" until status 200
    Then the response body should contain "Be concise."

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/<key>/chat" with body:
      """
      <body>
      """
    Then the response status code should be 500
    And the JSON response field "type" should be "PROMPT_DECORATOR_ERROR"
    And the JSON response field "message" should be "<message>"
    # Capture still holds the decorated request: the rejected one never reached the backend.
    When I send a "GET" request to the "capture" service at "/test/captured?path=/<key>/chat"
    Then the response body should contain "Be concise."

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/<key>/health" until status 404

    Examples:
      | case               | key              | decoration                                             | jsonPath              | body                                                                                            | message                                                           | controlBody                                                                                                                    |
      | missing key        | pd40-missing-key | "messages":[{"role":"system","content":"Be concise."}] | $.nonexistent.field   | {"messages":[{"role":"user","content":"Hello"}]}                                                | Error extracting value from JSONPath: key not found: nonexistent  | {"nonexistent":{"field":[{"role":"user","content":"Hello"}]}}                                                                  |
      | index out of range | pd41-index-range | "text":"Be concise."                                   | $.messages[2].content | {"messages":[{"role":"system","content":"You are helpful."},{"role":"user","content":"Hello"}]} | Error extracting value from JSONPath: array index out of range: 2 | {"messages":[{"role":"system","content":"You are helpful."},{"role":"user","content":"Hi"},{"role":"user","content":"Hello"}]} |

  # PD42: messages mode, and the messages array holds a plain string next to a real message. The
  # same array without the string is decorated and forwarded. With the string, the policy names
  # the bad item and rejects the request, which is not forwarded.
  Scenario: Reject a messages array that holds an item that is not an object
    Given I generate a unique value from "pd-bad-item" and store it as "apiName"
    And I generate a unique API version from "pd-bad-item" and store it as "apiVersion"
    And I generate a unique API context from "/pd-bad-item" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | ${CTX:captureUpstream}     |
      | spec.operations        | [{"method":"POST","path":"/pd42/chat","policies":[{"name":"prompt-decorator","version":"v1","params":{"promptDecoratorConfig":{"messages":[{"role":"system","content":"Be concise."}]},"jsonPath":"$.messages","append":false}}]},{"method":"GET","path":"/pd42/health"}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/pd42/health" until status 200

    # Valid request first: it is decorated and forwarded, so the policy is loaded.
    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/pd42/chat" until status 200 with body:
      """
      {"messages":[{"role":"user","content":"Hi"}]}
      """
    And I send a "GET" request to the "capture" service at "/test/captured?path=/pd42/chat" until status 200
    Then the response body should contain "Be concise."

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/pd42/chat" with body:
      """
      {"messages":["Hello",{"role":"user","content":"Hi"}]}
      """
    Then the response status code should be 500
    And the JSON response field "type" should be "PROMPT_DECORATOR_ERROR"
    And the JSON response field "message" should be "Array contains non-map elements: malformed entries at index 0: type=string, value=Hello"
    # Capture still holds the decorated request: the rejected one never reached the backend.
    When I send a "GET" request to the "capture" service at "/test/captured?path=/pd42/chat"
    Then the response body should contain "Be concise."

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/pd42/health" until status 404

  # PD44, PD45: The body is not JSON: malformed JSON, plain text or form data, each sent with the
  # content type a client would use. The policy rejects it before reading any field, and it is not
  # forwarded. Only the fixed part of the message is checked: the rest is Go's own parser error,
  # whose wording depends on the Go version the gateway was built with.
  Scenario Outline: Reject a request whose body is not JSON (<case>)
    Given I generate a unique value from "pd-not-json-<key>" and store it as "apiName"
    And I generate a unique API version from "pd-not-json-<key>" and store it as "apiVersion"
    And I generate a unique API context from "/pd-not-json-<key>" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | ${CTX:captureUpstream}     |
      | spec.operations        | [{"method":"POST","path":"/<key>/chat","policies":[{"name":"prompt-decorator","version":"v1","params":{"promptDecoratorConfig":{"messages":[{"role":"system","content":"Be concise."}]},"jsonPath":"$.messages","append":false}}]},{"method":"GET","path":"/<key>/health"}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/<key>/health" until status 200

    # Valid request first: a JSON body is decorated and forwarded, so the policy is loaded.
    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/<key>/chat" until status 200 with body:
      """
      {"messages":[{"role":"user","content":"Hello"}]}
      """
    And I send a "GET" request to the "capture" service at "/test/captured?path=/<key>/chat" until status 200
    Then the response body should contain "Be concise."

    When I set header "Content-Type" to "<contentType>"
    And I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/<key>/chat" with body:
      """
      <body>
      """
    Then the response status code should be 500
    And the JSON response field "type" should be "PROMPT_DECORATOR_ERROR"
    And the JSON response field "message" should contain "Error parsing JSON payload: "
    # Capture still holds the decorated request: the rejected one never reached the backend.
    When I send a "GET" request to the "capture" service at "/test/captured?path=/<key>/chat"
    Then the response body should contain "Be concise."

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/<key>/health" until status 404

    Examples:
      | case           | key            | contentType                       | body                          |
      | malformed JSON | pd44-malformed | application/json                  | {invalid json}                |
      | plain text     | pd45-text      | text/plain                        | Hello, please summarise this. |
      | form data      | pd45-form      | application/x-www-form-urlencoded | prompt=Hello&lang=en          |

  # PD37, PD38, PD39: The JSON is valid, but jsonPath points at a value the mode can't decorate.
  # Text mode needs a string; messages mode needs an array. Nothing reaches the backend.
  Scenario Outline: Reject a request whose jsonPath target does not fit the mode (<case>)
    Given I generate a unique value from "pd-wrong-target-<key>" and store it as "apiName"
    And I generate a unique API version from "pd-wrong-target-<key>" and store it as "apiVersion"
    And I generate a unique API context from "/pd-wrong-target-<key>" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | ${CTX:captureUpstream}     |
      | spec.operations        | [{"method":"POST","path":"/<key>/chat","policies":[{"name":"prompt-decorator","version":"v1","params":{"promptDecoratorConfig":{<decoration>},"jsonPath":"<jsonPath>","append":false}}]},{"method":"GET","path":"/<key>/health"}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/<key>/health" until status 200

    # Valid request first: a value of the right type at jsonPath is decorated and forwarded, so
    # the policy is loaded.
    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/<key>/chat" until status 200 with body:
      """
      <controlBody>
      """
    And I send a "GET" request to the "capture" service at "/test/captured?path=/<key>/chat" until status 200
    Then the response body should contain "Be concise."

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/<key>/chat" with body:
      """
      {"messages":[{"role":"user","content":"Hello"}],"prompt":"Hello","count":3,"stream":true,"options":{"temperature":0.7}}
      """
    Then the response status code should be 500
    And the JSON response field "type" should be "PROMPT_DECORATOR_ERROR"
    And the JSON response field "message" should be "<message>"
    # Capture still holds the decorated request: the rejected one never reached the backend.
    When I send a "GET" request to the "capture" service at "/test/captured?path=/<key>/chat"
    Then the response body should contain "Be concise."

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/<key>/health" until status 404

    Examples: the mode does not match the target
      | case                      | key                  | decoration                                             | jsonPath   | message                                                                                                          | controlBody                                    |
      | text mode on an array     | pd37-text-array      | "text":"Be concise."                                   | $.messages | Invalid configuration for messages target: use promptDecoratorConfig.messages when jsonPath resolves to an array | {"messages":"Hello"}                           |
      | messages mode on a string | pd38-messages-string | "messages":[{"role":"system","content":"Be concise."}] | $.prompt   | Invalid configuration for string target: use promptDecoratorConfig.text when jsonPath resolves to a string       | {"prompt":[{"role":"user","content":"Hello"}]} |

    Examples: the target is neither text nor messages
      | case      | key          | decoration           | jsonPath  | message                                                                                                   | controlBody         |
      | a number  | pd39-number  | "text":"Be concise." | $.count   | Extracted value must be a string or an array of message objects: unexpected type: float64                 | {"count":"Hello"}   |
      | a boolean | pd39-boolean | "text":"Be concise." | $.stream  | Extracted value must be a string or an array of message objects: unexpected type: bool                    | {"stream":"Hello"}  |
      | an object | pd39-object  | "text":"Be concise." | $.options | Extracted value must be a string or an array of message objects: unexpected type: map[string]interface {} | {"options":"Hello"} |

  # PD43, PD46: The body is empty. The whole error the client receives (status, content type and
  # body) must match the response recorded before the policy declared its faults
  # (resources/expected-error-responses), so any change a client could see fails. That one shape
  # is shared by every error of this policy. Nothing reaches the backend.
  Scenario: Reject a request with an empty body
    Given I generate a unique value from "pd-empty-body" and store it as "apiName"
    And I generate a unique API version from "pd-empty-body" and store it as "apiVersion"
    And I generate a unique API context from "/pd-empty-body" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | ${CTX:captureUpstream}     |
      | spec.operations        | [{"method":"POST","path":"/pd43/chat","policies":[{"name":"prompt-decorator","version":"v1","params":{"promptDecoratorConfig":{"messages":[{"role":"system","content":"Be concise."}]},"jsonPath":"$.messages","append":false}}]},{"method":"GET","path":"/pd43/health"}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/pd43/health" until status 200

    # Valid request first: a request with a body is decorated and forwarded, so the policy is loaded.
    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/pd43/chat" until status 200 with body:
      """
      {"messages":[{"role":"user","content":"Hello"}]}
      """
    And I send a "GET" request to the "capture" service at "/test/captured?path=/pd43/chat" until status 200
    Then the response body should contain "Be concise."

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/pd43/chat" with body:
      """
      """
    Then the response should match the expected error response "prompt-decorator-empty-body"
    # Capture still holds the decorated request: the rejected one never reached the backend.
    When I send a "GET" request to the "capture" service at "/test/captured?path=/pd43/chat"
    Then the response body should contain "Be concise."

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/pd43/health" until status 404

  # PD47: The policy is on a GET operation, and the client sends a GET with no body. The policy
  # still runs and rejects it with the same error as an empty body, and nothing reaches the
  # backend. On gateway 1.2.0 a GET's body did not reach the policy either, so this scenario does
  # not use a GET as the valid request. It sends the GET first, waiting for the policy's own
  # error, and then uses a POST on the same path as the valid request.
  Scenario: Reject a GET request that has no body
    Given I generate a unique value from "pd-get-no-body" and store it as "apiName"
    And I generate a unique API version from "pd-get-no-body" and store it as "apiVersion"
    And I generate a unique API context from "/pd-get-no-body" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | ${CTX:captureUpstream}     |
      | spec.operations        | [{"method":"GET","path":"/pd47/chat","policies":[{"name":"prompt-decorator","version":"v1","params":{"promptDecoratorConfig":{"messages":[{"role":"system","content":"Be concise."}]},"jsonPath":"$.messages","append":false}}]},{"method":"POST","path":"/pd47/chat","policies":[{"name":"prompt-decorator","version":"v1","params":{"promptDecoratorConfig":{"messages":[{"role":"system","content":"Be concise."}]},"jsonPath":"$.messages","append":false}}]},{"method":"GET","path":"/pd47/health"}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/pd47/health" until status 200

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/pd47/chat" until status 500 and the response body contains "PROMPT_DECORATOR_ERROR"
    Then the response should match the expected error response "prompt-decorator-empty-body"
    When I send a "GET" request to the "capture" service at "/test/captured?path=/pd47/chat"
    Then the response status code should be 204

    # Valid request: a POST with a JSON body on the same path is decorated and forwarded.
    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/pd47/chat" until status 200 with body:
      """
      {"messages":[{"role":"user","content":"Hello"}]}
      """
    And I send a "GET" request to the "capture" service at "/test/captured?path=/pd47/chat" until status 200
    Then the response body should contain "Be concise."

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/pd47/health" until status 404
