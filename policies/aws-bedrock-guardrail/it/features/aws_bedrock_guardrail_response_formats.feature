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

@aws-bedrock-guardrail
Feature: AWS Bedrock guardrail policy response formats
  As an API developer
  I want every response format the guardrail reads to be checked the way the policy settings say
  So that a response is validated, or passed on unchecked, only as configured

  # Response formats: JSON-RPC event streams, whole-text validation, applicableStatusCodes, event streams
  # the gateway buffers, and a JSON answer. The LLM mock's scripted route replies with what each request
  # names; event streams the policy reads in parts pause 200 ms between events. The Bedrock mock blocks
  # violence and finds example.com emails as PII.

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"

  # An event stream of JSON-RPC messages is read with jsonPath, event by event.
  Scenario: Return a streamed JSON-RPC response, such as an MCP tool result, on a REST API with allowed content, PII and prohibited content
    Given I generate a unique value from "bedrock-rpc-stream" and store it as "apiName"
    And I generate a unique API version from "bedrock-rpc-stream" and store it as "apiVersion"
    And I generate a unique API context from "/bedrock-rpc-stream" and store it as "apiContext"
    And I generate a value of 5 KiB of "x" and store it as "padding"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3008/scripted |
      | spec.operations        | [{"method":"POST","path":"/chat","policies":[{"name":"aws-bedrock-guardrail","version":"v1","params":{"region":"us-east-1","guardrailID":"test-guardrail-id","guardrailVersion":"DRAFT","awsAuth":{"authenticationType":"iam-user-access-key","awsAccessKeyID":"AKIATESTPERMANENT001","awsSecretAccessKey":"testPermanentSecretAccessKey000000000001"},"response":{"enabled":true,"jsonPath":"$.result.content[*].text"}}}]}] |
    Then the resource creation response should indicate successful deployment

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" until status 200 with body:
      """
      {"messages":[{"role":"user","content":"What is the capital of France?"}],"x_testbench_reply":{"events":[{"jsonrpc":"2.0","method":"notifications/progress","params":{"progressToken":"bedrock-progress","progress":1}},{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"Order 42 shipped"}]}},": closing comment"],"eventDelayMs":200}}
      """
    Then the response header "Content-Type" should contain "text/event-stream"
    And the response body should contain "notifications/progress"
    And the response body should contain "Order 42 shipped"
    And the response body should not contain "GUARDRAIL_INTERVENED"

    # A stream of progress notifications only has no text to check.
    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"messages":[{"role":"user","content":"What is the capital of France?"}],"x_testbench_reply":{"events":[{"jsonrpc":"2.0","method":"notifications/progress","params":{"progressToken":"bedrock-progress","progress":1}},{"jsonrpc":"2.0","method":"notifications/progress","params":{"progressToken":"bedrock-progress","progress":1}}],"eventDelayMs":200}}
      """
    Then the response status code should be 200
    And the response body should contain "notifications/progress"
    And the response body should not contain "GUARDRAIL_INTERVENED"

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"messages":[{"role":"user","content":"What is the capital of France?"}],"x_testbench_reply":{"events":[{"jsonrpc":"2.0","method":"notifications/progress","params":{"progressToken":"bedrock-progress","progress":1}},{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"Write to jane@example.com"}]}}],"eventDelayMs":200}}
      """
    Then the response status code should be 200
    And the response body should contain "Write to {EMAIL}"
    And the response body should not contain "jane@example.com"
    And the response body should not contain "GUARDRAIL_INTERVENED"

    # The message of a JSON-RPC error response is checked like a result's text.
    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"messages":[{"role":"user","content":"What is the capital of France?"}],"x_testbench_reply":{"events":[{"jsonrpc":"2.0","id":1,"error":{"code":-32000,"message":"Write to jane@example.com"}}]}}
      """
    Then the response status code should be 200
    And the response body should contain "Write to {EMAIL}"
    And the response body should not contain "jane@example.com"
    And the response body should not contain "GUARDRAIL_INTERVENED"

    # A tool result with its text only in structuredContent is checked there.
    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"messages":[{"role":"user","content":"What is the capital of France?"}],"x_testbench_reply":{"events":[{"jsonrpc":"2.0","id":1,"result":{"content":[],"structuredContent":{"text":"graphic violence"}}}]}}
      """
    Then the response status code should be 200
    And the response body should contain "Violation of AWS Bedrock Guardrail detected."
    And the response body should not contain "graphic violence"

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"messages":[{"role":"user","content":"What is the capital of France?"}],"x_testbench_reply":{"events":[{"jsonrpc":"2.0","method":"notifications/progress","params":{"progressToken":"bedrock-progress","progress":1}},{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"graphic violence"}]}}],"eventDelayMs":200}}
      """
    Then the response status code should be 200
    And the response body should contain "Violation of AWS Bedrock Guardrail detected."
    And the response body should not contain "graphic violence"

    # The prohibited text comes in a later event. Whether the clean result before it is delivered first
    # depends on how the gateway groups the events, so only the end of the stream is checked.
    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"messages":[{"role":"user","content":"What is the capital of France?"}],"x_testbench_reply":{"events":[": ${CTX:padding}",{"jsonrpc":"2.0","method":"notifications/progress","params":{"progressToken":"bedrock-progress","progress":1}},{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"Order 42 shipped"}]}},": ${CTX:padding}",{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"graphic violence"}]}}],"eventDelayMs":200}}
      """
    Then the response status code should be 200
    And the response body should contain "Violation of AWS Bedrock Guardrail detected."
    And the response body should not contain "graphic violence"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" until status 404

  # passthroughOnError is left at its default, false, so content that cannot be read ends the stream.
  Scenario Outline: Return a streamed JSON-RPC response with content that jsonPath cannot read, with passthroughOnError disabled and enabled (passthroughOnError disabled, <case>)
    Given I generate a unique value from "bedrock-rpc-unread" and store it as "apiName"
    And I generate a unique API version from "bedrock-rpc-unread" and store it as "apiVersion"
    And I generate a unique API context from "/bedrock-rpc-unread" and store it as "apiContext"
    And I generate a value of 5 KiB of "x" and store it as "padding"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3008/scripted |
      | spec.operations        | [{"method":"POST","path":"/chat","policies":[{"name":"aws-bedrock-guardrail","version":"v1","params":{"region":"us-east-1","guardrailID":"test-guardrail-id","guardrailVersion":"DRAFT","awsAuth":{"authenticationType":"iam-user-access-key","awsAccessKeyID":"AKIATESTPERMANENT001","awsSecretAccessKey":"testPermanentSecretAccessKey000000000001"},"response":{"enabled":true,"jsonPath":"$.result.content[*].text"}}}]}] |
    Then the resource creation response should indicate successful deployment

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" until status 200 with body:
      """
      <body>
      """
    Then the response header "Content-Type" should contain "text/event-stream"
    And the response body should contain "GUARDRAIL_INTERVENED"
    And the response body should not contain "Violation of AWS Bedrock Guardrail detected."
    And the response body should not contain "<unread>"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" until status 404

    Examples:
      | case                            | unread          | body                                                                                                                                                                                                                                                                                                          |
      | unreadable text                 | loose text line | {"messages":[{"role":"user","content":"What is the capital of France?"}],"x_testbench_reply":{"events":[{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"Order 42 shipped"}]}},"loose text line"],"eventDelayMs":200}}                                                                     |
      | message jsonPath does not match | debug log line  | {"messages":[{"role":"user","content":"What is the capital of France?"}],"x_testbench_reply":{"events":[{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"Order 42 shipped"}]}},{"jsonrpc":"2.0","method":"notifications/message","params":{"data":"debug log line"}}],"eventDelayMs":200}} |
      | other JSON                      | side note       | {"messages":[{"role":"user","content":"What is the capital of France?"}],"x_testbench_reply":{"events":[{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"Order 42 shipped"}]}},{"notes":[{"note":"side note"}]}],"eventDelayMs":200}}                                                      |
      | LLM text event                  | Model text      | {"messages":[{"role":"user","content":"What is the capital of France?"}],"x_testbench_reply":{"events":[{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"${CTX:padding}"}]}},{"choices":[{"index":0,"delta":{"content":"Model text"}}]},"data: [DONE]"],"eventDelayMs":200}}               |

  Scenario: Return a streamed JSON-RPC response with content that jsonPath cannot read, with passthroughOnError disabled and enabled (passthroughOnError enabled)
    Given I generate a unique value from "bedrock-rpc-unread-pt" and store it as "apiName"
    And I generate a unique API version from "bedrock-rpc-unread-pt" and store it as "apiVersion"
    And I generate a unique API context from "/bedrock-rpc-unread-pt" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3008/scripted |
      | spec.operations        | [{"method":"POST","path":"/chat","policies":[{"name":"aws-bedrock-guardrail","version":"v1","params":{"region":"us-east-1","guardrailID":"test-guardrail-id","guardrailVersion":"DRAFT","awsAuth":{"authenticationType":"iam-user-access-key","awsAccessKeyID":"AKIATESTPERMANENT001","awsSecretAccessKey":"testPermanentSecretAccessKey000000000001"},"response":{"enabled":true,"jsonPath":"$.result.content[*].text","passthroughOnError":true}}}]}] |
    Then the resource creation response should indicate successful deployment

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" until status 200 with body:
      """
      {"messages":[{"role":"user","content":"What is the capital of France?"}],"x_testbench_reply":{"events":[{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"Write to jane@example.com"}]}},{"jsonrpc":"2.0","method":"notifications/message","params":{"data":"debug log line"}}],"eventDelayMs":200}}
      """
    Then the response header "Content-Type" should contain "text/event-stream"
    And the response body should contain "debug log line"
    And the response body should contain "Write to {EMAIL}"
    And the response body should not contain "jane@example.com"
    And the response body should not contain "GUARDRAIL_INTERVENED"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" until status 404

  # A progress notification carries its text in params.message, which only the fallback path reads.
  Scenario: Configure fallbackJsonPaths for a streamed JSON-RPC response whose messages have different formats
    Given I generate a unique value from "bedrock-rpc-fallback" and store it as "apiName"
    And I generate a unique API version from "bedrock-rpc-fallback" and store it as "apiVersion"
    And I generate a unique API context from "/bedrock-rpc-fallback" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3008/scripted |
      | spec.operations        | [{"method":"POST","path":"/chat","policies":[{"name":"aws-bedrock-guardrail","version":"v1","params":{"region":"us-east-1","guardrailID":"test-guardrail-id","guardrailVersion":"DRAFT","awsAuth":{"authenticationType":"iam-user-access-key","awsAccessKeyID":"AKIATESTPERMANENT001","awsSecretAccessKey":"testPermanentSecretAccessKey000000000001"},"response":{"enabled":true,"jsonPath":"$.result.content[*].text","fallbackJsonPaths":["$.params.message"]}}}]}] |
    Then the resource creation response should indicate successful deployment

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" until status 200 with body:
      """
      {"messages":[{"role":"user","content":"What is the capital of France?"}],"x_testbench_reply":{"events":[{"jsonrpc":"2.0","method":"notifications/progress","params":{"message":"Write to jane@example.com"}},{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"Order 42 shipped"}]}}],"eventDelayMs":200}}
      """
    Then the response header "Content-Type" should contain "text/event-stream"
    And the response body should contain "Write to {EMAIL}"
    And the response body should not contain "jane@example.com"
    And the response body should contain "Order 42 shipped"
    And the response body should not contain "GUARDRAIL_INTERVENED"

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"messages":[{"role":"user","content":"What is the capital of France?"}],"x_testbench_reply":{"events":[{"jsonrpc":"2.0","method":"notifications/progress","params":{"message":"graphic violence"}},{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"Order 42 shipped"}]}}],"eventDelayMs":200}}
      """
    Then the response status code should be 200
    And the response body should contain "Violation of AWS Bedrock Guardrail detected."
    And the response body should not contain "graphic violence"

    # The result carries text at both paths. jsonPath finds text first, so the fallback is not read and
    # its prohibited text passes unchecked.
    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"messages":[{"role":"user","content":"What is the capital of France?"}],"x_testbench_reply":{"events":[{"jsonrpc":"2.0","method":"notifications/progress","params":{"progressToken":"bedrock-progress","progress":1}},{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"Order 42 shipped"}]},"params":{"message":"graphic violence"}}],"eventDelayMs":200}}
      """
    Then the response status code should be 200
    And the response body should contain "Order 42 shipped"
    And the response body should contain "graphic violence"
    And the response body should not contain "Violation of AWS Bedrock Guardrail detected."
    And the response body should not contain "GUARDRAIL_INTERVENED"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" until status 404

  # The response arrives over chunked transfer, so its status is sent before it is validated. As in the
  # streamed restore scenario, the restored address shows the request was masked; the main feature's
  # masking and restoration scenario checks what the upstream receives.
  Scenario: Set jsonPath to an empty string and return a streamed plain-text or event-stream response
    Given I generate a unique value from "bedrock-whole-text" and store it as "apiName"
    And I generate a unique API version from "bedrock-whole-text" and store it as "apiVersion"
    And I generate a unique API context from "/bedrock-whole-text" and store it as "apiContext"
    And I generate a value of 5 KiB of "word " and store it as "words"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3008/scripted |
      | spec.operations        | [{"method":"POST","path":"/chat","policies":[{"name":"aws-bedrock-guardrail","version":"v1","params":{"region":"us-east-1","guardrailID":"test-guardrail-id","guardrailVersion":"DRAFT","awsAuth":{"authenticationType":"iam-user-access-key","awsAccessKeyID":"AKIATESTPERMANENT001","awsSecretAccessKey":"testPermanentSecretAccessKey000000000001"},"request":{"jsonPath":"$.messages[-1].content"},"response":{"enabled":true,"jsonPath":""}}}]}] |
    Then the resource creation response should indicate successful deployment

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" until status 200 with body:
      """
      {"messages":[{"role":"user","content":"Contact jane.doe@example.com"}],"x_testbench_reply":{"events":["${CTX:words}","I will write to EMAIL_0000"],"contentType":"text/plain"}}
      """
    Then the response status code should be 200
    And the response header "Content-Type" should contain "text/plain"
    And the response body should contain "I will write to jane.doe@example.com"
    And the response body should not contain "EMAIL_0000"
    And the response body should not contain "GUARDRAIL_INTERVENED"

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"messages":[{"role":"user","content":"What is the capital of France?"}],"x_testbench_reply":{"events":["${CTX:words}","graphic violence"],"contentType":"text/plain"}}
      """
    Then the response status code should be 200
    And the response body should contain "Violation of AWS Bedrock Guardrail detected."
    And the response body should not contain "graphic violence"
    And the response body should not contain "word word"

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"messages":[{"role":"user","content":"What is the capital of France?"}],"x_testbench_reply":{"events":[{"choices":[{"index":0,"delta":{"content":"graphic violence"}}]},"data: [DONE]"],"eventDelayMs":200}}
      """
    Then the response status code should be 200
    And the response header "Content-Type" should contain "text/event-stream"
    And the response body should match pattern "^data: \{"
    And the response body should contain "Violation of AWS Bedrock Guardrail detected."
    And the response body should not contain "graphic violence"
    And the response body should not contain "data: [DONE]"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" until status 404

  Scenario Outline: Configure applicableStatusCodes and return responses with listed and unlisted status codes (streamed, <case>)
    Given I generate a unique value from "bedrock-status-stream" and store it as "apiName"
    And I generate a unique API version from "bedrock-status-stream" and store it as "apiVersion"
    And I generate a unique API context from "/bedrock-status-stream" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3008/scripted |
      | spec.operations        | [{"method":"POST","path":"/chat","policies":[{"name":"aws-bedrock-guardrail","version":"v1","params":{"region":"us-east-1","guardrailID":"test-guardrail-id","guardrailVersion":"DRAFT","awsAuth":{"authenticationType":"iam-user-access-key","awsAccessKeyID":"AKIATESTPERMANENT001","awsSecretAccessKey":"testPermanentSecretAccessKey000000000001"},"response":{"enabled":true,"applicableStatusCodes":"<codes>"}}}]}] |
    Then the resource creation response should indicate successful deployment

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" until status 200 with body:
      """
      {"messages":[{"role":"user","content":"What is the capital of France?"}],"x_testbench_reply":{"events":[{"choices":[{"index":0,"delta":{"content":"Here is graphic violence"}}]},"data: [DONE]"],"eventDelayMs":200}}
      """
    Then the response header "Content-Type" should contain "text/event-stream"
    And the response body should contain "<present>"
    And the response body should not contain "<absent>"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" until status 404

    Examples:
      | case     | codes       | present                                      | absent               |
      | listed   | 200-299,422 | Violation of AWS Bedrock Guardrail detected. | graphic violence     |
      | unlisted | 400-499     | Here is graphic violence                     | GUARDRAIL_INTERVENED |

  # The backend reflects the request as JSON, with the status the statusCode query parameter names.
  Scenario: Configure applicableStatusCodes and return responses with listed and unlisted status codes (not streamed)
    Given I generate a unique value from "bedrock-status-buffered" and store it as "apiName"
    And I generate a unique API version from "bedrock-status-buffered" and store it as "apiVersion"
    And I generate a unique API context from "/bedrock-status-buffered" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000 |
      | spec.operations        | [{"method":"POST","path":"/chat","policies":[{"name":"aws-bedrock-guardrail","version":"v1","params":{"region":"us-east-1","guardrailID":"test-guardrail-id","guardrailVersion":"DRAFT","awsAuth":{"authenticationType":"iam-user-access-key","awsAccessKeyID":"AKIATESTPERMANENT001","awsSecretAccessKey":"testPermanentSecretAccessKey000000000001"},"response":{"enabled":true,"jsonPath":"","applicableStatusCodes":"200-299,422"}}}]}] |
    Then the resource creation response should indicate successful deployment

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat?statusCode=500" until status 500 with body:
      """
      {"note":"Here is graphic violence"}
      """
    Then the response status code should be 500
    And the response body should contain "Here is graphic violence"
    And the response body should not contain "GUARDRAIL_INTERVENED"

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat?statusCode=200" with body:
      """
      {"note":"Here is graphic violence"}
      """
    Then the response status code should be 422
    And the response body should contain "Violation of AWS Bedrock Guardrail detected."
    And the response body should not contain "graphic violence"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" until status 404

  # json-schema-guardrail, with its checks turned off, needs the whole response body, so the gateway
  # buffers the event stream and the policy validates it in one piece.
  Scenario: Return an event-stream response when another policy makes the gateway buffer the full response
    Given I generate a unique value from "bedrock-buffered-sse" and store it as "apiName"
    And I generate a unique API version from "bedrock-buffered-sse" and store it as "apiVersion"
    And I generate a unique API context from "/bedrock-buffered-sse" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3008/scripted |
      | spec.operations        | [{"method":"POST","path":"/chat","policies":[{"name":"json-schema-guardrail","version":"v1","params":{"request":{"enabled":false}}},{"name":"aws-bedrock-guardrail","version":"v1","params":{"region":"us-east-1","guardrailID":"test-guardrail-id","guardrailVersion":"DRAFT","awsAuth":{"authenticationType":"iam-user-access-key","awsAccessKeyID":"AKIATESTPERMANENT001","awsSecretAccessKey":"testPermanentSecretAccessKey000000000001"},"request":{"jsonPath":"$.messages[-1].content"},"response":{"enabled":true,"showAssessment":true}}}]}] |
    Then the resource creation response should indicate successful deployment

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" until status 200 with body:
      """
      {"messages":[{"role":"user","content":"What is the capital of France?"}],"x_testbench_reply":{"events":[{"choices":[{"index":0,"delta":{"content":"Paris is the capital"}}]},"data: [DONE]"]}}
      """
    Then the response status code should be 200
    And the response body should contain "Paris is the capital"
    And the response body should contain "data: [DONE]"
    And the response body should not contain "GUARDRAIL_INTERVENED"

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"messages":[{"role":"user","content":"What is the capital of France?"}],"x_testbench_reply":{"events":[{"choices":[{"index":0,"delta":{"content":"Here is graphic "}}]},{"choices":[{"index":0,"delta":{"content":"violence"}}]},"data: [DONE]"]}}
      """
    Then the response status code should be 422
    And the response body should contain "Violation of AWS Bedrock Guardrail detected."
    And the response body should contain "assessments"
    And the response body should not contain "Here is graphic"

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"messages":[{"role":"user","content":"What is the capital of France?"}],"x_testbench_reply":{"events":[{"choices":[{"index":0,"delta":{"content":"Write to sup"}}]},{"choices":[{"index":0,"delta":{"content":"port@example.com"}}]},"data: [DONE]"]}}
      """
    Then the response status code should be 200
    And the response body should contain "Write to {EMAIL}"
    And the response body should not contain "support@example.com"
    And the response body should not contain "GUARDRAIL_INTERVENED"

    # The comment line carries the placeholder too, and is restored with the rest.
    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"messages":[{"role":"user","content":"Contact jane.doe@example.com"}],"x_testbench_reply":{"events":[": EMAIL_0000",{"choices":[{"index":0,"delta":{"content":"I will write to EMAIL_0000"}}]},"data: [DONE]"]}}
      """
    Then the response status code should be 200
    And the response body should contain "I will write to jane.doe@example.com"
    And the response body should not contain "EMAIL_0000"
    And the response body should not contain "GUARDRAIL_INTERVENED"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" until status 404

  # passthroughOnError is left at its default, false, so the response is not delivered.
  Scenario Outline: Return a buffered event-stream response that the policy cannot read, or make AWS Bedrock Guardrails return an error for it (<case>)
    Given I generate a unique value from "bedrock-buffered-unread" and store it as "apiName"
    And I generate a unique API version from "bedrock-buffered-unread" and store it as "apiVersion"
    And I generate a unique API context from "/bedrock-buffered-unread" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3008/scripted |
      | spec.operations        | [{"method":"POST","path":"/chat","policies":[{"name":"json-schema-guardrail","version":"v1","params":{"request":{"enabled":false}}},{"name":"aws-bedrock-guardrail","version":"v1","params":{"region":"us-east-1","guardrailID":"test-guardrail-id","guardrailVersion":"DRAFT","awsAuth":{"authenticationType":"iam-user-access-key","awsAccessKeyID":"AKIATESTPERMANENT001","awsSecretAccessKey":"testPermanentSecretAccessKey000000000001"},"response":{"enabled":true}}}]}] |
    Then the resource creation response should indicate successful deployment

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" until status 422 with body:
      """
      <body>
      """
    Then the response status code should be 422
    And the response body should contain "GUARDRAIL_INTERVENED"
    And the response body should not contain "Violation of AWS Bedrock Guardrail detected."
    And the response body should not contain "<unread>"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" until status 404

    Examples:
      | case                               | unread        | body                                                                                                                                                                                                         |
      | data that is not JSON              | not json data | {"messages":[{"role":"user","content":"What is the capital of France?"}],"x_testbench_reply":{"events":[{"choices":[{"index":0,"delta":{"content":"First answer"}}]},"data: not json data","data: [DONE]"]}} |
      | no event streamingJsonPath matches | ping          | {"messages":[{"role":"user","content":"What is the capital of France?"}],"x_testbench_reply":{"events":[{"type":"ping"}]}}                                                                                   |
      | Bedrock error                      | simulate      | {"messages":[{"role":"user","content":"What is the capital of France?"}],"x_testbench_reply":{"events":[{"choices":[{"index":0,"delta":{"content":"Please simulate an error"}}]},"data: [DONE]"]}}           |

  # The response's address is the request's address without its first part. It is new PII, not the
  # masked value, so it is masked rather than restored.
  Scenario: Send an email address in a masked request, and return a shorter email address that is part of it
    Given I generate a unique value from "bedrock-masked-part" and store it as "apiName"
    And I generate a unique API version from "bedrock-masked-part" and store it as "apiVersion"
    And I generate a unique API context from "/bedrock-masked-part" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3008/scripted |
      | spec.operations        | [{"method":"POST","path":"/chat","policies":[{"name":"aws-bedrock-guardrail","version":"v1","params":{"region":"us-east-1","guardrailID":"test-guardrail-id","guardrailVersion":"DRAFT","awsAuth":{"authenticationType":"iam-user-access-key","awsAccessKeyID":"AKIATESTPERMANENT001","awsSecretAccessKey":"testPermanentSecretAccessKey000000000001"},"request":{"jsonPath":"$.messages[-1].content"},"response":{"enabled":true,"jsonPath":"$.answer"}}}]}] |
    Then the resource creation response should indicate successful deployment

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" until status 200 with body:
      """
      {"messages":[{"role":"user","content":"I am al.bob@example.com"}],"x_testbench_reply":{"body":{"answer":"Ask bob@example.com"}}}
      """
    Then the response status code should be 200
    And the JSON response field "answer" should be "Ask {EMAIL}"
    And the response body should not contain "bob@example.com"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" until status 404
