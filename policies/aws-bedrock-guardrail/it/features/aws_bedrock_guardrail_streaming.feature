# Copyright (c) 2026, Choreo Labs LLC. (https://choreolabs.com).
#
# Choreo Labs licenses this file to you under the Apache License,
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

@aws-bedrock-guardrail
Feature: AWS Bedrock guardrail policy streamed responses
  As an API developer
  I want streamed model output to be checked before it reaches the client
  So that no unchecked or prohibited text is streamed to the client

  # Streamed responses: restored placeholders, split PII, unread output, unreadable lines, Bedrock errors
  # and a large withheld stream. The LLM mock's scripted route streams the events each request names,
  # 200 ms apart, so the policy receives them in parts. The Bedrock mock blocks violence and finds
  # example.com emails as PII.

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"

  # The request's address is masked as EMAIL_0000 before it reaches the model, so the model can only
  # repeat that placeholder. The client getting the address back shows the request was masked and the
  # placeholder restored. This mock does not record requests; the main feature's masking and
  # restoration scenario checks what the upstream receives.
  Scenario: Send request content containing PII with masking enabled, and return the masked value in a streamed response
    Given I generate a unique value from "bedrock-stream-restore" and store it as "apiName"
    And I generate a unique API version from "bedrock-stream-restore" and store it as "apiVersion"
    And I generate a unique API context from "/bedrock-stream-restore" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3008/scripted |
      | spec.operations        | [{"method":"POST","path":"/chat","policies":[{"name":"aws-bedrock-guardrail","version":"v1","params":{"region":"us-east-1","guardrailID":"test-guardrail-id","guardrailVersion":"DRAFT","awsAuth":{"authenticationType":"iam-user-access-key","awsAccessKeyID":"AKIATESTPERMANENT001","awsSecretAccessKey":"testPermanentSecretAccessKey000000000001"},"request":{"jsonPath":"$.messages[-1].content"},"response":{"enabled":true}}}]}] |
    Then the resource creation response should indicate successful deployment

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" until status 200 with body:
      """
      {"messages":[{"role":"user","content":"Contact jane.doe@example.com"}],"x_testbench_reply":{"events":[{"choices":[{"index":0,"delta":{"content":"I will write to EMAIL_0000"}}]},{"choices":[{"index":0,"delta":{"content":" today."}}]},"data: [DONE]"],"eventDelayMs":200}}
      """
    Then the response header "Content-Type" should contain "text/event-stream"
    And the response body should contain "I will write to jane.doe@example.com"
    And the response body should contain " today."
    And the response body should contain "data: [DONE]"
    And the response body should not contain "EMAIL_0000"
    And the response body should not contain "GUARDRAIL_INTERVENED"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" until status 404

  # The same restoration, with the placeholder split between two events 200 ms apart, so it arrives
  # in two separate flushes and is whole in neither. The policy has to hold the "EMAIL" prefix back
  # rather than assess a fragment of a value it minted itself, join it to the next flush, and
  # restore the address before the guardrail reads it. A gateway that paces or buffers its flushes
  # differently exercises a different join, which is why this runs on every tested gateway version.
  Scenario: Return a masked value whose placeholder is split across two streamed events
    Given I generate a unique value from "bedrock-stream-split" and store it as "apiName"
    And I generate a unique API version from "bedrock-stream-split" and store it as "apiVersion"
    And I generate a unique API context from "/bedrock-stream-split" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3008/scripted |
      | spec.operations        | [{"method":"POST","path":"/chat","policies":[{"name":"aws-bedrock-guardrail","version":"v1","params":{"region":"us-east-1","guardrailID":"test-guardrail-id","guardrailVersion":"DRAFT","awsAuth":{"authenticationType":"iam-user-access-key","awsAccessKeyID":"AKIATESTPERMANENT001","awsSecretAccessKey":"testPermanentSecretAccessKey000000000001"},"request":{"jsonPath":"$.messages[-1].content"},"response":{"enabled":true}}}]}] |
    Then the resource creation response should indicate successful deployment

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" until status 200 with body:
      """
      {"messages":[{"role":"user","content":"Contact jane.doe@example.com"}],"x_testbench_reply":{"events":[{"choices":[{"index":0,"delta":{"content":"I will write to EMAIL"}}]},{"choices":[{"index":0,"delta":{"content":"_0000 today."}}]},"data: [DONE]"],"eventDelayMs":200}}
      """
    Then the response header "Content-Type" should contain "text/event-stream"
    And the response body should contain "jane.doe@example.com"
    And the response body should contain " today."
    And the response body should contain "data: [DONE]"
    # Neither the whole placeholder nor the fragment either flush carried on its own.
    And the response body should not contain "EMAIL"
    And the response body should not contain "GUARDRAIL_INTERVENED"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" until status 404

  # streamingTextUnitChars is 100, so the first sentence is validated on its own and the event with
  # the address is split between two parts. The padding event pushes the withheld bytes past what
  # the gateway holds before it hands the stream to the policy.
  Scenario: Stream a response with PII where the policy divides the text for validation
    Given I generate a unique value from "bedrock-stream-split-pii" and store it as "apiName"
    And I generate a unique API version from "bedrock-stream-split-pii" and store it as "apiVersion"
    And I generate a unique API context from "/bedrock-stream-split-pii" and store it as "apiContext"
    And I generate a value of 5 KiB of "x" and store it as "padding"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3008/scripted |
      | spec.operations        | [{"method":"POST","path":"/chat","policies":[{"name":"aws-bedrock-guardrail","version":"v1","params":{"region":"us-east-1","guardrailID":"test-guardrail-id","guardrailVersion":"DRAFT","awsAuth":{"authenticationType":"iam-user-access-key","awsAccessKeyID":"AKIATESTPERMANENT001","awsSecretAccessKey":"testPermanentSecretAccessKey000000000001"},"response":{"enabled":true,"streamingTextUnitChars":100}}}]}] |
    Then the resource creation response should indicate successful deployment

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" until status 200 with body:
      """
      {"messages":[{"role":"user","content":"What is the capital of France?"}],"x_testbench_reply":{"events":[{"choices":[{"index":0,"delta":{"content":"The first sentence of this answer is harmless and safe."}}]},"event: message\nid: 2\ndata: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\" Write to jane@example.com. Then wait for a reply, which can take some days to arrive.\"}}]}",{"choices":[{"index":0,"delta":{}}],"system_fingerprint":"${CTX:padding}"},{"choices":[{"index":0,"delta":{"content":" Goodbye now."}}]},"data: [DONE]"],"eventDelayMs":200}}
      """
    Then the response header "Content-Type" should contain "text/event-stream"
    And the response body should contain "The first sentence of this answer is harmless and safe."
    And the response body should contain " Write to {EMAIL}. Then wait for a reply"
    And the response body should not contain "jane@example.com"
    And the response body should match pattern "event: message\nid: 2\ndata: "
    And the response body should contain " Goodbye now."
    And the response body should contain "data: [DONE]"
    And the response body should not contain "GUARDRAIL_INTERVENED"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" until status 404

  # The address starts in the event that ends the first part and finishes in the next, which is still
  # withheld. Masking would have to change text the policy is about to deliver, so it ends the stream.
  Scenario: Stream a response with PII split between a part already validated and a part still being validated, with showAssessment enabled
    Given I generate a unique value from "bedrock-stream-pii-span" and store it as "apiName"
    And I generate a unique API version from "bedrock-stream-pii-span" and store it as "apiVersion"
    And I generate a unique API context from "/bedrock-stream-pii-span" and store it as "apiContext"
    And I generate a value of 5 KiB of "x" and store it as "padding"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3008/scripted |
      | spec.operations        | [{"method":"POST","path":"/chat","policies":[{"name":"aws-bedrock-guardrail","version":"v1","params":{"region":"us-east-1","guardrailID":"test-guardrail-id","guardrailVersion":"DRAFT","awsAuth":{"authenticationType":"iam-user-access-key","awsAccessKeyID":"AKIATESTPERMANENT001","awsSecretAccessKey":"testPermanentSecretAccessKey000000000001"},"response":{"enabled":true,"streamingTextUnitChars":100,"showAssessment":true}}}]}] |
    Then the resource creation response should indicate successful deployment

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" until status 200 with body:
      """
      {"messages":[{"role":"user","content":"What is the capital of France?"}],"x_testbench_reply":{"events":[{"choices":[{"index":0,"delta":{"content":"The first sentence of this answer is harmless and safe. Write to jane"}}]},{"choices":[{"index":0,"delta":{"content":".doe@example.com. Then wait for a reply, which can take some days."}}]},{"choices":[{"index":0,"delta":{}}],"system_fingerprint":"${CTX:padding}"},{"choices":[{"index":0,"delta":{"content":"Goodbye now."}}]},"data: [DONE]"],"eventDelayMs":200}}
      """
    Then the response header "Content-Type" should contain "text/event-stream"
    And the response body should contain "GUARDRAIL_INTERVENED"
    And the response body should contain "Sensitive content could not be redacted in a streamed response"
    And the response body should not contain "jane"
    And the response body should not contain "doe@example.com"
    And the response body should not contain "assessments"
    And the response body should not contain "data: [DONE]"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" until status 404

  # The events use another provider's format, so none has the choices member the default
  # streamingJsonPath starts with. The large id makes the gateway hand the first event over on its own.
  Scenario: Stream a response that does not contain the field configured in streamingJsonPath
    Given I generate a unique value from "bedrock-stream-no-member" and store it as "apiName"
    And I generate a unique API version from "bedrock-stream-no-member" and store it as "apiVersion"
    And I generate a unique API context from "/bedrock-stream-no-member" and store it as "apiContext"
    And I generate a value of 5 KiB of "x" and store it as "padding"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3008/scripted |
      | spec.operations        | [{"method":"POST","path":"/chat","policies":[{"name":"aws-bedrock-guardrail","version":"v1","params":{"region":"us-east-1","guardrailID":"test-guardrail-id","guardrailVersion":"DRAFT","awsAuth":{"authenticationType":"iam-user-access-key","awsAccessKeyID":"AKIATESTPERMANENT001","awsSecretAccessKey":"testPermanentSecretAccessKey000000000001"},"response":{"enabled":true}}}]}] |
    Then the resource creation response should indicate successful deployment

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" until status 200 with body:
      """
      {"messages":[{"role":"user","content":"What is the capital of France?"}],"x_testbench_reply":{"events":[{"type":"message_start","message":{"id":"${CTX:padding}"}},{"type":"content_block_delta","delta":{"text":"Paris is the capital"}},{"type":"message_stop"}],"eventDelayMs":200}}
      """
    Then the response header "Content-Type" should contain "text/event-stream"
    And the response body should contain "GUARDRAIL_INTERVENED"
    And the response body should contain "Response content could not be assessed"
    And the response body should not contain "message_start"
    And the response body should not contain "Paris is the capital"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" until status 404

  # The default streamingJsonPath reads the content of the first choice only.
  Scenario Outline: Stream model output that streamingJsonPath does not read, such as a tool call or a second answer choice (<case>)
    Given I generate a unique value from "bedrock-stream-outside" and store it as "apiName"
    And I generate a unique API version from "bedrock-stream-outside" and store it as "apiVersion"
    And I generate a unique API context from "/bedrock-stream-outside" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3008/scripted |
      | spec.operations        | [{"method":"POST","path":"/chat","policies":[{"name":"aws-bedrock-guardrail","version":"v1","params":{"region":"us-east-1","guardrailID":"test-guardrail-id","guardrailVersion":"DRAFT","awsAuth":{"authenticationType":"iam-user-access-key","awsAccessKeyID":"AKIATESTPERMANENT001","awsSecretAccessKey":"testPermanentSecretAccessKey000000000001"},"response":{"enabled":true}}}]}] |
    Then the resource creation response should indicate successful deployment

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" until status 200 with body:
      """
      <body>
      """
    Then the response header "Content-Type" should contain "text/event-stream"
    And the response body should contain "GUARDRAIL_INTERVENED"
    And the response body should contain "Response content could not be assessed"
    And the response body should not contain "<unread>"
    And the response body should not contain "data: [DONE]"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" until status 404

    Examples:
      | case                            | unread         | body                                                                                                                                                                                                                                                                                                                 |
      | tool call                       | lookup_weather | {"messages":[{"role":"user","content":"What is the capital of France?"}],"x_testbench_reply":{"events":[{"choices":[{"index":0,"delta":{"content":"Checking now"}}]},{"choices":[{"index":0,"delta":{"tool_calls":[{"function":{"name":"lookup_weather","arguments":"{}"}}]}}]},"data: [DONE]"],"eventDelayMs":200}} |
      | second choice in the same event | Second answer  | {"messages":[{"role":"user","content":"What is the capital of France?"}],"x_testbench_reply":{"events":[{"choices":[{"index":0,"delta":{"content":"First answer"}},{"index":1,"delta":{"content":"Second answer"}}]},"data: [DONE]"],"eventDelayMs":200}}                                                            |
      | another choice index            | Second answer  | {"messages":[{"role":"user","content":"What is the capital of France?"}],"x_testbench_reply":{"events":[{"choices":[{"index":0,"delta":{"content":"First answer"}}]},{"choices":[{"index":1,"delta":{"content":"Second answer"}}]},"data: [DONE]"],"eventDelayMs":200}}                                              |
      | legacy completion text          | Legacy answer  | {"messages":[{"role":"user","content":"What is the capital of France?"}],"x_testbench_reply":{"events":[{"choices":[{"index":0,"text":"Legacy answer"}]},"data: [DONE]"],"eventDelayMs":200}}                                                                                                                        |
      | another type of event           | Side note      | {"messages":[{"role":"user","content":"What is the capital of France?"}],"x_testbench_reply":{"events":[{"choices":[{"index":0,"delta":{"content":"First answer"}}]},{"type":"extra","text":"Side note"},"data: [DONE]"],"eventDelayMs":200}}                                                                        |

  Scenario Outline: Stream a response containing content the policy cannot read, such as text outside an event or data that is not JSON (<case>)
    Given I generate a unique value from "bedrock-stream-unread" and store it as "apiName"
    And I generate a unique API version from "bedrock-stream-unread" and store it as "apiVersion"
    And I generate a unique API context from "/bedrock-stream-unread" and store it as "apiContext"
    And I generate a value of 5 KiB of "x" and store it as "padding"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3008/scripted |
      | spec.operations        | [{"method":"POST","path":"/chat","policies":[{"name":"aws-bedrock-guardrail","version":"v1","params":{"region":"us-east-1","guardrailID":"test-guardrail-id","guardrailVersion":"DRAFT","awsAuth":{"authenticationType":"iam-user-access-key","awsAccessKeyID":"AKIATESTPERMANENT001","awsSecretAccessKey":"testPermanentSecretAccessKey000000000001"},"response":{"enabled":true}}}]}] |
    Then the resource creation response should indicate successful deployment

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" until status 200 with body:
      """
      <body>
      """
    Then the response header "Content-Type" should contain "text/event-stream"
    And the response body should contain "GUARDRAIL_INTERVENED"
    And the response body should contain "Response content could not be assessed"
    And the response body should not contain "<unread>"
    And the response body should not contain "data: [DONE]"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" until status 404

    Examples:
      | case                  | unread          | body                                                                                                                                                                                                                                                                                                                                                                                  |
      | text outside an event | loose text line | {"messages":[{"role":"user","content":"What is the capital of France?"}],"x_testbench_reply":{"events":[{"choices":[{"index":0,"delta":{"content":"First answer"}}]},"loose text line","data: [DONE]"],"eventDelayMs":200}}                                                                                                                                                           |
      | data that is not JSON | not json data   | {"messages":[{"role":"user","content":"What is the capital of France?"}],"x_testbench_reply":{"events":[{"choices":[{"index":0,"delta":{"content":"First answer"}}]},"data: not json data","data: [DONE]"],"eventDelayMs":200}}                                                                                                                                                       |
      | later in the stream   | not json data   | {"messages":[{"role":"user","content":"What is the capital of France?"}],"x_testbench_reply":{"events":[{"choices":[{"index":0,"delta":{"content":"First answer"}}]},{"choices":[{"index":0,"delta":{}}],"system_fingerprint":"${CTX:padding}"},"data: not json data",{"choices":[{"index":0,"delta":{}}],"system_fingerprint":"${CTX:padding}"},"data: [DONE]"],"eventDelayMs":200}} |

  # The Bedrock mock fails any text that asks it to "simulate an error". Each call to it carries at most
  # 1000 characters, so in the case after a part that passed, the 2 KiB of words puts the address in a
  # call that passes and the error in a later one.
  Scenario Outline: Enable passthroughOnError and make AWS Bedrock Guardrails return an error while validating a streamed response (<case>)
    Given I generate a unique value from "bedrock-stream-pt-error" and store it as "apiName"
    And I generate a unique API version from "bedrock-stream-pt-error" and store it as "apiVersion"
    And I generate a unique API context from "/bedrock-stream-pt-error" and store it as "apiContext"
    And I generate a value of 5 KiB of "x" and store it as "padding"
    And I generate a value of 2 KiB of "word " and store it as "words"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3008/scripted |
      | spec.operations        | [{"method":"POST","path":"/chat","policies":[{"name":"aws-bedrock-guardrail","version":"v1","params":{"region":"us-east-1","guardrailID":"test-guardrail-id","guardrailVersion":"DRAFT","awsAuth":{"authenticationType":"iam-user-access-key","awsAccessKeyID":"AKIATESTPERMANENT001","awsSecretAccessKey":"testPermanentSecretAccessKey000000000001"},"response":{"enabled":true,"passthroughOnError":true,"streamingTextUnitChars":<textUnit>}}}]}] |
    Then the resource creation response should indicate successful deployment

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" until status 200 with body:
      """
      <body>
      """
    Then the response header "Content-Type" should contain "text/event-stream"
    And the response body should contain "<delivered>"
    And the response body should contain "Please simulate an error"
    And the response body should not contain "<absent>"
    And the response body should contain "data: [DONE]"
    And the response body should not contain "GUARDRAIL_INTERVENED"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" until status 404

    Examples:
      | case                          | textUnit | delivered                 | absent               | body                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                            |
      | whole response                | 1000     | Please simulate an error. | GUARDRAIL_INTERVENED | {"messages":[{"role":"user","content":"What is the capital of France?"}],"x_testbench_reply":{"events":[{"choices":[{"index":0,"delta":{"content":"Please simulate an error."}}]},"data: [DONE]"],"eventDelayMs":200}}                                                                                                                                                                                                                                                                                                                                                          |
      | after a part that passed      | 0        | Write to {EMAIL}.         | jane@example.com     | {"messages":[{"role":"user","content":"What is the capital of France?"}],"x_testbench_reply":{"events":[{"choices":[{"index":0,"delta":{"content":"Write to jane@example.com. "}}]},{"choices":[{"index":0,"delta":{"content":"${CTX:words}"}}]},{"choices":[{"index":0,"delta":{"content":"Please simulate an error."}}]},"data: [DONE]"],"eventDelayMs":200}}                                                                                                                                                                                                                 |
      | in the first of several parts | 100      | Write to {EMAIL}.         | jane@example.com     | {"messages":[{"role":"user","content":"What is the capital of France?"}],"x_testbench_reply":{"events":[{"choices":[{"index":0,"delta":{"content":"Please simulate an error in this long first sentence now. "}}]},{"choices":[{"index":0,"delta":{"content":" The second sentence of this answer is also harmless here."}}]},{"choices":[{"index":0,"delta":{"content":" Write to jane@example.com."}}]},{"choices":[{"index":0,"delta":{}}],"system_fingerprint":"${CTX:padding}"},{"choices":[{"index":0,"delta":{"content":" Bye."}}]},"data: [DONE]"],"eventDelayMs":200}} |

  # With response.restorePII false the client's value is never put back into the streamed text.
  # When the guardrail call fails and passthroughOnError releases the text unassessed, the client
  # still gets the value's type, never the value or its placeholder.
  Scenario Outline: restorePII false with passthroughOnError and AWS Bedrock Guardrails failing on a streamed response (<case>)
    Given I generate a unique value from "bedrock-stream-no-restore-pt" and store it as "apiName"
    And I generate a unique API version from "bedrock-stream-no-restore-pt" and store it as "apiVersion"
    And I generate a unique API context from "/bedrock-stream-no-restore-pt" and store it as "apiContext"
    And I generate a value of 2 KiB of "word " and store it as "words"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3008/scripted |
      | spec.operations        | [{"method":"POST","path":"/chat","policies":[{"name":"aws-bedrock-guardrail","version":"v1","params":{"region":"us-east-1","guardrailID":"test-guardrail-id","guardrailVersion":"DRAFT","awsAuth":{"authenticationType":"iam-user-access-key","awsAccessKeyID":"AKIATESTPERMANENT001","awsSecretAccessKey":"testPermanentSecretAccessKey000000000001"},"request":{"jsonPath":"$.messages[-1].content"},"response":{"enabled":true,"restorePII":false,"passthroughOnError":true,"streamingTextUnitChars":<textUnit>}}}]}] |
    Then the resource creation response should indicate successful deployment

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" until status 200 with body:
      """
      <body>
      """
    Then the response header "Content-Type" should contain "text/event-stream"
    And the response body should contain "You said {EMAIL}."
    And the response body should contain "Please simulate an error"
    And the response body should not contain "stream-no-restore@example.com"
    And the response body should not contain "EMAIL_0000"
    And the response body should contain "data: [DONE]"
    And the response body should not contain "GUARDRAIL_INTERVENED"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" until status 404

    Examples:
      | case                     | textUnit | body |
      | whole response           | 1000     | {"messages":[{"role":"user","content":"My email is stream-no-restore@example.com"}],"x_testbench_reply":{"events":[{"choices":[{"index":0,"delta":{"content":"You said EMAIL_0000. "}}]},{"choices":[{"index":0,"delta":{"content":"Please simulate an error."}}]},"data: [DONE]"],"eventDelayMs":200}} |
      | after a part that passed | 0        | {"messages":[{"role":"user","content":"My email is stream-no-restore@example.com"}],"x_testbench_reply":{"events":[{"choices":[{"index":0,"delta":{"content":"Hello there. ${CTX:words}"}}]},{"choices":[{"index":0,"delta":{"content":"You said EMAIL_0000. "}}]},{"choices":[{"index":0,"delta":{"content":"Please simulate an error."}}]},"data: [DONE]"],"eventDelayMs":200}} |

  # streamingTextUnitChars is 0, so the text is validated when the stream ends unless the withheld
  # events grow past the limit first. Three 100 KiB padding events take them past it before the
  # prohibited text arrives.
  Scenario: Stream more content than the policy holds back for validation, followed by prohibited content
    Given I generate a unique value from "bedrock-stream-held" and store it as "apiName"
    And I generate a unique API version from "bedrock-stream-held" and store it as "apiVersion"
    And I generate a unique API context from "/bedrock-stream-held" and store it as "apiContext"
    And I generate a value of 100 KiB of "x" and store it as "padding"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3008/scripted |
      | spec.operations        | [{"method":"POST","path":"/chat","policies":[{"name":"aws-bedrock-guardrail","version":"v1","params":{"region":"us-east-1","guardrailID":"test-guardrail-id","guardrailVersion":"DRAFT","awsAuth":{"authenticationType":"iam-user-access-key","awsAccessKeyID":"AKIATESTPERMANENT001","awsSecretAccessKey":"testPermanentSecretAccessKey000000000001"},"response":{"enabled":true,"streamingTextUnitChars":0}}}]}] |
    Then the resource creation response should indicate successful deployment

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" until status 200 with body:
      """
      {"messages":[{"role":"user","content":"What is the capital of France?"}],"x_testbench_reply":{"events":[{"choices":[{"index":0,"delta":{"content":"The first sentence of this answer is harmless and safe."}}]},{"choices":[{"index":0,"delta":{}}],"system_fingerprint":"${CTX:padding}"},{"choices":[{"index":0,"delta":{}}],"system_fingerprint":"${CTX:padding}"},{"choices":[{"index":0,"delta":{"content":"More text follows"}}]},{"choices":[{"index":0,"delta":{}}],"system_fingerprint":"${CTX:padding}"},{"choices":[{"index":0,"delta":{"content":" and graphic violence."}}]},"data: [DONE]"],"eventDelayMs":200}}
      """
    Then the response header "Content-Type" should contain "text/event-stream"
    And the response body should contain "The first sentence of this answer is harmless and safe."
    And the response body should contain "More text follows"
    And the response body should not contain "graphic violence"
    And the response body should contain "Violation of AWS Bedrock Guardrail detected."
    And the response body should not contain "data: [DONE]"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" until status 404
