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

@url-guardrail
Feature: URL guardrail policy on streamed responses
  As an API developer
  I want URLs in streamed responses to be validated as they arrive
  So that clients do not receive invalid or unreachable URLs in a stream

  # Streamed (SSE) replies and replies written in chunks. A "response" object turns response
  # validation on, since "enabled" defaults to true there. The LLM mock streams the events named in
  # the request's x_testbench_reply field. The status is sent before any URL is checked, so a stream
  # with an invalid URL keeps its 200, and the guardrail's error event ends it.

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"

  Scenario: Stream an SSE response containing no URLs
    Given I generate a unique value from "ug-sse-none" and store it as "apiName"
    And I generate a unique API version from "ug-sse-none" and store it as "apiVersion"
    And I generate a unique API context from "/ug-sse-none" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3008/scripted |
      | spec.operations        | [{"method":"GET","path":"/get"},{"method":"POST","path":"/chat","policies":[{"name":"url-guardrail","version":"v1","params":{"response":{"timeout":5000}}}]}] |
    Then the resource creation response should indicate successful deployment

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" until status 200 with body:
      """
      {"messages":[{"role":"user","content":"hello"}],"x_testbench_reply":{"events":[{"choices":[{"delta":{"content":"hello "}}]},{"choices":[{"delta":{"content":"ug-good-text"}}]},"data: [DONE]"]}}
      """
    Then the response header "Content-Type" should contain "text/event-stream"
    And the response body should contain "ug-good-text"
    And the response body should contain "data: [DONE]"
    And the response body should not contain "URL_GUARDRAIL"

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"messages":[{"role":"user","content":"hello"}],"x_testbench_reply":{"events":[{"choices":[{"delta":{"content":"see http://testbench:3000/x?statusCode=404 "}}]},{"choices":[{"delta":{"content":"later"}}]},"data: [DONE]"]}}
      """
    Then the response status code should be 200
    And the response body should contain "URL_GUARDRAIL"
    And the response body should contain "GUARDRAIL_INTERVENED"
    And the response body should match pattern "direction.{3}RESPONSE"
    And the response body should not contain "[DONE]"
    And the response body should not contain "statusCode=404"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get" until status 404

  # The capture service records the HEAD the policy sends for the streamed URL. The text after the
  # URL still reaches the client.
  Scenario: Stream an SSE response containing a complete valid URL
    Given I generate a unique value from "ug-sse-valid" and store it as "apiName"
    And I generate a unique API version from "ug-sse-valid" and store it as "apiVersion"
    And I generate a unique API context from "/ug-sse-valid" and store it as "apiContext"
    And I resolve the "capture" service URL at "" and store it as "captureUpstream"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3008/scripted |
      | spec.operations        | [{"method":"GET","path":"/get"},{"method":"POST","path":"/chat","policies":[{"name":"url-guardrail","version":"v1","params":{"response":{"timeout":5000}}}]}] |
    Then the resource creation response should indicate successful deployment

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" until status 200 with body:
      """
      {"messages":[{"role":"user","content":"hello"}],"x_testbench_reply":{"events":[{"choices":[{"delta":{"content":"see ${CTX:captureUpstream}/${CTX:apiName}/streamed "}}]},{"choices":[{"delta":{"content":"ug-good-text"}}]},"data: [DONE]"]}}
      """
    Then the response header "Content-Type" should contain "text/event-stream"
    And the response body should contain "ug-good-text"
    And the response body should contain "data: [DONE]"
    And the response body should not contain "URL_GUARDRAIL"

    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:apiName}/streamed"
    Then the response status code should be 200
    And the JSON response field "method" should be "HEAD"

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"messages":[{"role":"user","content":"hello"}],"x_testbench_reply":{"events":[{"choices":[{"delta":{"content":"see http://testbench:3000/x?statusCode=404 "}}]},{"choices":[{"delta":{"content":"later"}}]},"data: [DONE]"]}}
      """
    Then the response status code should be 200
    And the response body should contain "URL_GUARDRAIL"
    And the response body should contain "GUARDRAIL_INTERVENED"
    And the response body should match pattern "direction.{3}RESPONSE"
    And the response body should not contain "[DONE]"
    And the response body should not contain "statusCode=404"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get" until status 404

  Scenario: Stream an SSE response containing a complete invalid URL
    Given I generate a unique value from "ug-sse-invalid" and store it as "apiName"
    And I generate a unique API version from "ug-sse-invalid" and store it as "apiVersion"
    And I generate a unique API context from "/ug-sse-invalid" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3008/scripted |
      | spec.operations        | [{"method":"GET","path":"/get"},{"method":"POST","path":"/chat","policies":[{"name":"url-guardrail","version":"v1","params":{"response":{"timeout":5000}}}]}] |
    Then the resource creation response should indicate successful deployment

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" until status 200 with body:
      """
      {"messages":[{"role":"user","content":"hello"}],"x_testbench_reply":{"events":[{"choices":[{"delta":{"content":"see http://testbench:3000/health "}}]},{"choices":[{"delta":{"content":"ug-good-text"}}]},"data: [DONE]"]}}
      """
    Then the response header "Content-Type" should contain "text/event-stream"
    And the response body should contain "ug-good-text"
    And the response body should contain "data: [DONE]"
    And the response body should not contain "URL_GUARDRAIL"

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"messages":[{"role":"user","content":"hello"}],"x_testbench_reply":{"events":[{"choices":[{"delta":{"content":"see http://testbench:3000/x?statusCode=404 "}}]},{"choices":[{"delta":{"content":"later text"}}]},"data: [DONE]"]}}
      """
    Then the response status code should be 200
    And the response body should contain "URL_GUARDRAIL"
    And the response body should contain "GUARDRAIL_INTERVENED"
    And the response body should match pattern "direction.{3}RESPONSE"
    And the response body should not contain "[DONE]"
    And the response body should not contain "statusCode=404"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get" until status 404

  # The LLM mock pauses 300 ms between events and says so in X-Testbench-Event-Delay-Ms, so the
  # two parts of the URL are likely to reach the gateway apart. The URL is invalid only as a whole:
  # on its own, the first part is either no URL or a URL that works.
  Scenario Outline: Split http, https:, https:/, or a URL across chunks (<case>)
    Given I generate a unique value from "ug-sse-split" and store it as "apiName"
    And I generate a unique API version from "ug-sse-split" and store it as "apiVersion"
    And I generate a unique API context from "/ug-sse-split" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3008/scripted |
      | spec.operations        | [{"method":"GET","path":"/get"},{"method":"POST","path":"/chat","policies":[{"name":"url-guardrail","version":"v1","params":{"response":{"timeout":5000}}}]}] |
    Then the resource creation response should indicate successful deployment

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" until status 200 with body:
      """
      {"messages":[{"role":"user","content":"hello"}],"x_testbench_reply":{"events":[{"choices":[{"delta":{"content":"see http://testbench:3000/health "}}]},{"choices":[{"delta":{"content":"ug-good-text"}}]},"data: [DONE]"],"eventDelayMs":300}}
      """
    Then the response header "Content-Type" should contain "text/event-stream"
    And the response body should contain "ug-good-text"
    And the response body should contain "data: [DONE]"
    And the response body should not contain "URL_GUARDRAIL"
    And the response header "X-Testbench-Event-Delay-Ms" should be "300"

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"messages":[{"role":"user","content":"hello"}],"x_testbench_reply":{"events":[{"choices":[{"delta":{"content":"<first>"}}]},{"choices":[{"delta":{"content":"<second>"}}]},"data: [DONE]"],"eventDelayMs":300}}
      """
    Then the response status code should be 200
    And the response body should contain "URL_GUARDRAIL"
    And the response body should contain "GUARDRAIL_INTERVENED"
    And the response body should match pattern "direction.{3}RESPONSE"
    And the response body should not contain "[DONE]"
    And the response body should not contain "<absent>"
    And the response header "X-Testbench-Event-Delay-Ms" should be "300"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get" until status 404

    Examples:
      | case                        | first                                  | second                           | absent          |
      | http before the colon       | see http                               | ://ug-unresolvable.invalid/x now | ug-unresolvable |
      | http after the colon        | see http:                              | //ug-unresolvable.invalid/x now  | ug-unresolvable |
      | http after the first slash  | see http:/                             | /ug-unresolvable.invalid/x now   | ug-unresolvable |
      | https before the colon      | see https                              | ://ug-unresolvable.invalid/x now | ug-unresolvable |
      | https after the colon       | see https:                             | //ug-unresolvable.invalid/x now  | ug-unresolvable |
      | https after the first slash | see https:/                            | /ug-unresolvable.invalid/x now   | ug-unresolvable |
      | http after a valid URL      | see http://testbench:3000/x            | ?statusCode=404 now              | statusCode=404  |
      | https after a valid URL     | see https://testbench:3015/oauth2/jwks | -missing now                     | -missing        |

  Scenario Outline: End a URL with whitespace or another recognized delimiter (<case>)
    Given I generate a unique value from "ug-sse-end" and store it as "apiName"
    And I generate a unique API version from "ug-sse-end" and store it as "apiVersion"
    And I generate a unique API context from "/ug-sse-end" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3008/scripted |
      | spec.operations        | [{"method":"GET","path":"/get"},{"method":"POST","path":"/chat","policies":[{"name":"url-guardrail","version":"v1","params":{"response":{"timeout":5000}}}]}] |
    Then the resource creation response should indicate successful deployment

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" until status 200 with body:
      """
      {"messages":[{"role":"user","content":"hello"}],"x_testbench_reply":{"events":[{"choices":[{"delta":{"content":"see http://testbench:3000/health<end> more text "}}]},{"choices":[{"delta":{"content":"ug-good-text"}}]},"data: [DONE]"]}}
      """
    Then the response header "Content-Type" should contain "text/event-stream"
    And the response body should contain "ug-good-text"
    And the response body should contain "data: [DONE]"
    And the response body should not contain "URL_GUARDRAIL"

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"messages":[{"role":"user","content":"hello"}],"x_testbench_reply":{"events":[{"choices":[{"delta":{"content":"see http://testbench:3000/x?statusCode=404<end> more text "}}]},{"choices":[{"delta":{"content":"later"}}]},"data: [DONE]"]}}
      """
    Then the response status code should be 200
    And the response body should contain "URL_GUARDRAIL"
    And the response body should contain "GUARDRAIL_INTERVENED"
    And the response body should match pattern "direction.{3}RESPONSE"
    And the response body should not contain "[DONE]"
    And the response body should not contain "statusCode=404"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get" until status 404

    Examples:
      | case     | end |
      | space    |     |
      | newline  | \\n |
      | comma    | ,   |
      | backtick | `   |

  # Neither stream sends [DONE], and each ends right after its URL, with no space after it.
  Scenario: End the stream while a URL remains incomplete
    Given I generate a unique value from "ug-sse-open-end" and store it as "apiName"
    And I generate a unique API version from "ug-sse-open-end" and store it as "apiVersion"
    And I generate a unique API context from "/ug-sse-open-end" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3008/scripted |
      | spec.operations        | [{"method":"GET","path":"/get"},{"method":"POST","path":"/chat","policies":[{"name":"url-guardrail","version":"v1","params":{"response":{"timeout":5000}}}]}] |
    Then the resource creation response should indicate successful deployment

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" until status 200 with body:
      """
      {"messages":[{"role":"user","content":"hello"}],"x_testbench_reply":{"events":[{"choices":[{"delta":{"content":"ug-good-text see "}}]},{"choices":[{"delta":{"content":"http://testbench:3000/health"}}]}]}}
      """
    Then the response body should contain "ug-good-text"
    And the response body should contain "http://testbench:3000/health"
    And the response body should not contain "URL_GUARDRAIL"

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"messages":[{"role":"user","content":"hello"}],"x_testbench_reply":{"events":[{"choices":[{"delta":{"content":"see "}}]},{"choices":[{"delta":{"content":"http://ug-unresolvable.invalid/x"}}]}]}}
      """
    Then the response status code should be 200
    And the response body should contain "URL_GUARDRAIL"
    And the response body should contain "GUARDRAIL_INTERVENED"
    And the response body should match pattern "direction.{3}RESPONSE"
    And the response body should not contain "ug-unresolvable"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get" until status 404

  # The valid URL is the last text before [DONE], with no space after it.
  Scenario: Receive [DONE] after valid URL content
    Given I generate a unique value from "ug-sse-done-ok" and store it as "apiName"
    And I generate a unique API version from "ug-sse-done-ok" and store it as "apiVersion"
    And I generate a unique API context from "/ug-sse-done-ok" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3008/scripted |
      | spec.operations        | [{"method":"GET","path":"/get"},{"method":"POST","path":"/chat","policies":[{"name":"url-guardrail","version":"v1","params":{"response":{"timeout":5000}}}]}] |
    Then the resource creation response should indicate successful deployment

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" until status 200 with body:
      """
      {"messages":[{"role":"user","content":"hello"}],"x_testbench_reply":{"events":[{"choices":[{"delta":{"content":"ug-good-text see http://testbench:3000/health"}}]},"data: [DONE]"]}}
      """
    Then the response header "Content-Type" should contain "text/event-stream"
    And the response body should contain "ug-good-text"
    And the response body should contain "data: [DONE]"
    And the response body should not contain "URL_GUARDRAIL"

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"messages":[{"role":"user","content":"hello"}],"x_testbench_reply":{"events":[{"choices":[{"delta":{"content":"see http://testbench:3000/x?statusCode=404 "}}]},"data: [DONE]"]}}
      """
    Then the response status code should be 200
    And the response body should contain "URL_GUARDRAIL"
    And the response body should contain "GUARDRAIL_INTERVENED"
    And the response body should match pattern "direction.{3}RESPONSE"
    And the response body should not contain "[DONE]"
    And the response body should not contain "statusCode=404"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get" until status 404

  # Each URL is the last text before [DONE], with no space after it.
  Scenario: Receive [DONE] after invalid URL content
    Given I generate a unique value from "ug-sse-done-bad" and store it as "apiName"
    And I generate a unique API version from "ug-sse-done-bad" and store it as "apiVersion"
    And I generate a unique API context from "/ug-sse-done-bad" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3008/scripted |
      | spec.operations        | [{"method":"GET","path":"/get"},{"method":"POST","path":"/chat","policies":[{"name":"url-guardrail","version":"v1","params":{"response":{"timeout":5000}}}]}] |
    Then the resource creation response should indicate successful deployment

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" until status 200 with body:
      """
      {"messages":[{"role":"user","content":"hello"}],"x_testbench_reply":{"events":[{"choices":[{"delta":{"content":"ug-good-text see http://testbench:3000/health"}}]},"data: [DONE]"]}}
      """
    Then the response header "Content-Type" should contain "text/event-stream"
    And the response body should contain "ug-good-text"
    And the response body should contain "data: [DONE]"
    And the response body should not contain "URL_GUARDRAIL"

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"messages":[{"role":"user","content":"hello"}],"x_testbench_reply":{"events":[{"choices":[{"delta":{"content":"see http://ug-unresolvable.invalid/x"}}]},"data: [DONE]"]}}
      """
    Then the response status code should be 200
    And the response body should contain "URL_GUARDRAIL"
    And the response body should contain "GUARDRAIL_INTERVENED"
    And the response body should match pattern "direction.{3}RESPONSE"
    And the response body should not contain "[DONE]"
    And the response body should not contain "ug-unresolvable"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get" until status 404

  # Each event also carries a URL at the default path, choices[0].delta.content. Only delta.text
  # decides: the default path holds the invalid URL in the first stream and a valid one in the second.
  Scenario: Configure a custom streaming JSONPath
    Given I generate a unique value from "ug-sse-path" and store it as "apiName"
    And I generate a unique API version from "ug-sse-path" and store it as "apiVersion"
    And I generate a unique API context from "/ug-sse-path" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3008/scripted |
      | spec.operations        | [{"method":"GET","path":"/get"},{"method":"POST","path":"/chat","policies":[{"name":"url-guardrail","version":"v1","params":{"response":{"timeout":5000,"streamingJsonPath":"$.delta.text"}}}]}] |
    Then the resource creation response should indicate successful deployment

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" until status 200 with body:
      """
      {"messages":[{"role":"user","content":"hello"}],"x_testbench_reply":{"events":[{"delta":{"text":"see http://testbench:3000/health ug-good-text"},"choices":[{"delta":{"content":"see http://testbench:3000/x?statusCode=404 "}}]},"data: [DONE]"]}}
      """
    Then the response header "Content-Type" should contain "text/event-stream"
    And the response body should contain "ug-good-text"
    And the response body should contain "data: [DONE]"
    And the response body should not contain "URL_GUARDRAIL"

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"messages":[{"role":"user","content":"hello"}],"x_testbench_reply":{"events":[{"delta":{"text":"see http://testbench:3000/x?statusCode=404 "},"choices":[{"delta":{"content":"see http://testbench:3000/health "}}]},"data: [DONE]"]}}
      """
    Then the response status code should be 200
    And the response body should contain "URL_GUARDRAIL"
    And the response body should contain "GUARDRAIL_INTERVENED"
    And the response body should match pattern "direction.{3}RESPONSE"
    And the response body should not contain "[DONE]"
    And the response body should not contain "statusCode=404"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get" until status 404

  # Each data line is plain text, not JSON.
  Scenario: Receive a non-JSON SSE data line
    Given I generate a unique value from "ug-sse-raw" and store it as "apiName"
    And I generate a unique API version from "ug-sse-raw" and store it as "apiVersion"
    And I generate a unique API context from "/ug-sse-raw" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3008/scripted |
      | spec.operations        | [{"method":"GET","path":"/get"},{"method":"POST","path":"/chat","policies":[{"name":"url-guardrail","version":"v1","params":{"response":{"timeout":5000}}}]}] |
    Then the resource creation response should indicate successful deployment

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" until status 200 with body:
      """
      {"messages":[{"role":"user","content":"hello"}],"x_testbench_reply":{"events":["data: see http://testbench:3000/health ug-good-text","data: [DONE]"]}}
      """
    Then the response header "Content-Type" should contain "text/event-stream"
    And the response body should contain "ug-good-text"
    And the response body should contain "data: [DONE]"
    And the response body should not contain "URL_GUARDRAIL"

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"messages":[{"role":"user","content":"hello"}],"x_testbench_reply":{"events":["data: see http://testbench:3000/x?statusCode=404 now","data: [DONE]"]}}
      """
    Then the response status code should be 200
    And the response body should contain "URL_GUARDRAIL"
    And the response body should contain "GUARDRAIL_INTERVENED"
    And the response body should match pattern "direction.{3}RESPONSE"
    And the response body should not contain "[DONE]"
    And the response body should not contain "statusCode=404"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get" until status 404

  # The events have no choices field, so the streaming JSONPath finds nothing in them.
  Scenario: Receive valid JSON where the streaming JSONPath is missing
    Given I generate a unique value from "ug-sse-no-path" and store it as "apiName"
    And I generate a unique API version from "ug-sse-no-path" and store it as "apiVersion"
    And I generate a unique API context from "/ug-sse-no-path" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3008/scripted |
      | spec.operations        | [{"method":"GET","path":"/get"},{"method":"POST","path":"/chat","policies":[{"name":"url-guardrail","version":"v1","params":{"response":{"timeout":5000}}}]}] |
    Then the resource creation response should indicate successful deployment

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" until status 200 with body:
      """
      {"messages":[{"role":"user","content":"hello"}],"x_testbench_reply":{"events":[{"other":"see http://testbench:3000/health ug-good-text"},"data: [DONE]"]}}
      """
    Then the response header "Content-Type" should contain "text/event-stream"
    And the response body should contain "ug-good-text"
    And the response body should contain "data: [DONE]"
    And the response body should not contain "URL_GUARDRAIL"

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"messages":[{"role":"user","content":"hello"}],"x_testbench_reply":{"events":[{"other":"see http://testbench:3000/x?statusCode=404 now"},"data: [DONE]"]}}
      """
    Then the response status code should be 200
    And the response body should contain "URL_GUARDRAIL"
    And the response body should contain "GUARDRAIL_INTERVENED"
    And the response body should match pattern "direction.{3}RESPONSE"
    And the response body should not contain "[DONE]"
    And the response body should not contain "statusCode=404"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get" until status 404

  # Each event's lines end with a carriage return and a line feed.
  Scenario: Receive CRLF-formatted SSE events
    Given I generate a unique value from "ug-sse-crlf" and store it as "apiName"
    And I generate a unique API version from "ug-sse-crlf" and store it as "apiVersion"
    And I generate a unique API context from "/ug-sse-crlf" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3008/scripted |
      | spec.operations        | [{"method":"GET","path":"/get"},{"method":"POST","path":"/chat","policies":[{"name":"url-guardrail","version":"v1","params":{"response":{"timeout":5000}}}]}] |
    Then the resource creation response should indicate successful deployment

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" until status 200 with body:
      """
      {"messages":[{"role":"user","content":"hello"}],"x_testbench_reply":{"events":["data: {\"choices\":[{\"delta\":{\"content\":\"see http://testbench:3000/health ug-good-text\"}}]}\r\n\r","data: [DONE]\r\n\r"]}}
      """
    Then the response header "Content-Type" should contain "text/event-stream"
    And the response body should contain "ug-good-text"
    And the response body should contain "data: [DONE]"
    And the response body should not contain "URL_GUARDRAIL"

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"messages":[{"role":"user","content":"hello"}],"x_testbench_reply":{"events":["data: {\"choices\":[{\"delta\":{\"content\":\"see http://testbench:3000/x?statusCode=404 now\"}}]}\r\n\r","data: [DONE]\r\n\r"]}}
      """
    Then the response status code should be 200
    And the response body should contain "URL_GUARDRAIL"
    And the response body should contain "GUARDRAIL_INTERVENED"
    And the response body should match pattern "direction.{3}RESPONSE"
    And the response body should not contain "[DONE]"
    And the response body should not contain "statusCode=404"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get" until status 404

  # The first reply is JSON written in two chunks, not a stream of events.
  Scenario: Receive chunked non-SSE content with valid URLs
    Given I generate a unique value from "ug-chunked-valid" and store it as "apiName"
    And I generate a unique API version from "ug-chunked-valid" and store it as "apiVersion"
    And I generate a unique API context from "/ug-chunked-valid" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3008/scripted |
      | spec.operations        | [{"method":"GET","path":"/get"},{"method":"POST","path":"/chat","policies":[{"name":"url-guardrail","version":"v1","params":{"response":{"timeout":5000}}}]}] |
    Then the resource creation response should indicate successful deployment

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" until status 200 with body:
      """
      {"messages":[{"role":"user","content":"hello"}],"x_testbench_reply":{"events":["{\"choices\":[{\"message\":","{\"role\":\"assistant\",\"content\":\"see http://testbench:3000/health\"}}]}"],"contentType":"application/json"}}
      """
    Then the JSON response field "choices[0].message.content" should be "see http://testbench:3000/health"
    And the response body should not contain "URL_GUARDRAIL"

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"messages":[{"role":"user","content":"hello"}],"x_testbench_reply":{"body":{"choices":[{"message":{"role":"assistant","content":"see http://testbench:3000/x?statusCode=404"}}]}}}
      """
    Then the response status code should be 422
    And the JSON response field "type" should be "URL_GUARDRAIL"
    And the JSON response field "message.actionReason" should be "Violation of url validity detected."
    And the JSON response field "message.direction" should be "RESPONSE"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get" until status 404

  # A violation found in a stream has an analytics event under the operation's path. The event
  # should record the guardrail hit, as it does for request and buffered response violations.
  @known-issue
  Scenario: Trigger a violation with analytics enabled (streamed response violation)
    Given I generate a unique value from "ug-analytics-sse" and store it as "apiName"
    And I generate a unique API version from "ug-analytics-sse" and store it as "apiVersion"
    And I generate a unique API context from "/ug-analytics-sse" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3008/scripted |
      | spec.operations        | [{"method":"GET","path":"/get"},{"method":"POST","path":"/chat","policies":[{"name":"url-guardrail","version":"v1","params":{"response":{"timeout":5000}}}]}] |
    Then the resource creation response should indicate successful deployment

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" until status 200 with body:
      """
      {"messages":[{"role":"user","content":"hello"}],"x_testbench_reply":{"events":[{"choices":[{"delta":{"content":"see http://testbench:3000/health "}}]},{"choices":[{"delta":{"content":"ug-good-text"}}]},"data: [DONE]"]}}
      """
    Then the response header "Content-Type" should contain "text/event-stream"
    And the response body should contain "ug-good-text"
    And the response body should contain "data: [DONE]"
    And the response body should not contain "URL_GUARDRAIL"

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"messages":[{"role":"user","content":"hello"}],"x_testbench_reply":{"events":[{"choices":[{"delta":{"content":"see http://testbench:3000/x?statusCode=404 "}}]},{"choices":[{"delta":{"content":"later"}}]},"data: [DONE]"]}}
      """
    Then the response status code should be 200
    And the response body should contain "URL_GUARDRAIL"
    And the response body should contain "GUARDRAIL_INTERVENED"
    And the response body should match pattern "direction.{3}RESPONSE"
    And the response body should not contain "[DONE]"
    And the response body should not contain "statusCode=404"
    # The event should record the guardrail hit, but it has no isGuardrailHit field.
    And the latest analytics event for path "${CTX:apiContext}/${CTX:apiVersion}/chat" should have metadata field "isGuardrailHit" with value "true"
    And the latest analytics event for path "${CTX:apiContext}/${CTX:apiVersion}/chat" should have metadata field "guardrailName" with value "url-guardrail"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get" until status 404
