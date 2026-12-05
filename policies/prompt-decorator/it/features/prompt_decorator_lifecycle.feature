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
Feature: Prompt decorator lifecycle
  As an API developer
  I want to add, change and remove the prompt decorator on a running API
  So that I can adjust the decoration without redeploying the API from scratch

  # The backend is the testbench echo service (http://testbench:3002), which replies with the
  # request it received. The body it received is under "json", so the assertions read
  # "json.<path>" to see the prompt after the policy decorated it, or did not.
  #
  # An update replaces the whole API, so every update lists all of its values. The gateway
  # applies an update a little after accepting it, and the status is 200 before and after, so
  # each change is followed by a poll for something only the new configuration can produce.

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"

  # PD54: The API is deployed without the policy, then updated four times: add the policy
  # (prepend), set append to true, change the text, and remove the policy. After each change the
  # backend must receive the prompt exactly as the new configuration decorates it. The first
  # check, before the policy is added, shows what the backend receives undecorated; the last
  # check, after removal, must match it.
  Scenario: Add, change and remove the policy on a live API
    Given I generate a unique value from "pd-lifecycle" and store it as "apiName"
    And I generate a unique API version from "pd-lifecycle" and store it as "apiVersion"
    And I generate a unique API context from "/pd-lifecycle" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}                                           |
      | name                   | ${CTX:apiName}                                                      |
      | spec.displayName       | ${CTX:apiName}                                                      |
      | spec.version           | ${CTX:apiVersion}                                                   |
      | spec.context           | ${CTX:apiContext}/$version                                          |
      | spec.upstream.main.url | http://testbench:3002                                               |
      | spec.operations        | [{"method":"POST","path":"/chat"},{"method":"GET","path":"/health"}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" until status 200 with body:
      """
      {"messages":[{"role":"user","content":"Name a fruit."}]}
      """
    Then the JSON response field "json" should equal JSON:
      """
      {"messages":[{"role":"user","content":"Name a fruit."}]}
      """

    # Add the policy, prepending the text.
    When I update API "${CTX:apiName}" from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3002      |
      | spec.operations        | [{"method":"POST","path":"/chat","policies":[{"name":"prompt-decorator","version":"v1","params":{"promptDecoratorConfig":{"text":"Be concise."},"jsonPath":"$.messages[0].content","append":false}}]},{"method":"GET","path":"/health"}] |
    Then the API update response should indicate successful deployment
    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" until the response body contains "Be concise." with body:
      """
      {"messages":[{"role":"user","content":"Name a fruit."}]}
      """
    Then the JSON response field "json.messages[0].content" should be "Be concise. Name a fruit."

    # Set append to true. The same words are present before and after, so wait for the new order.
    When I update API "${CTX:apiName}" from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3002      |
      | spec.operations        | [{"method":"POST","path":"/chat","policies":[{"name":"prompt-decorator","version":"v1","params":{"promptDecoratorConfig":{"text":"Be concise."},"jsonPath":"$.messages[0].content","append":true}}]},{"method":"GET","path":"/health"}] |
    Then the API update response should indicate successful deployment
    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" until the response body contains "Name a fruit. Be concise." with body:
      """
      {"messages":[{"role":"user","content":"Name a fruit."}]}
      """
    Then the JSON response field "json.messages[0].content" should be "Name a fruit. Be concise."

    # Change the text.
    When I update API "${CTX:apiName}" from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3002      |
      | spec.operations        | [{"method":"POST","path":"/chat","policies":[{"name":"prompt-decorator","version":"v1","params":{"promptDecoratorConfig":{"text":"Answer in one word."},"jsonPath":"$.messages[0].content","append":true}}]},{"method":"GET","path":"/health"}] |
    Then the API update response should indicate successful deployment
    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" until the response body contains "Answer in one word." with body:
      """
      {"messages":[{"role":"user","content":"Name a fruit."}]}
      """
    Then the JSON response field "json.messages[0].content" should be "Name a fruit. Answer in one word."

    # Remove the policy. "Name a fruit." is also part of every decorated prompt, so waiting for it
    # would stop too early. Wait until the field is shorter than 14 characters instead: only the
    # undecorated prompt (13 characters) is that short.
    When I update API "${CTX:apiName}" from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}                                           |
      | name                   | ${CTX:apiName}                                                      |
      | spec.displayName       | ${CTX:apiName}                                                      |
      | spec.version           | ${CTX:apiVersion}                                                   |
      | spec.context           | ${CTX:apiContext}/$version                                          |
      | spec.upstream.main.url | http://testbench:3002                                               |
      | spec.operations        | [{"method":"POST","path":"/chat"},{"method":"GET","path":"/health"}] |
    Then the API update response should indicate successful deployment
    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" until the JSON field "json.messages[0].content" has length less than 14 with body:
      """
      {"messages":[{"role":"user","content":"Name a fruit."}]}
      """
    Then the JSON response field "json" should equal JSON:
      """
      {"messages":[{"role":"user","content":"Name a fruit."}]}
      """

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  # PD55: 50 requests are sent concurrently, 25 at a time, each with its own prompt,
  # "Question <i>.". Each reply must show its own prompt decorated exactly once. The expected text
  # includes the quotes around the field's value, so a prompt decorated twice, left undecorated,
  # or taken from another request does not match. This works because the echo service writes
  # compact JSON, with no spaces.
  Scenario: Decorate each of many concurrent requests exactly once
    Given I generate a unique value from "pd-concurrent" and store it as "apiName"
    And I generate a unique API version from "pd-concurrent" and store it as "apiVersion"
    And I generate a unique API context from "/pd-concurrent" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3002      |
      | spec.operations        | [{"method":"POST","path":"/chat","policies":[{"name":"prompt-decorator","version":"v1","params":{"promptDecoratorConfig":{"text":"Be concise."},"jsonPath":"$.messages[0].content"}}]},{"method":"GET","path":"/health"}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200
    # Wait until the policy chain on /chat is ready; until then the gateway answers 500.
    And I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" until the response body contains "Be concise." with body:
      """
      {"messages":[{"role":"user","content":"Question 0."}]}
      """

    When I send 50 concurrent "POST" requests to "${CTX:apiContext}/${CTX:apiVersion}/chat" cycling through:
      | body                                                     | status | contains                              |
      | {"messages":[{"role":"user","content":"Question {i}."}]} | 200    | "content":"Be concise. Question {i}." |

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404
