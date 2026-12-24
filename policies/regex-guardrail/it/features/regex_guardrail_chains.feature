# --------------------------------------------------------------------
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
# --------------------------------------------------------------------

@regex-guardrail
Feature: Regex guardrail in a policy chain
  As an API developer
  I want the guardrail to work alongside other policies on the same operation
  So that I can combine several checks and still know which one refused a request

  # The upstream is the testbench backend (http://testbench:3000), which replies with the request
  # it received as JSON: "method", "path" and "body" (the body as one string), so a reply with a
  # "method" field came from the backend. Each API also gets a GET /health route without the
  # policy, polled until the API is deployed. The policies of an operation run in the order they
  # are listed.

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"

  # RG29: Two regex-guardrail instances on one operation. The first allows only letters, digits,
  # spaces, "." and "!"; the second refuses the word "secret". Both set showAssessment: true, so
  # message.assessments names the pattern that refused the prompt. A prompt that breaks only one
  # rule is refused by that instance. A prompt that breaks both is refused by the first, which
  # runs first. A prompt that breaks neither reaches the backend.
  Scenario: Two guardrails on one operation each enforce their own pattern
    Given I generate a unique value from "rg-chain-two" and store it as "apiName"
    And I generate a unique API version from "rg-chain-two" and store it as "apiVersion"
    And I generate a unique API context from "/rg-chain-two" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}                                                                                                                                                                                                                                                                                                      |
      | name                   | ${CTX:apiName}                                                                                                                                                                                                                                                                                                                 |
      | spec.displayName       | ${CTX:apiName}                                                                                                                                                                                                                                                                                                                 |
      | spec.version           | ${CTX:apiVersion}                                                                                                                                                                                                                                                                                                              |
      | spec.context           | ${CTX:apiContext}/$version                                                                                                                                                                                                                                                                                                     |
      | spec.upstream.main.url | http://testbench:3000                                                                                                                                                                                                                                                                                                          |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"POST","path":"/chat","policies":[{"name":"regex-guardrail","version":"v1","params":{"request":{"regex":"^[A-Za-z0-9 .!]+$","showAssessment":true}}},{"name":"regex-guardrail","version":"v1","params":{"request":{"regex":"(?i)secret","invert":true,"showAssessment":true}}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"messages":[{"role":"user","content":"Hello there."}]}
      """
    Then the response status code should be 200
    And the JSON response field "method" should be "POST"

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"messages":[{"role":"user","content":"Hello there?"}]}
      """
    Then the response status code should be 422
    And the JSON response field "message.assessments" should be "Violation of regular expression detected. Violated regular expression: ^[A-Za-z0-9 .!]+$"

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"messages":[{"role":"user","content":"My secret plan."}]}
      """
    Then the response status code should be 422
    And the JSON response field "message.assessments" should be "Violation of regular expression detected. Violated regular expression: (?i)secret"

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"messages":[{"role":"user","content":"My secret plan?"}]}
      """
    Then the response status code should be 422
    And the JSON response field "message.assessments" should be "Violation of regular expression detected. Violated regular expression: ^[A-Za-z0-9 .!]+$"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  # RG29: prompt-decorator puts "REVIEWED-MARK" and a space in front of the last message, and the
  # guardrail refuses any prompt that contains "REVIEWED-MARK". On /decorator-first the decorator
  # runs first, so the guardrail checks the decorated prompt and refuses it. On /guardrail-first
  # the guardrail checks the prompt as the client sent it and lets it through, and the backend
  # then receives it with the decoration. The same plain "Hello" is sent to both. A prompt that
  # already contains "REVIEWED-MARK" is then refused on /guardrail-first, which shows the
  # guardrail there is active.
  Scenario: A guardrail checks the body as changed by the policies listed before it
    Given I generate a unique value from "rg-chain-decorator" and store it as "apiName"
    And I generate a unique API version from "rg-chain-decorator" and store it as "apiVersion"
    And I generate a unique API context from "/rg-chain-decorator" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                           |
      | name                   | ${CTX:apiName}                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                      |
      | spec.displayName       | ${CTX:apiName}                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                      |
      | spec.version           | ${CTX:apiVersion}                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                   |
      | spec.context           | ${CTX:apiContext}/$version                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                          |
      | spec.upstream.main.url | http://testbench:3000                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"POST","path":"/decorator-first","policies":[{"name":"prompt-decorator","version":"v1","params":{"promptDecoratorConfig":{"text":"REVIEWED-MARK"}}},{"name":"regex-guardrail","version":"v1","params":{"request":{"regex":"REVIEWED-MARK","invert":true}}}]},{"method":"POST","path":"/guardrail-first","policies":[{"name":"regex-guardrail","version":"v1","params":{"request":{"regex":"REVIEWED-MARK","invert":true}}},{"name":"prompt-decorator","version":"v1","params":{"promptDecoratorConfig":{"text":"REVIEWED-MARK"}}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/decorator-first" with body:
      """
      {"messages":[{"role":"user","content":"Hello"}]}
      """
    Then the response status code should be 422
    And the JSON response field "type" should be "REGEX_GUARDRAIL"
    And the JSON response field "message.actionReason" should be "Violation of regular expression detected."

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/guardrail-first" with body:
      """
      {"messages":[{"role":"user","content":"Hello"}]}
      """
    Then the response status code should be 200
    And the JSON response field "body" should contain "REVIEWED-MARK Hello"

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/guardrail-first" with body:
      """
      {"messages":[{"role":"user","content":"REVIEWED-MARK Hello"}]}
      """
    Then the response status code should be 422
    And the JSON response field "type" should be "REGEX_GUARDRAIL"
    And the JSON response field "message.actionReason" should be "Violation of regular expression detected."

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404
