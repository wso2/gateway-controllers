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
Feature: Regex guardrail on a live API
  As an API developer
  I want changes to the guardrail of a deployed API to take effect without a restart
  So that I can tighten, relax or remove the check while the API keeps serving

  # The upstream is the testbench backend (http://testbench:3000), which replies with the request
  # it received, so a reply with a "method" field came from the backend. The API also has a GET
  # /health route without the policy, polled until the API is deployed.
  #
  # An update reaches the gateway a little later, and until then the old configuration still
  # answers. So after each update the scenario repeats a request until it gets an answer only the
  # new configuration can give, then checks the rest.

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"

  # RG28: The API starts with the pattern ^ORDER-[0-9]+$, which lets "ORDER-1" through and refuses
  # "Hello". It is then updated three times, and each step waits for the prompt the previous
  # configuration refused:
  # - the pattern becomes ^Hello$, so "Hello" passes and "ORDER-1" is refused;
  # - invert is set to true on ^Hello$, so "ORDER-1" passes and "Hello" is refused;
  # - the policy is removed, so "Hello", which the inverted pattern refused, passes again, and
  #   "ORDER-1" still passes, which shows the earlier ^Hello$ pattern does not apply any more.
  Scenario: Changing the pattern, inverting it and removing the policy take effect without a restart
    Given I generate a unique value from "rg-live" and store it as "apiName"
    And I generate a unique API version from "rg-live" and store it as "apiVersion"
    And I generate a unique API context from "/rg-live" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}                                                                                                                                                   |
      | name                   | ${CTX:apiName}                                                                                                                                                              |
      | spec.displayName       | ${CTX:apiName}                                                                                                                                                              |
      | spec.version           | ${CTX:apiVersion}                                                                                                                                                           |
      | spec.context           | ${CTX:apiContext}/$version                                                                                                                                                  |
      | spec.upstream.main.url | http://testbench:3000                                                                                                                                                       |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"POST","path":"/chat","policies":[{"name":"regex-guardrail","version":"v1","params":{"request":{"regex":"^ORDER-[0-9]+$"}}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"messages":[{"role":"user","content":"ORDER-1"}]}
      """
    Then the response status code should be 200
    And the JSON response field "method" should be "POST"

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"messages":[{"role":"user","content":"Hello"}]}
      """
    Then the response status code should be 422
    And the JSON response field "type" should be "REGEX_GUARDRAIL"
    And the JSON response field "message.actionReason" should be "Violation of regular expression detected."

    # Change the pattern.
    When I update API "${CTX:apiName}" from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}                                                                                                                                            |
      | name                   | ${CTX:apiName}                                                                                                                                                       |
      | spec.displayName       | ${CTX:apiName}                                                                                                                                                       |
      | spec.version           | ${CTX:apiVersion}                                                                                                                                                    |
      | spec.context           | ${CTX:apiContext}/$version                                                                                                                                           |
      | spec.upstream.main.url | http://testbench:3000                                                                                                                                                |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"POST","path":"/chat","policies":[{"name":"regex-guardrail","version":"v1","params":{"request":{"regex":"^Hello$"}}}]}] |
    Then the API update response should indicate successful deployment

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" until status 200 with body:
      """
      {"messages":[{"role":"user","content":"Hello"}]}
      """
    Then the JSON response field "method" should be "POST"

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"messages":[{"role":"user","content":"ORDER-1"}]}
      """
    Then the response status code should be 422
    And the JSON response field "type" should be "REGEX_GUARDRAIL"
    And the JSON response field "message.actionReason" should be "Violation of regular expression detected."

    # Invert the pattern.
    When I update API "${CTX:apiName}" from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}                                                                                                                                                          |
      | name                   | ${CTX:apiName}                                                                                                                                                                     |
      | spec.displayName       | ${CTX:apiName}                                                                                                                                                                     |
      | spec.version           | ${CTX:apiVersion}                                                                                                                                                                  |
      | spec.context           | ${CTX:apiContext}/$version                                                                                                                                                         |
      | spec.upstream.main.url | http://testbench:3000                                                                                                                                                              |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"POST","path":"/chat","policies":[{"name":"regex-guardrail","version":"v1","params":{"request":{"regex":"^Hello$","invert":true}}}]}] |
    Then the API update response should indicate successful deployment

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" until status 200 with body:
      """
      {"messages":[{"role":"user","content":"ORDER-1"}]}
      """
    Then the JSON response field "method" should be "POST"

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"messages":[{"role":"user","content":"Hello"}]}
      """
    Then the response status code should be 422
    And the JSON response field "type" should be "REGEX_GUARDRAIL"
    And the JSON response field "message.actionReason" should be "Violation of regular expression detected."

    # Remove the policy.
    When I update API "${CTX:apiName}" from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}                                            |
      | name                   | ${CTX:apiName}                                                       |
      | spec.displayName       | ${CTX:apiName}                                                       |
      | spec.version           | ${CTX:apiVersion}                                                    |
      | spec.context           | ${CTX:apiContext}/$version                                           |
      | spec.upstream.main.url | http://testbench:3000                                                |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"POST","path":"/chat"}] |
    Then the API update response should indicate successful deployment

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" until status 200 with body:
      """
      {"messages":[{"role":"user","content":"Hello"}]}
      """
    Then the JSON response field "method" should be "POST"

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"messages":[{"role":"user","content":"ORDER-1"}]}
      """
    Then the response status code should be 200
    And the JSON response field "method" should be "POST"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404
