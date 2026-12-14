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
Feature: Regex guardrail scope
  As an API developer
  I want the guardrail to check only the operations I attach it to
  So that other operations of the same API keep working as before

  # Every scenario uses the pattern ^ORDER-[0-9]+$ and sends the prompt "Hello", which breaks it.
  # An operation the policy applies to refuses it with 422; an operation without the policy passes
  # it on to the upstream.
  #
  # The REST APIs use the testbench backend (http://testbench:3000), which replies with the
  # request it received, so a reply with a "path" field came from the backend. The LLM providers
  # use the testbench LLM mock (http://testbench:3008): under /scripted/ it replies with whatever
  # the request puts in its x_testbench_reply field.

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"

  # RG27: The policy is attached to the /guarded operation only. A prompt that breaks the pattern
  # is refused there and reaches the backend through /open, an operation of the same API without
  # the policy.
  Scenario: A policy on one operation of a REST API leaves its other operations unchecked
    Given I generate a unique value from "rg-scope-op" and store it as "apiName"
    And I generate a unique API version from "rg-scope-op" and store it as "apiVersion"
    And I generate a unique API context from "/rg-scope-op" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}                                                                                                                                                                                       |
      | name                   | ${CTX:apiName}                                                                                                                                                                                                  |
      | spec.displayName       | ${CTX:apiName}                                                                                                                                                                                                  |
      | spec.version           | ${CTX:apiVersion}                                                                                                                                                                                               |
      | spec.context           | ${CTX:apiContext}/$version                                                                                                                                                                                      |
      | spec.upstream.main.url | http://testbench:3000                                                                                                                                                                                           |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"POST","path":"/guarded","policies":[{"name":"regex-guardrail","version":"v1","params":{"request":{"regex":"^ORDER-[0-9]+$"}}}]},{"method":"POST","path":"/open"}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/guarded" with body:
      """
      {"messages":[{"role":"user","content":"Hello"}]}
      """
    Then the response status code should be 422
    And the JSON response field "type" should be "REGEX_GUARDRAIL"
    And the JSON response field "message.actionReason" should be "Violation of regular expression detected."

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/open" with body:
      """
      {"messages":[{"role":"user","content":"Hello"}]}
      """
    Then the response status code should be 200
    And the JSON response field "path" should be "/open"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  # RG27: The policy is attached at API level (spec.policies), so it applies to every operation of
  # the API: both /first and /second refuse the prompt. A prompt that matches still passes through
  # /first, which shows the operations themselves work. GET /health has no body, which the policy
  # does not check, so it still answers.
  Scenario: A policy at API level checks every operation of a REST API
    Given I generate a unique value from "rg-scope-api" and store it as "apiName"
    And I generate a unique API version from "rg-scope-api" and store it as "apiVersion"
    And I generate a unique API context from "/rg-scope-api" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}                                                                                |
      | name                   | ${CTX:apiName}                                                                                           |
      | spec.displayName       | ${CTX:apiName}                                                                                           |
      | spec.version           | ${CTX:apiVersion}                                                                                        |
      | spec.context           | ${CTX:apiContext}/$version                                                                               |
      | spec.upstream.main.url | http://testbench:3000                                                                                    |
      | spec.policies          | [{"name":"regex-guardrail","version":"v1","params":{"request":{"regex":"^ORDER-[0-9]+$"}}}]              |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"POST","path":"/first"},{"method":"POST","path":"/second"}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/first" with body:
      """
      {"messages":[{"role":"user","content":"ORDER-1234"}]}
      """
    Then the response status code should be 200
    And the JSON response field "path" should be "/first"

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/first" with body:
      """
      {"messages":[{"role":"user","content":"Hello"}]}
      """
    Then the response status code should be 422
    And the JSON response field "type" should be "REGEX_GUARDRAIL"
    And the JSON response field "message.actionReason" should be "Violation of regular expression detected."

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/second" with body:
      """
      {"messages":[{"role":"user","content":"Hello"}]}
      """
    Then the response status code should be 422
    And the JSON response field "type" should be "REGEX_GUARDRAIL"
    And the JSON response field "message.actionReason" should be "Violation of regular expression detected."

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  # RG27: An OpenAI LLM provider with the policy on one path or on every path ("/*"). Each example
  # sends the prompt to /scripted/guarded and /scripted/open. With the policy on /scripted/guarded
  # only, that path refuses the prompt and the scripted reply comes back from /scripted/open. With
  # the policy on every path, both refuse it. /scripted/ready, polled until the provider is
  # deployed, gets a prompt that matches, so the poll passes even when the policy applies to it.
  # A refusal is checked by the guardrail's name and reason in the body, which every version has:
  # gateways after 1.2.0 send LLM errors in OpenAI's error format, with the guardrail's details
  # under error.guardrail (https://github.com/wso2/api-platform/pull/4083).
  Scenario Outline: A policy on an LLM provider checks only the paths it is attached to (<case>)
    Given I generate a unique resource name from "rg-scope-llm-<key>" and store it as "providerName"
    And I generate a unique value from "rg-scope-llm-<key>" and store it as "providerDisplayName"
    And I generate a unique API version from "rg-scope-llm-<key>" and store it as "providerVersion"
    And I generate a unique API context from "/rg-scope-llm-<key>" and store it as "providerContext"
    When I create LLM provider from "resources/templates/llm-provider.yaml" with values:
      | apiVersion         | ${CTX:gatewaySpecVersion}                                                                                                                  |
      | name               | ${CTX:providerName}                                                                                                                        |
      | displayName        | ${CTX:providerDisplayName}                                                                                                                 |
      | version            | ${CTX:providerVersion}                                                                                                                     |
      | template           | openai                                                                                                                                     |
      | spec.context       | ${CTX:providerContext}                                                                                                                     |
      | spec.upstream.url  | http://testbench:3008                                                                                                                      |
      | accessControl.mode | allow_all                                                                                                                                  |
      | spec.policies      | [{"name":"regex-guardrail","version":"v1","paths":[{"path":"<path>","methods":["POST"],"params":{"request":{"regex":"^ORDER-[0-9]+$"}}}]}] |
    Then the resource creation response should indicate successful deployment

    When I send a "POST" request to "${CTX:providerContext}/scripted/ready" until status 200 with body:
      """
      {"messages":[{"role":"user","content":"ORDER-1"}],"x_testbench_reply":{"body":{"choices":[{"message":{"content":"ready"}}]}}}
      """

    When I send a "POST" request to "${CTX:providerContext}/scripted/guarded" with body:
      """
      {"messages":[{"role":"user","content":"Hello"}],"x_testbench_reply":{"body":{"choices":[{"message":{"content":"Hi there"}}]}}}
      """
    Then the response status code should be 422
    And the response body should contain "regex-guardrail"
    And the response body should contain "Violation of regular expression detected."

    When I send a "POST" request to "${CTX:providerContext}/scripted/open" with body:
      """
      {"messages":[{"role":"user","content":"Hello"}],"x_testbench_reply":{"body":{"choices":[{"message":{"content":"Hi there"}}]}}}
      """
    Then the response status code should be <openStatus>
    And the response body should contain "<openText>"
    And <openCheck>

    When I delete the LLM provider "${CTX:providerName}"
    Then the response should be successful
    And I send a "POST" request to "${CTX:providerContext}/scripted/ready" until status 404

    Examples: /scripted/open is not checked
      | case     | key      | path              | openStatus | openText | openCheck                                                   |
      | one path | one-path | /scripted/guarded | 200        | Hi there | the response header "X-Testbench-Scripted" should be "true" |

    Examples: /scripted/open is checked
      | case       | key | path | openStatus | openText                                  | openCheck                                          |
      | every path | all | /*   | 422        | Violation of regular expression detected. | the response body should contain "regex-guardrail" |
