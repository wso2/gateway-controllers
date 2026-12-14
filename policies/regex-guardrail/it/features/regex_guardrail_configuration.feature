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
Feature: Regex guardrail configuration
  As an API developer
  I want a broken guardrail configuration refused when I deploy it, and defaults I can rely on
  So that an API never serves traffic with a guardrail that does not work

  # A configuration the gateway controller refuses fails the create call with 400 and a validation
  # error that names the parameter, and no API is created. The valid configurations in the other
  # feature files deploy with the same template, so the 400 comes from the policy's parameters.
  #
  # RG08 uses the echo backend (http://testbench:3000), which returns the request it received.
  # RG09 uses the testbench LLM mock (http://testbench:3008): under /scripted/ it replies with
  # whatever the request puts in its x_testbench_reply field, so one request sets both the prompt
  # the request check reads (the last message) and the reply the response check reads
  # ($.choices[0].message.content). Each accepted API also gets a GET /health route without the
  # policy, which is polled until the API is deployed.

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"

  # RG05: Go's RE2 engine cannot compile these patterns: an unclosed group, and the lookahead,
  # lookbehind and backreference syntax that other engines support. The policy can never check
  # anything with them, so the API must be refused when it is created, and no API may be left
  # serving traffic without the guardrail.
  # Known issue https://github.com/wso2/api-platform/issues/4675: the gateway accepts these
  # patterns (201), and every request to the operation then gets a 500 (seen on 1.1.0, 1.2.0 and
  # latest, 2026-12-13).
  @known-issue
  Scenario Outline: A pattern Go cannot compile is refused when the API is created (<case>)
    Given I generate a unique value from "rg-bad-regex-<key>" and store it as "apiName"
    And I generate a unique API version from "rg-bad-regex-<key>" and store it as "apiVersion"
    And I generate a unique API context from "/rg-bad-regex-<key>" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}                                                                                                          |
      | name                   | ${CTX:apiName}                                                                                                                     |
      | spec.displayName       | ${CTX:apiName}                                                                                                                     |
      | spec.version           | ${CTX:apiVersion}                                                                                                                  |
      | spec.context           | ${CTX:apiContext}/$version                                                                                                         |
      | spec.upstream.main.url | http://testbench:3000                                                                                                              |
      | spec.operations        | [{"method":"POST","path":"/chat","policies":[{"name":"regex-guardrail","version":"v1","params":{"request":{"regex":"<regex>"}}}]}] |
    Then the response status code should be 400
    And the response should list a validation error for field "spec.operations[0].policies[0].params.request.regex"

    When I get the API "${CTX:apiName}"
    Then the response status code should be 404

    Examples:
      | case           | key        | regex    |
      | unclosed group | unclosed   | (abc     |
      | lookahead      | lookahead  | a(?=b)   |
      | lookbehind     | lookbehind | (?<=a)b  |
      | backreference  | backref    | (a)\\\\1 |

  # RG07: Each example breaks one rule of the policy's schema: no request or response block, a
  # block that is not an object, a request block with no regex (the request check is on by
  # default), an empty regex, or a regex, flag or path of the wrong type. Each is refused when the
  # API is created, with an error on that parameter or on the block that holds it, and no API is
  # created.
  Scenario Outline: An invalid configuration is refused when the API is created (<case>)
    Given I generate a unique value from "rg-invalid-<key>" and store it as "apiName"
    And I generate a unique API version from "rg-invalid-<key>" and store it as "apiVersion"
    And I generate a unique API context from "/rg-invalid-<key>" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}                                                                                   |
      | name                   | ${CTX:apiName}                                                                                              |
      | spec.displayName       | ${CTX:apiName}                                                                                              |
      | spec.version           | ${CTX:apiVersion}                                                                                           |
      | spec.context           | ${CTX:apiContext}/$version                                                                                  |
      | spec.upstream.main.url | http://testbench:3000                                                                                       |
      | spec.operations        | [{"method":"POST","path":"/chat","policies":[{"name":"regex-guardrail","version":"v1","params":<params>}]}] |
    Then the response status code should be 400
    And the response should list a validation error for field "spec.operations[0].policies[0].params<field>" with message "<message>"

    When I get the API "${CTX:apiName}"
    Then the response status code should be 404

    Examples:
      | case                              | key          | params                                                                   | field                       | message                                          |
      | neither request nor response      | none         | {}                                                                       |                             | Must validate at least one schema (anyOf)        |
      | request is not an object          | req-string   | {"request":"on"}                                                         | .request                    | Invalid type. Expected: object, given: string    |
      | response is not an object         | resp-array   | {"response":["on"]}                                                      | .response                   | Invalid type. Expected: object, given: array     |
      | request without a regex           | req-no-regex | {"request":{}}                                                           | .request                    | Must validate at least one schema (anyOf)        |
      | empty regex                       | empty-regex  | {"request":{"regex":""}}                                                 | .request.regex              | String length must be greater than or equal to 1 |
      | regex is not a string             | regex-number | {"request":{"regex":5}}                                                  | .request.regex              | Invalid type. Expected: string, given: integer   |
      | enabled is not a boolean          | enabled      | {"request":{"enabled":"yes","regex":"a"}}                                | .request.enabled            | Invalid type. Expected: boolean, given: string   |
      | invert is not a boolean           | invert       | {"request":{"regex":"a","invert":"yes"}}                                 | .request.invert             | Invalid type. Expected: boolean, given: string   |
      | showAssessment is not a boolean   | show         | {"request":{"regex":"a","showAssessment":1}}                             | .request.showAssessment     | Invalid type. Expected: boolean, given: integer  |
      | jsonPath is not a string          | json-path    | {"request":{"regex":"a","jsonPath":5}}                                   | .request.jsonPath           | Invalid type. Expected: string, given: integer   |
      | streamingJsonPath is not a string | stream-path  | {"response":{"enabled":true,"regex":"a","streamingJsonPath":["$.text"]}} | .response.streamingJsonPath | Invalid type. Expected: string, given: array     |

  # RG08: A request block with enabled: false needs no regex, and a regex that does not compile is
  # not even read. The API deploys and the /off route lets every prompt through, while the /on
  # route, with the check enabled, refuses the same prompt. That shows the prompt would be refused
  # if the check ran.
  Scenario Outline: A disabled request check is accepted without a working regex (<case>)
    Given I generate a unique value from "rg-off-<key>" and store it as "apiName"
    And I generate a unique API version from "rg-off-<key>" and store it as "apiVersion"
    And I generate a unique API context from "/rg-off-<key>" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}                                                                                                                                                                                                                                                    |
      | name                   | ${CTX:apiName}                                                                                                                                                                                                                                                               |
      | spec.displayName       | ${CTX:apiName}                                                                                                                                                                                                                                                               |
      | spec.version           | ${CTX:apiVersion}                                                                                                                                                                                                                                                            |
      | spec.context           | ${CTX:apiContext}/$version                                                                                                                                                                                                                                                   |
      | spec.upstream.main.url | http://testbench:3000                                                                                                                                                                                                                                                        |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"POST","path":"/off","policies":[{"name":"regex-guardrail","version":"v1","params":<params>}]},{"method":"POST","path":"/on","policies":[{"name":"regex-guardrail","version":"v1","params":{"request":{"regex":"^[0-9]+$"}}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/off" with body:
      """
      {"messages":[{"role":"user","content":"not a number"}]}
      """
    Then the response status code should be 200
    And the JSON response field "method" should be "POST"

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/on" with body:
      """
      {"messages":[{"role":"user","content":"not a number"}]}
      """
    Then the response status code should be 422
    And the JSON response field "message.direction" should be "REQUEST"
    And the JSON response field "message.actionReason" should be "Violation of regular expression detected."

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

    Examples:
      | case                   | key       | params                                       |
      | no regex               | no-regex  | {"request":{"enabled":false}}                |
      | regex does not compile | bad-regex | {"request":{"enabled":false,"regex":"(abc"}} |

  # RG09: Both blocks set the pattern ^ok$ and leave enabled out. The request check is on by
  # default, so the prompt "bad" is refused; the response check is off by default, so the reply
  # "not ok" reaches the client unchanged. The /checked route sets response.enabled: true and
  # refuses the same reply, which shows the reply would be refused if the response check ran.
  Scenario: The request check is on and the response check is off unless enabled is set
    Given I generate a unique value from "rg-defaults" and store it as "apiName"
    And I generate a unique API version from "rg-defaults" and store it as "apiVersion"
    And I generate a unique API context from "/rg-defaults" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}                                                                                                                                                                                                                                                                                                                                                                      |
      | name                   | ${CTX:apiName}                                                                                                                                                                                                                                                                                                                                                                                 |
      | spec.displayName       | ${CTX:apiName}                                                                                                                                                                                                                                                                                                                                                                                 |
      | spec.version           | ${CTX:apiVersion}                                                                                                                                                                                                                                                                                                                                                                              |
      | spec.context           | ${CTX:apiContext}/$version                                                                                                                                                                                                                                                                                                                                                                     |
      | spec.upstream.main.url | http://testbench:3008                                                                                                                                                                                                                                                                                                                                                                          |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"POST","path":"/scripted/default","policies":[{"name":"regex-guardrail","version":"v1","params":{"request":{"regex":"^ok$"},"response":{"regex":"^ok$"}}}]},{"method":"POST","path":"/scripted/checked","policies":[{"name":"regex-guardrail","version":"v1","params":{"request":{"regex":"^ok$"},"response":{"enabled":true,"regex":"^ok$"}}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/scripted/default" with body:
      """
      {"messages":[{"role":"user","content":"ok"}],"x_testbench_reply":{"body":{"choices":[{"message":{"content":"not ok"}}]}}}
      """
    Then the response status code should be 200
    And the JSON response field "choices[0].message.content" should be "not ok"

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/scripted/default" with body:
      """
      {"messages":[{"role":"user","content":"bad"}],"x_testbench_reply":{"body":{"choices":[{"message":{"content":"ok"}}]}}}
      """
    Then the response status code should be 422
    And the JSON response field "message.direction" should be "REQUEST"
    And the JSON response field "message.actionReason" should be "Violation of regular expression detected."

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/scripted/checked" with body:
      """
      {"messages":[{"role":"user","content":"ok"}],"x_testbench_reply":{"body":{"choices":[{"message":{"content":"not ok"}}]}}}
      """
    Then the response status code should be 422
    And the JSON response field "message.direction" should be "RESPONSE"
    And the JSON response field "message.actionReason" should be "Violation of regular expression detected."

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404
