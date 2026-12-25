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

@semantic-cache-jev-failures
Feature: Semantic cache when TypeSafe Jev fails
  As an API developer
  I want a response left out of the cache when Jev can't judge it
  So that callers still get their answer and nothing unchecked is reused

  # The testbench's Jev answers low unless a "jev:<question>=<value>" marker in the prompt sets an
  # answer. A scenario points jevBaseURL at its own partition, so it can count its own requests.
  # The gateway logs at debug level, where the policy reports its decision (overlays/jev.toml).

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"

  # SC30: Each mode of the testbench's Jev is one kind of failure.
  Scenario Outline: A failed Jev check leaves the response uncached (<case>)
    Given I generate a unique value from "sc-jev-fail" and store it as "apiName"
    And I generate a unique API version from "sc-jev-fail" and store it as "apiVersion"
    And I generate a unique API context from "/sc-jev-fail" and store it as "apiContext"
    And I generate a unique resource name from "sc-jev" and store it as "jevPartition"
    And I resolve the "jev" service URL at "/${CTX:jevPartition}/<mode>" and store it as "jevURL"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}       |
      | name                   | ${CTX:apiName}                  |
      | spec.displayName       | ${CTX:apiName}                  |
      | spec.version           | ${CTX:apiVersion}               |
      | spec.context           | ${CTX:apiContext}/$version      |
      | spec.upstream.main.url | http://testbench:3008/openai/v1 |
      | spec.operations        | [{"method":"POST","path":"/chat/completions","policies":[{"name":"semantic-cache","version":"v1","params":{"similarityThreshold":0.9,"cacheUnauthenticated":true,"jsonPath":"$.messages[-1].content","jevBaseURL":"${CTX:jevURL}","jevApiKey":"<key>","jevCacheCheck":{"enabled":true}}}]},{"method":"GET","path":"/health"}] |
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat/completions" with body:
      """
      {"messages":[{"role":"user","content":"<prompt>"}]}
      """
    Then the response status code should be 200
    And the response header "X-Cache-Status" should not exist
    And the JSON response field "choices[0].message.content" should be "Hello! How can I assist you today?"
    And the "gateway-runtime" service logs should have exactly 1 line containing:
      | ${CTX:apiName}         |
      | Jev cache check failed |
      | <error>                |

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat/completions" with body:
      """
      {"messages":[{"role":"user","content":"<prompt>"}]}
      """
    Then the response status code should be 200
    And the response header "X-Cache-Status" should not exist
    And the JSON response field "choices[0].message.content" should be "Hello! How can I assist you today?"
    When I send a "GET" request to the "jev" service at "/${CTX:jevPartition}/test/requests"
    Then the JSON response field "count" should be 2

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

    Examples:
      | case                   | mode           | key          | prompt                                  | error                       |
      | a 500                  | error          | test-jev-key | Name three rivers                       | returned status 500         |
      | a 401                  | ok             | wrong-key    | Name three rivers                       | returned status 401         |
      | a body that isn't JSON | invalid-json   | test-jev-key | Name three rivers                       | is not valid JSON           |
      | an answer missing      | missing-answer | test-jev-key | Name three rivers                       | has no answer for question  |
      | an answer above 1      | ok             | test-jev-key | jev:needs_context=1.5 Name three rivers | expected a noul probability |

  # SC30: The capture service stands in for Jev and answers with a scripted status and body.
  Scenario Outline: A Jev reply the policy can't use leaves the response uncached (<case>)
    Given I generate a unique value from "sc-jev-reply" and store it as "apiName"
    And I generate a unique API version from "sc-jev-reply" and store it as "apiVersion"
    And I generate a unique API context from "/sc-jev-reply" and store it as "apiContext"
    And I resolve the "capture" service URL at "/${CTX:apiName}" and store it as "jevURL"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}       |
      | name                   | ${CTX:apiName}                  |
      | spec.displayName       | ${CTX:apiName}                  |
      | spec.version           | ${CTX:apiVersion}               |
      | spec.context           | ${CTX:apiContext}/$version      |
      | spec.upstream.main.url | http://testbench:3008/openai/v1 |
      | spec.operations        | [{"method":"POST","path":"/chat/completions","policies":[{"name":"semantic-cache","version":"v1","params":{"similarityThreshold":0.9,"cacheUnauthenticated":true,"jsonPath":"$.messages[-1].content","jevCacheCheck":{"enabled":true,"questions":[{"key":"creative_output","type":"noul","instructions":"Is a different answer expected each time?","threshold":0.5}]},"jevBaseURL":"${CTX:jevURL}"}}]},{"method":"GET","path":"/health"}] |
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200
    When I send a "PUT" request to the "capture" service at "/test/responses?path=/${CTX:apiName}/v1/systemone" with body:
      """
      {"status":<status>,"contentType":"application/json","body":"{\"answers\":{\"creative_output\":{\"type\":\"noul\",\"noul\":0.1}<extra>}}"}
      """
    Then the response status code should be 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat/completions" with body:
      """
      {"messages":[{"role":"user","content":"Name three rivers"}]}
      """
    Then the response status code should be 200
    And the response header "X-Cache-Status" should not exist
    And the JSON response field "choices[0].message.content" should be "Hello! How can I assist you today?"
    And the "gateway-runtime" service logs should have exactly 1 line containing:
      | ${CTX:apiName}         |
      | Jev cache check failed |
      | <error>                |

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat/completions" with body:
      """
      {"messages":[{"role":"user","content":"Name three rivers"}]}
      """
    Then the response status code should be 200
    And the response header "X-Cache-Status" should not exist
    And the JSON response field "choices[0].message.content" should be "Hello! How can I assist you today?"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

    Examples:
      | case                       | status | extra                                                  | error                      |
      | a redirect status          | 307    |                                                        | returned status 307        |
      | an answer nobody asked for | 200    | ,\"another_question\":{\"type\":\"noul\",\"noul\":0.1} | contains an unknown answer |

  # SC30: The capture service stands in for Jev. With no script it echoes the request it got as JSON,
  # where each "<" of the prompt takes 7 bytes, so a 200 KiB prompt gets a reply of about 1.4 MB.
  Scenario: A Jev reply over 1 MB leaves the response uncached
    Given I generate a unique value from "sc-jev-large" and store it as "apiName"
    And I generate a unique API version from "sc-jev-large" and store it as "apiVersion"
    And I generate a unique API context from "/sc-jev-large" and store it as "apiContext"
    And I generate a value of 200 KiB of "<" and store it as "largePrompt"
    And I resolve the "capture" service URL at "/${CTX:apiName}" and store it as "jevURL"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}       |
      | name                   | ${CTX:apiName}                  |
      | spec.displayName       | ${CTX:apiName}                  |
      | spec.version           | ${CTX:apiVersion}               |
      | spec.context           | ${CTX:apiContext}/$version      |
      | spec.upstream.main.url | http://testbench:3008/openai/v1 |
      | spec.operations        | [{"method":"POST","path":"/chat/completions","policies":[{"name":"semantic-cache","version":"v1","params":{"similarityThreshold":0.9,"cacheUnauthenticated":true,"jsonPath":"$.messages[-1].content","jevCacheCheck":{"enabled":true,"questions":[{"key":"creative_output","type":"noul","instructions":"Is a different answer expected each time?","threshold":0.5}]},"jevBaseURL":"${CTX:jevURL}"}}]},{"method":"GET","path":"/health"}] |
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat/completions" with body:
      """
      {"messages":[{"role":"user","content":"${CTX:largePrompt}"}]}
      """
    Then the response status code should be 200
    And the response header "X-Cache-Status" should not exist
    And the JSON response field "choices[0].message.content" should be "Hello! How can I assist you today?"
    And the "gateway-runtime" service logs should have exactly 1 line containing:
      | ${CTX:apiName}         |
      | Jev cache check failed |
      | the Jev request failed |

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat/completions" with body:
      """
      {"messages":[{"role":"user","content":"${CTX:largePrompt}"}]}
      """
    Then the response status code should be 200
    And the response header "X-Cache-Status" should not exist
    And the JSON response field "choices[0].message.content" should be "Hello! How can I assist you today?"
    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:apiName}/v1/systemone"
    Then the response status code should be 200
    And the JSON response field "method" should be "POST"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  # SC31: This Jev answers after 3 seconds.
  Scenario: A Jev that exceeds the timeout leaves the response uncached
    Given I generate a unique value from "sc-jev-slow" and store it as "apiName"
    And I generate a unique API version from "sc-jev-slow" and store it as "apiVersion"
    And I generate a unique API context from "/sc-jev-slow" and store it as "apiContext"
    And I generate a unique resource name from "sc-jev" and store it as "jevPartition"
    And I resolve the "jev" service URL at "/${CTX:jevPartition}/slow" and store it as "jevURL"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}       |
      | name                   | ${CTX:apiName}                  |
      | spec.displayName       | ${CTX:apiName}                  |
      | spec.version           | ${CTX:apiVersion}               |
      | spec.context           | ${CTX:apiContext}/$version      |
      | spec.upstream.main.url | http://testbench:3008/openai/v1 |
      | spec.operations        | [{"method":"POST","path":"/chat/completions","policies":[{"name":"semantic-cache","version":"v1","params":{"similarityThreshold":0.9,"cacheUnauthenticated":true,"jsonPath":"$.messages[-1].content","jevCacheCheck":{"enabled":true,"timeout":"500ms"},"jevBaseURL":"${CTX:jevURL}"}}]},{"method":"GET","path":"/health"}] |
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat/completions" with body:
      """
      {"messages":[{"role":"user","content":"Name three rivers"}]}
      """
    Then the response status code should be 200
    And the response header "X-Cache-Status" should not exist
    And the gateway should have responded within "2.5" seconds
    And the "gateway-runtime" service logs should have exactly 1 line containing:
      | ${CTX:apiName}         |
      | Jev cache check failed |
      | timed out              |

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat/completions" with body:
      """
      {"messages":[{"role":"user","content":"Name three rivers"}]}
      """
    Then the response status code should be 200
    And the response header "X-Cache-Status" should not exist

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404
