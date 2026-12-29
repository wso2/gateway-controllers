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

@semantic-cache-jev-questions
Feature: Semantic cache questions for TypeSafe Jev
  As an API developer
  I want to choose the questions Jev answers about a response
  So that the cache follows my own rules

  # The testbench's Jev answers low unless a "jev:<question>=<value>" marker in the prompt sets an
  # answer. A scenario points jevBaseURL at its own partition, so it can count its own requests.

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"

  # SC29: An omitted or empty list means the four defaults; any other list is sent as it is.
  Scenario Outline: Jev is asked the configured questions (<case>)
    Given I generate a unique value from "sc-jev-questions" and store it as "apiName"
    And I generate a unique API version from "sc-jev-questions" and store it as "apiVersion"
    And I generate a unique API context from "/sc-jev-questions" and store it as "apiContext"
    And I generate a unique resource name from "sc-jev" and store it as "jevPartition"
    And I resolve the "jev" service URL at "/${CTX:jevPartition}/ok" and store it as "jevURL"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}       |
      | name                   | ${CTX:apiName}                  |
      | spec.displayName       | ${CTX:apiName}                  |
      | spec.version           | ${CTX:apiVersion}               |
      | spec.context           | ${CTX:apiContext}/$version      |
      | spec.upstream.main.url | http://testbench:3008/openai/v1 |
      | spec.operations        | [{"method":"POST","path":"/chat/completions","policies":[{"name":"semantic-cache","version":"v1","params":{"similarityThreshold":0.9,"cacheUnauthenticated":true,"jsonPath":"$.messages[-1].content","jevBaseURL":"${CTX:jevURL}","jevCacheCheck":{"enabled":true<questions>}}}]},{"method":"GET","path":"/health"}] |
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat/completions" with body:
      """
      {"messages":[{"role":"user","content":"Name three rivers"}]}
      """
    Then the response status code should be 200
    And the response header "X-Cache-Status" should not exist
    When I send a "GET" request to the "jev" service at "/${CTX:jevPartition}/test/requests"
    Then the JSON response field "count" should be 1
    And the JSON response array field "requests[0].questionKeys" should have <count> items
    And the response body should contain "<asked>"
    And the response body should not contain "<notAsked>"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

    Examples:
      | case                      | questions                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    | count | asked              | notAsked         |
      | omitted                   |                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                              | 4     | sensitive_data     | creative_output  |
      | an empty list             | ,"questions":[]                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                              | 4     | sensitive_data     | creative_output  |
      | the defaults and two more | ,"questions":[{"key":"time_sensitive","type":"noul","instructions":"Does the answer in `response` depend on the current date or time, or on live information such as news, prices, weather, or stock levels?","threshold":0.7},{"key":"needs_context","type":"noul","instructions":"Does `request` only make sense together with earlier messages in the conversation, for example a follow-up like 'tell me more' or 'what about the second one'?","threshold":0.7},{"key":"unhelpful_response","type":"noul","instructions":"Is `response` a refusal, an error, or a reply saying the request couldn't be completed?","threshold":0.7},{"key":"sensitive_data","type":"noul","instructions":"Do `request` or `response` contain secrets, credentials, or personal data such as passwords, card numbers, or ID numbers?","threshold":0.7},{"key":"creative_output","type":"noul","instructions":"Is a different answer expected each time?","threshold":0.5},{"key":"personal_advice","type":"noul","instructions":"Is the answer advice for one person?","threshold":0.5}] | 6     | personal_advice    | unknown_question |
      | the defaults without one  | ,"questions":[{"key":"time_sensitive","type":"noul","instructions":"Does the answer in `response` depend on the current date or time, or on live information such as news, prices, weather, or stock levels?","threshold":0.7},{"key":"needs_context","type":"noul","instructions":"Does `request` only make sense together with earlier messages in the conversation, for example a follow-up like 'tell me more' or 'what about the second one'?","threshold":0.7},{"key":"unhelpful_response","type":"noul","instructions":"Is `response` a refusal, an error, or a reply saying the request couldn't be completed?","threshold":0.7}]                                                                                                                                                                                                                                                                                                                                                                                                                                    | 3     | unhelpful_response | sensitive_data   |

  # SC29: The scale has positions 0 to 2 and the threshold is 2. Jev answers with the marker's score.
  Scenario: A score question is sent with its criteria and compared on its scale
    Given I generate a unique value from "sc-jev-score" and store it as "apiName"
    And I generate a unique API version from "sc-jev-score" and store it as "apiVersion"
    And I generate a unique API context from "/sc-jev-score" and store it as "apiContext"
    And I generate a unique resource name from "sc-jev" and store it as "jevPartition"
    And I resolve the "jev" service URL at "/${CTX:jevPartition}/ok" and store it as "jevURL"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}       |
      | name                   | ${CTX:apiName}                  |
      | spec.displayName       | ${CTX:apiName}                  |
      | spec.version           | ${CTX:apiVersion}               |
      | spec.context           | ${CTX:apiContext}/$version      |
      | spec.upstream.main.url | http://testbench:3008/openai/v1 |
      | spec.operations        | [{"method":"POST","path":"/chat/completions","policies":[{"name":"semantic-cache","version":"v1","params":{"similarityThreshold":0.9,"cacheUnauthenticated":true,"jsonPath":"$.messages[-1].content","jevCacheCheck":{"enabled":true,"questions":[{"key":"volatility","type":"score","instructions":"How soon will `response` be outdated?","criteria":["never","within a year","within a day"],"threshold":2}]},"jevBaseURL":"${CTX:jevURL}"}}]},{"method":"GET","path":"/health"}] |
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat/completions" with body:
      """
      {"messages":[{"role":"user","content":"jev:volatility=1 Name three rivers"}]}
      """
    Then the response status code should be 200
    And the response header "X-Cache-Status" should not exist

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat/completions" with body:
      """
      {"messages":[{"role":"user","content":"jev:volatility=1 Name three rivers"}]}
      """
    Then the response status code should be 200
    And the response header "X-Cache-Status" should be "HIT"

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat/completions" with body:
      """
      {"messages":[{"role":"user","content":"jev:volatility=2 What is the weather"}]}
      """
    Then the response status code should be 200
    And the response header "X-Cache-Status" should not exist

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat/completions" with body:
      """
      {"messages":[{"role":"user","content":"jev:volatility=2 What is the weather"}]}
      """
    Then the response status code should be 200
    And the response header "X-Cache-Status" should not exist
    When I send a "GET" request to the "jev" service at "/${CTX:jevPartition}/test/requests"
    Then the JSON response field "count" should be 3
    And the JSON response field "requests[0].questions.volatility.type" should be "score"
    And the JSON response field "requests[0].questions.volatility.criteria[0]" should be "never"
    And the JSON response field "requests[0].questions.volatility.criteria[2]" should be "within a day"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404
