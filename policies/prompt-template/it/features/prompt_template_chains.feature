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

@prompt-template
Feature: Prompt template with other policies
  As an API developer
  I want to combine the prompt template policy with other policies on one operation
  So that I can control which policy sees the resolved prompt

  # The backend is the testbench echo service (http://testbench:3002), which replies with the
  # request it received: "json" holds the body it received, parsed.
  #
  # The gateway runs an operation's policies on the request in the order they are listed, and
  # each policy gets the body as the previous policy left it. The prompt template policy together
  # with the prompt decorator is tested in the prompt decorator's own suite (PD50), so this file
  # covers the prompt compressor.

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"

  # PT55: The prompt template policy and the prompt compressor are on the same operation, in both
  # orders, and both work on the first message's content. The prompt is a reference to a long
  # template. When the template policy runs first, the compressor gets the resolved text and
  # shortens it. When the compressor runs first, it only sees the short reference and leaves it
  # unchanged, so the template policy then replaces it with the whole template text. A second
  # request sends that long text itself, with no reference, and it must come back shortened in both
  # orders: that shows the compressor is active on the route even when the first result is the
  # template text. The compressed text is the compressor's real output; it always gives the same
  # output for the same input, so it is checked exactly.
  Scenario Outline: Chain the prompt template policy with the prompt compressor (<case>)
    Given I generate a unique value from "pt-compressor-<key>" and store it as "apiName"
    And I generate a unique API version from "pt-compressor-<key>" and store it as "apiVersion"
    And I generate a unique API context from "/pt-compressor-<key>" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}                                |
      | name                   | ${CTX:apiName}                                           |
      | spec.displayName       | ${CTX:apiName}                                           |
      | spec.version           | ${CTX:apiVersion}                                        |
      | spec.context           | ${CTX:apiContext}/$version                               |
      | spec.upstream.main.url | http://testbench:3002                                    |
      | spec.operations        | [{"method":"POST","path":"/chat","policies":<policies>}] |
    Then the resource creation response should indicate successful deployment

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" until status 200 with body:
      """
      {"messages":[{"role":"user","content":"template://article?topic=Artificial%20intelligence"}]}
      """
    Then the JSON response field "json.messages[0].content" should be "<received>"

    # The long text itself, with no reference: the compressor shortens it in both orders.
    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"messages":[{"role":"user","content":"Artificial intelligence and machine learning have transformed the technology landscape significantly over the past decade. Deep learning models now power everything from natural language processing to computer vision applications. The advancement of transformer architectures has enabled breakthrough capabilities in text generation and understanding."}]}
      """
    Then the response status code should be 200
    And the JSON response field "json.messages[0].content" should be "Artificial intelligence machine transformed technology landscape decade. Deep models everything natural language processing computer applications. advancement transformer enabled breakthrough capabilities text generation understanding."

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" until status 404

    Examples:
      | case             | key              | policies                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                        | received                                                                                                                                                                                                                                                                                                                                                        |
      | template first   | template-first   | [{"name":"prompt-template","version":"v1","params":{"templates":[{"name":"article","template":"[[topic]] and machine learning have transformed the technology landscape significantly over the past decade. Deep learning models now power everything from natural language processing to computer vision applications. The advancement of transformer architectures has enabled breakthrough capabilities in text generation and understanding."}],"jsonPath":"$.messages[0].content"}},{"name":"prompt-compressor","version":"v0","params":{"jsonPath":"$.messages[0].content","rules":[{"upperTokenLimit":-1,"type":"ratio","value":0.5}]}}] | Artificial intelligence machine transformed technology landscape decade. Deep models everything natural language processing computer applications. advancement transformer enabled breakthrough capabilities text generation understanding.                                                                                                                     |
      | compressor first | compressor-first | [{"name":"prompt-compressor","version":"v0","params":{"jsonPath":"$.messages[0].content","rules":[{"upperTokenLimit":-1,"type":"ratio","value":0.5}]}},{"name":"prompt-template","version":"v1","params":{"templates":[{"name":"article","template":"[[topic]] and machine learning have transformed the technology landscape significantly over the past decade. Deep learning models now power everything from natural language processing to computer vision applications. The advancement of transformer architectures has enabled breakthrough capabilities in text generation and understanding."}],"jsonPath":"$.messages[0].content"}}] | Artificial intelligence and machine learning have transformed the technology landscape significantly over the past decade. Deep learning models now power everything from natural language processing to computer vision applications. The advancement of transformer architectures has enabled breakthrough capabilities in text generation and understanding. |
