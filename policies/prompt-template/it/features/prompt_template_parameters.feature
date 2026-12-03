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
Feature: Prompt template query parameters
  As an API developer
  I want the values in a template reference's query string to fill the template's placeholders
  So that clients can reuse one template with their own values

  # A reference looks like template://<name>?<key>=<value>&..., and each value fills the [[key]]
  # placeholder of the same name. The query string is decoded like a URL query, so a value that
  # holds a space or a special character must be URL-encoded.
  #
  # The backend is the testbench echo service (http://testbench:3002). Its "data" field holds the
  # body it received, exactly as text, and its "json" field holds the same body parsed. The
  # policy's jsonPath parameter is not set in this file, so the policy edits the body as text and
  # changes only the references.

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"

  # PT24, PT25, PT28, PT29, PT31: How the query string fills the placeholders. Encoded characters
  # (%20, %21, %3F) and a plus sign are decoded before substitution, so "+" becomes a space.
  # When a key is sent twice, its first value is used. Keys that no placeholder uses are ignored.
  # A placeholder used twice in a template is filled in both places.
  Scenario Outline: Fill placeholders from the query string (<case>)
    Given I generate a unique value from "pt-query-<key>" and store it as "apiName"
    And I generate a unique API version from "pt-query-<key>" and store it as "apiVersion"
    And I generate a unique API context from "/pt-query-<key>" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}                                                                                                                                     |
      | name                   | ${CTX:apiName}                                                                                                                                                |
      | spec.displayName       | ${CTX:apiName}                                                                                                                                                |
      | spec.version           | ${CTX:apiVersion}                                                                                                                                             |
      | spec.context           | ${CTX:apiContext}/$version                                                                                                                                    |
      | spec.upstream.main.url | http://testbench:3002                                                                                                                                         |
      | spec.operations        | [{"method":"POST","path":"/complete","policies":[{"name":"prompt-template","version":"v1","params":{"templates":[{"name":"ask","template":"<template>"}]}}]}] |
    Then the resource creation response should indicate successful deployment

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/complete" until status 200 with body:
      """
      {"prompt":"template://ask?<query>"}
      """
    Then the JSON response field "data" should be:
      """
      {"prompt":"<forwarded>"}
      """

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/complete" until status 404

    Examples:
      | case                     | key        | template                         | query                                      | forwarded                               |
      | percent-encoded value    | percent    | Analyze this: [[text]]           | text=Hello%20World%21%20How%20are%20you%3F | Analyze this: Hello World! How are you? |
      | plus sign in a value     | plus       | Analyze this: [[text]]           | text=Hello+World                           | Analyze this: Hello World               |
      | same key twice           | repeated   | Value [[x]].                     | x=1&x=2                                    | Value 1.                                |
      | keys without placeholder | extra      | Value [[x]].                     | x=1&extra=2&other=3                        | Value 1.                                |
      | placeholder used twice   | used-twice | Say [[x]], then say [[x]] again. | x=hi                                       | Say hi, then say hi again.              |

  # PT30: Placeholder names are case-sensitive. The template's placeholder is [[Text]]. The key
  # "Text" fills it; the key "text" does not, and with the default onUnresolvedPlaceholder (keep)
  # the placeholder reaches the backend unchanged.
  Scenario: Leave a placeholder unfilled when the key differs in case
    Given I generate a unique value from "pt-case" and store it as "apiName"
    And I generate a unique API version from "pt-case" and store it as "apiVersion"
    And I generate a unique API context from "/pt-case" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}                                                                                                                                            |
      | name                   | ${CTX:apiName}                                                                                                                                                       |
      | spec.displayName       | ${CTX:apiName}                                                                                                                                                       |
      | spec.version           | ${CTX:apiVersion}                                                                                                                                                    |
      | spec.context           | ${CTX:apiContext}/$version                                                                                                                                           |
      | spec.upstream.main.url | http://testbench:3002                                                                                                                                                |
      | spec.operations        | [{"method":"POST","path":"/complete","policies":[{"name":"prompt-template","version":"v1","params":{"templates":[{"name":"hello","template":"Hello [[Text]]."}]}}]}] |
    Then the resource creation response should indicate successful deployment

    # A key with the same case fills the placeholder.
    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/complete" until status 200 with body:
      """
      {"prompt":"template://hello?Text=Ann"}
      """
    Then the JSON response field "json.prompt" should be "Hello Ann."

    # The same key in lower case does not.
    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/complete" with body:
      """
      {"prompt":"template://hello?text=Ann"}
      """
    Then the response status code should be 200
    And the JSON response field "json.prompt" should be "Hello [[Text]]."

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/complete" until status 404

  # PT26, PT27: A reference ends at the first raw space or single quote, so only the part of the
  # value before it fills the placeholder. The rest of the value stays in the prompt after the
  # resolved text. The template does not end with its placeholder, so the leftover text shows up
  # after "now" rather than looking like part of the value.
  Scenario Outline: End a template reference at a raw space or single quote (<case>)
    Given I generate a unique value from "pt-ends-<key>" and store it as "apiName"
    And I generate a unique API version from "pt-ends-<key>" and store it as "apiVersion"
    And I generate a unique API context from "/pt-ends-<key>" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}                                                                                                                                        |
      | name                   | ${CTX:apiName}                                                                                                                                                   |
      | spec.displayName       | ${CTX:apiName}                                                                                                                                                   |
      | spec.version           | ${CTX:apiVersion}                                                                                                                                                |
      | spec.context           | ${CTX:apiContext}/$version                                                                                                                                       |
      | spec.upstream.main.url | http://testbench:3002                                                                                                                                            |
      | spec.operations        | [{"method":"POST","path":"/complete","policies":[{"name":"prompt-template","version":"v1","params":{"templates":[{"name":"say","template":"Say [[x]] now"}]}}]}] |
    Then the resource creation response should indicate successful deployment

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/complete" until status 200 with body:
      """
      {"prompt":"template://say?x=<value>"}
      """
    Then the JSON response field "data" should be:
      """
      {"prompt":"<forwarded>"}
      """

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/complete" until status 404

    Examples:
      | case         | key          | value       | forwarded           |
      | space        | space        | Hello world | Say Hello now world |
      | single quote | single-quote | it's        | Say it now's        |

  # PT23: The template text holds double quotes, a backslash and a line break. In the table, every
  # backslash of the JSON is written twice, because a table cell reads "\\" as one backslash and
  # "\n" as a line break. The policy JSON-escapes the resolved text before it puts it in the body,
  # so the backend gets valid JSON: "data" shows the escaped text, and "json.prompt" shows it
  # parses back to the template's own text.
  Scenario: Escape quotes, backslashes and line breaks of a resolved template
    Given I generate a unique value from "pt-escape" and store it as "apiName"
    And I generate a unique API version from "pt-escape" and store it as "apiVersion"
    And I generate a unique API context from "/pt-escape" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}                                                                                                                                                                             |
      | name                   | ${CTX:apiName}                                                                                                                                                                                        |
      | spec.displayName       | ${CTX:apiName}                                                                                                                                                                                        |
      | spec.version           | ${CTX:apiVersion}                                                                                                                                                                                     |
      | spec.context           | ${CTX:apiContext}/$version                                                                                                                                                                            |
      | spec.upstream.main.url | http://testbench:3002                                                                                                                                                                                 |
      | spec.operations        | [{"method":"POST","path":"/complete","policies":[{"name":"prompt-template","version":"v1","params":{"templates":[{"name":"quote","template":"He said \\"hi\\" to C:\\\\temp\\nLine two: [[x]]"}]}}]}] |
    Then the resource creation response should indicate successful deployment

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/complete" until status 200 with body:
      """
      {"prompt":"template://quote?x=done"}
      """
    Then the JSON response field "data" should be:
      """
      {"prompt":"He said \"hi\" to C:\\temp\nLine two: done"}
      """
    And the JSON response field "json.prompt" should be:
      """
      He said "hi" to C:\temp
      Line two: done
      """

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/complete" until status 404
