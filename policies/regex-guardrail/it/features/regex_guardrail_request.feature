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
Feature: Regex guardrail request checks
  As an API developer
  I want prompts checked against a regular expression before they reach the upstream
  So that only content that follows my rules is sent on

  # The upstream is the testbench backend (http://testbench:3000), which replies with the request
  # it received as JSON: "method", "path" and "body" (the body as one string). A reply that has a
  # "method" field therefore came from the backend, and one without it came from the policy.
  # Each API also gets a GET /health route without the policy, polled until the API is deployed.
  #
  # Every scenario sends a chat body and keeps the default jsonPath, $.messages[-1].content, so
  # only the last message is checked. Without invert the text must match the pattern; with
  # invert: true it must not. A refused request gets 422 and a JSON body whose "type" is
  # REGEX_GUARDRAIL; a pattern violation has the actionReason "Violation of regular expression
  # detected.", which tells it apart from a body the policy could not read.
  #
  # Examples table cells are unescaped twice: Gherkin turns \\ into \ and \| into |, and the
  # JSON in the step then reads \\ as one backslash. So \\\\w in a regex cell is the pattern \w,
  # and \\n in a text cell is a line break inside the prompt.

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"

  # RG01: The last message must match ^ORDER-[0-9]{4}$. A matching prompt reaches the backend
  # exactly as it was sent. A prompt that does not match is refused with 422 and the guardrail's
  # error body, compared with the recorded error response file; the reply has no "method" field,
  # so the backend never answered it.
  Scenario: A prompt that matches the pattern is passed on and one that does not is refused
    Given I generate a unique value from "rg-allow" and store it as "apiName"
    And I generate a unique API version from "rg-allow" and store it as "apiVersion"
    And I generate a unique API context from "/rg-allow" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}                                                                                                                                                     |
      | name                   | ${CTX:apiName}                                                                                                                                                                |
      | spec.displayName       | ${CTX:apiName}                                                                                                                                                                |
      | spec.version           | ${CTX:apiVersion}                                                                                                                                                             |
      | spec.context           | ${CTX:apiContext}/$version                                                                                                                                                    |
      | spec.upstream.main.url | http://testbench:3000                                                                                                                                                         |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"POST","path":"/chat","policies":[{"name":"regex-guardrail","version":"v1","params":{"request":{"regex":"^ORDER-[0-9]{4}$"}}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"messages":[{"role":"system","content":"You track orders."},{"role":"user","content":"ORDER-1234"}]}
      """
    Then the response status code should be 200
    And the JSON response field "method" should be "POST"
    And the JSON response field "body" should be:
      """
      {"messages":[{"role":"system","content":"You track orders."},{"role":"user","content":"ORDER-1234"}]}
      """

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"messages":[{"role":"system","content":"You track orders."},{"role":"user","content":"Where is my order?"}]}
      """
    Then the response status code should be 422
    And the response header "Content-Type" should be "application/json"
    And the JSON response field "type" should be "REGEX_GUARDRAIL"
    And the JSON response field "message.action" should be "GUARDRAIL_INTERVENED"
    And the JSON response field "message.direction" should be "REQUEST"
    And the JSON response field "message.interveningGuardrail" should be "regex-guardrail"
    And the JSON response field "message.actionReason" should be "Violation of regular expression detected."
    And the JSON response field "message.assessments" should not exist
    And the JSON response field "method" should not exist
    And the response should match the expected error response "regex-guardrail-request-mismatch"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  # RG02, RG03, RG04, plus common real-world patterns: each example sends, on its own API, one
  # prompt the pattern allows and one it refuses. The allowed prompt reaches the backend, which
  # shows the API works; the refused one gets the guardrail's 422 for a pattern violation, which
  # shows the pattern itself made the decision.
  Scenario Outline: A pattern allows some prompts and refuses others (<case>)
    Given I generate a unique value from "rg-pattern-<key>" and store it as "apiName"
    And I generate a unique API version from "rg-pattern-<key>" and store it as "apiVersion"
    And I generate a unique API context from "/rg-pattern-<key>" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}                                                                                                                                                              |
      | name                   | ${CTX:apiName}                                                                                                                                                                         |
      | spec.displayName       | ${CTX:apiName}                                                                                                                                                                         |
      | spec.version           | ${CTX:apiVersion}                                                                                                                                                                      |
      | spec.context           | ${CTX:apiContext}/$version                                                                                                                                                             |
      | spec.upstream.main.url | http://testbench:3000                                                                                                                                                                  |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"POST","path":"/chat","policies":[{"name":"regex-guardrail","version":"v1","params":{"request":{"regex":"<regex>","invert":<invert>}}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"messages":[{"role":"user","content":"<allowed>"}]}
      """
    Then the response status code should be 200
    And the JSON response field "method" should be "POST"

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"messages":[{"role":"user","content":"<refused>"}]}
      """
    Then the response status code should be 422
    And the JSON response field "type" should be "REGEX_GUARDRAIL"
    And the JSON response field "message.direction" should be "REQUEST"
    And the JSON response field "message.actionReason" should be "Violation of regular expression detected."

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

    # RG02, plus common real-world formats. With invert: true the pattern is a blocklist:
    # (?i)password refuses the word in any letter case, and the social security and card number
    # patterns refuse prompts that contain one. Without invert the prompt must have the pattern's
    # shape: an email address, an international phone number, or one of a fixed list of words.
    Examples: blocklists and common formats
      | case                   | key      | regex                                                                 | invert | allowed                              | refused                              |
      | banned word, any case  | password | (?i)password                                                          | true   | Please reset my account.             | My PASSWORD is hunter2.              |
      | social security number | ssn      | \\\\b\\\\d{3}-\\\\d{2}-\\\\d{4}\\\\b                                  | true   | This is safe content.                | My SSN is 123-45-6789, keep it safe. |
      | card number            | card     | \\\\b\\\\d{4}[\\\\s-]?\\\\d{4}[\\\\s-]?\\\\d{4}[\\\\s-]?\\\\d{4}\\\\b | true   | Please process my order for 100 USD. | Card number: 4532-1234-5678-9012     |
      | email address          | email    | ^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\\\\.[a-zA-Z]{2,}$                   | false  | user@example.com                     | not-an-email                         |
      | international phone    | phone    | ^\\\\+?[1-9]\\\\d{1,14}$                                              | false  | +14155552671                         | not-a-phone                          |
      | one of a list of words | list     | ^(approved\|pending\|rejected)$                                       | false  | pending                              | unknown                              |

    # RG03: An unanchored pattern matches anywhere in the text, so "secret" is found inside a
    # sentence; ^...$ must match the whole text. Matching is case-sensitive unless the pattern
    # starts with (?i).
    Examples: anchors and letter case
      | case                             | key            | regex       | invert | allowed         | refused         |
      | unanchored, found in the text    | unanchored     | secret      | false  | the secret plan | the plan        |
      | anchored, must be the whole text | anchored       | ^secret$    | false  | secret          | the secret plan |
      | case-sensitive by default        | case-sensitive | secret      | false  | the secret plan | the SECRET plan |
      | case-sensitive, anchored         | case-anchored  | ^UPPERCASE$ | false  | UPPERCASE       | uppercase       |
      | (?i) ignores letter case         | ci             | (?i)secret  | false  | the SECRET plan | the plan        |
      | (?i), anchored                   | ci-anchored    | (?i)^hello$ | false  | HeLLo           | HeLLo there     |

    # RG04: Patterns follow Go's RE2 syntax. "." does not match a line break unless (?s) is set,
    # and ^ and $ match only at the start and end of the whole text unless (?m) is set. \w matches
    # only ASCII letters, digits and "_", so "café" fails ^\w+$; \p{L} matches a letter in any
    # script (accents, Chinese, Arabic, Cyrillic) and \p{N} a digit. The last example uses invert:
    # true, so text made only of ASCII letters and digits is refused and text with an emoji passes.
    Examples: multi-line and non-ASCII text
      | case                               | key           | regex                      | invert | allowed           | refused             |
      | dot stops at a line break          | dot           | ^first.second$             | false  | first-second      | first\\nsecond      |
      | (?s) lets dot cross a line break   | dot-s         | (?s)^first.second$         | false  | first\\nsecond    | first\\nthird       |
      | ^ only at the start of the text    | caret         | ^second                    | false  | second line       | first\\nsecond      |
      | (?m) lets ^ and $ match per line   | caret-m       | (?m)^second$               | false  | first\\nsecond    | first\\nsecond line |
      | \\w is ASCII only                  | word-ascii    | ^\\\\w+$                   | false  | cafe              | café                |
      | \\p{L} matches accented letters    | letter-accent | ^[\\\\p{L}\\\\s]+$         | false  | café résumé naïve | café 123            |
      | \\p{L} matches Chinese             | letter-cjk    | ^[\\\\p{L}\\\\s]+$         | false  | 你好 世界         | 你好 123            |
      | \\p{L} matches Arabic              | letter-arabic | ^[\\\\p{L}\\\\s]+$         | false  | مرحبا بالعالم     | مرحبا 123           |
      | \\p{L} matches Cyrillic            | letter-cyr    | ^[\\\\p{L}\\\\s]+$         | false  | Привет мир        | Привет 123          |
      | letters and digits, but no symbols | letter-number | ^[\\\\p{L}\\\\p{N}\\\\s]+$ | false  | Hello 世界 123    | Hello@World!        |
      | inverted, emoji passes             | emoji         | ^[a-zA-Z0-9\\\\s]+$        | true   | Hello 😀 🌍       | Hello World 123     |

  # RG06: ^(a+)+$ makes a backtracking regex engine try an exponential number of ways to match a
  # long run of "a" that ends with "!". Go's RE2 engine runs in linear time, so a prompt of about
  # 1 MB (1023 KiB of "a", then "!") is refused within 5 seconds. The same run of "a" without the
  # "!" matches and passes, which shows a prompt of this size reaches the check and the backend.
  Scenario: A pattern that backtracks badly in other engines is checked in linear time
    Given I generate a unique value from "rg-redos" and store it as "apiName"
    And I generate a unique API version from "rg-redos" and store it as "apiVersion"
    And I generate a unique API context from "/rg-redos" and store it as "apiContext"
    And I generate a value of 1023 KiB of "a" and store it as "longRun"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}                                                                                                                                            |
      | name                   | ${CTX:apiName}                                                                                                                                                       |
      | spec.displayName       | ${CTX:apiName}                                                                                                                                                       |
      | spec.version           | ${CTX:apiVersion}                                                                                                                                                    |
      | spec.context           | ${CTX:apiContext}/$version                                                                                                                                           |
      | spec.upstream.main.url | http://testbench:3000                                                                                                                                                |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"POST","path":"/chat","policies":[{"name":"regex-guardrail","version":"v1","params":{"request":{"regex":"^(a+)+$"}}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"messages":[{"role":"user","content":"${CTX:longRun}"}]}
      """
    Then the response status code should be 200
    And the JSON response field "method" should be "POST"

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"messages":[{"role":"user","content":"${CTX:longRun}!"}]}
      """
    Then the response status code should be 422
    And the JSON response field "type" should be "REGEX_GUARDRAIL"
    And the JSON response field "message.actionReason" should be "Violation of regular expression detected."
    And the gateway should have responded within "5" seconds

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404
