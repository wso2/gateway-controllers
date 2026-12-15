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

# The provider is the testbench mock model. Its scripted path answers with the body a request names
# in "x_testbench_reply", so a scenario decides the token usage the model reports. The IETF
# RateLimit header lists the remaining tokens of every quota, so each counter can be read after
# every response.
@token-based-ratelimit-accounting
Feature: Token accounting against provider-reported usage
  As an API developer
  I want the gateway to count exactly the tokens the model reports for each response
  So that the prompt, completion and total quotas reflect real usage

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"
    And I generate a unique resource name from "tbrl-acct-template" and store it as "templateName"
    And I generate a unique value from "tbrl-acct-template" and store it as "templateDisplayName"
    And I generate a unique resource name from "tbrl-acct-provider" and store it as "providerName"
    And I generate a unique value from "tbrl-acct-provider" and store it as "providerDisplayName"
    And I generate a unique API version from "tbrl-acct" and store it as "providerVersion"
    And I generate a unique API context from "/tbrl-acct" and store it as "providerContext"
    When I create LLM provider template from "resources/templates/llm-provider-template.yaml" with values:
      | apiVersion            | ${CTX:gatewaySpecVersion}                                       |
      | name                  | ${CTX:templateName}                                             |
      | displayName           | ${CTX:templateDisplayName}                                      |
      | spec.promptTokens     | {"location":"payload","identifier":"$.usage.prompt_tokens"}     |
      | spec.completionTokens | {"location":"payload","identifier":"$.usage.completion_tokens"} |
      | spec.totalTokens      | {"location":"payload","identifier":"$.usage.total_tokens"}      |
      | spec.requestModel     | {"location":"payload","identifier":"$.model"}                   |
      | spec.responseModel    | {"location":"payload","identifier":"$.model"}                   |
    Then the response status code should be 201

  # TBR10: A small prompt and a small completion are counted exactly as the model reports them.
  Scenario: A small prompt and a small completion are counted as reported
    When I create LLM provider from "resources/templates/llm-provider.yaml" with values:
      | apiVersion         | ${CTX:gatewaySpecVersion}  |
      | name               | ${CTX:providerName}        |
      | displayName        | ${CTX:providerDisplayName} |
      | version            | ${CTX:providerVersion}     |
      | template           | ${CTX:templateName}        |
      | spec.context       | ${CTX:providerContext}     |
      | spec.upstream.url  | http://testbench:3008      |
      | accessControl.mode | allow_all                  |
      | spec.policies      | [{"name":"token-based-ratelimit","version":"v1","paths":[{"path":"/*","methods":["POST"],"params":{"promptTokenLimits":[{"count":1000,"duration":"1h"}],"completionTokenLimits":[{"count":1000,"duration":"1h"}],"totalTokenLimits":[{"count":1000,"duration":"1h"}]}}]}] |
    Then the response status code should be 201
    # A request that reports no usage waits for the configured rate limit without spending quota.
    And I send a "POST" request to "${CTX:providerContext}/scripted/chat" until header "X-RateLimit-Limit" is not "0" with body:
      """
      {"x_testbench_reply":{"body":{"usage":{"prompt_tokens":0,"completion_tokens":0,"total_tokens":0}}}}
      """

    When I send a "POST" request to "${CTX:providerContext}/scripted/chat" with body:
      """
      {"x_testbench_reply":{"body":{"model":"gpt-4o","usage":{"prompt_tokens":3,"completion_tokens":2,"total_tokens":5}}}}
      """
    Then the response status code should be 200
    And the response header "RateLimit" should match pattern "\x22prompt_tokens\x22;r=997;"
    And the response header "RateLimit" should match pattern "\x22completion_tokens\x22;r=998;"
    And the response header "RateLimit" should match pattern "\x22total_tokens\x22;r=995;"

    When I delete the LLM provider "${CTX:providerName}"
    Then the response should be successful

  # TBR11: A large prompt with a small completion moves the prompt and total counters by the
  # reported amounts.
  Scenario: A large prompt and a small completion are counted as reported
    When I create LLM provider from "resources/templates/llm-provider.yaml" with values:
      | apiVersion         | ${CTX:gatewaySpecVersion}  |
      | name               | ${CTX:providerName}        |
      | displayName        | ${CTX:providerDisplayName} |
      | version            | ${CTX:providerVersion}     |
      | template           | ${CTX:templateName}        |
      | spec.context       | ${CTX:providerContext}     |
      | spec.upstream.url  | http://testbench:3008      |
      | accessControl.mode | allow_all                  |
      | spec.policies      | [{"name":"token-based-ratelimit","version":"v1","paths":[{"path":"/*","methods":["POST"],"params":{"promptTokenLimits":[{"count":1000,"duration":"1h"}],"completionTokenLimits":[{"count":1000,"duration":"1h"}],"totalTokenLimits":[{"count":2000,"duration":"1h"}]}}]}] |
    Then the response status code should be 201
    # A request that reports no usage waits for the configured rate limit without spending quota.
    And I send a "POST" request to "${CTX:providerContext}/scripted/chat" until header "X-RateLimit-Limit" is not "0" with body:
      """
      {"x_testbench_reply":{"body":{"usage":{"prompt_tokens":0,"completion_tokens":0,"total_tokens":0}}}}
      """

    When I send a "POST" request to "${CTX:providerContext}/scripted/chat" with body:
      """
      {"x_testbench_reply":{"body":{"model":"gpt-4o","usage":{"prompt_tokens":850,"completion_tokens":12,"total_tokens":862}}}}
      """
    Then the response status code should be 200
    And the response header "RateLimit" should match pattern "\x22prompt_tokens\x22;r=150;"
    And the response header "RateLimit" should match pattern "\x22completion_tokens\x22;r=988;"
    And the response header "RateLimit" should match pattern "\x22total_tokens\x22;r=1138;"
    And the response header "X-RateLimit-Remaining" should be "150"

    When I delete the LLM provider "${CTX:providerName}"
    Then the response should be successful

  # TBR12: A small prompt with a large completion moves the completion and total counters by the
  # reported amounts.
  Scenario: A small prompt and a large completion are counted as reported
    When I create LLM provider from "resources/templates/llm-provider.yaml" with values:
      | apiVersion         | ${CTX:gatewaySpecVersion}  |
      | name               | ${CTX:providerName}        |
      | displayName        | ${CTX:providerDisplayName} |
      | version            | ${CTX:providerVersion}     |
      | template           | ${CTX:templateName}        |
      | spec.context       | ${CTX:providerContext}     |
      | spec.upstream.url  | http://testbench:3008      |
      | accessControl.mode | allow_all                  |
      | spec.policies      | [{"name":"token-based-ratelimit","version":"v1","paths":[{"path":"/*","methods":["POST"],"params":{"promptTokenLimits":[{"count":1000,"duration":"1h"}],"completionTokenLimits":[{"count":1000,"duration":"1h"}],"totalTokenLimits":[{"count":2000,"duration":"1h"}]}}]}] |
    Then the response status code should be 201
    # A request that reports no usage waits for the configured rate limit without spending quota.
    And I send a "POST" request to "${CTX:providerContext}/scripted/chat" until header "X-RateLimit-Limit" is not "0" with body:
      """
      {"x_testbench_reply":{"body":{"usage":{"prompt_tokens":0,"completion_tokens":0,"total_tokens":0}}}}
      """

    When I send a "POST" request to "${CTX:providerContext}/scripted/chat" with body:
      """
      {"x_testbench_reply":{"body":{"model":"gpt-4o","usage":{"prompt_tokens":12,"completion_tokens":850,"total_tokens":862}}}}
      """
    Then the response status code should be 200
    And the response header "RateLimit" should match pattern "\x22prompt_tokens\x22;r=988;"
    And the response header "RateLimit" should match pattern "\x22completion_tokens\x22;r=150;"
    And the response header "RateLimit" should match pattern "\x22total_tokens\x22;r=1138;"
    And the response header "X-RateLimit-Remaining" should be "150"

    When I delete the LLM provider "${CTX:providerName}"
    Then the response should be successful

  # TBR15: A full chat-completion response, with its nested token details, yields the prompt,
  # completion and total counts the model reports (19, 10 and 29 for the mock's chat completion).
  Scenario: Prompt, completion and total tokens are read from a full chat-completion response
    When I create LLM provider from "resources/templates/llm-provider.yaml" with values:
      | apiVersion         | ${CTX:gatewaySpecVersion}  |
      | name               | ${CTX:providerName}        |
      | displayName        | ${CTX:providerDisplayName} |
      | version            | ${CTX:providerVersion}     |
      | template           | ${CTX:templateName}        |
      | spec.context       | ${CTX:providerContext}     |
      | spec.upstream.url  | http://testbench:3008      |
      | accessControl.mode | allow_all                  |
      | spec.policies      | [{"name":"token-based-ratelimit","version":"v1","paths":[{"path":"/*","methods":["POST"],"params":{"promptTokenLimits":[{"count":1000,"duration":"1h"}],"completionTokenLimits":[{"count":1000,"duration":"1h"}],"totalTokenLimits":[{"count":1000,"duration":"1h"}]}}]}] |
    Then the response status code should be 201
    # A request that reports no usage waits for the configured rate limit without spending quota.
    And I send a "POST" request to "${CTX:providerContext}/scripted/chat" until header "X-RateLimit-Limit" is not "0" with body:
      """
      {"x_testbench_reply":{"body":{"usage":{"prompt_tokens":0,"completion_tokens":0,"total_tokens":0}}}}
      """

    When I send a "POST" request to "${CTX:providerContext}/openai/v1/chat/completions" with body:
      """
      {"model":"gpt-4.1","messages":[{"role":"user","content":"Hello"}]}
      """
    Then the response status code should be 200
    And the JSON response field "usage.total_tokens" should be 29
    And the response header "RateLimit" should match pattern "\x22prompt_tokens\x22;r=981;"
    And the response header "RateLimit" should match pattern "\x22completion_tokens\x22;r=990;"
    And the response header "RateLimit" should match pattern "\x22total_tokens\x22;r=971;"

    When I delete the LLM provider "${CTX:providerName}"
    Then the response should be successful

  # TBR16: A response that leaves out a usage field, or the whole usage object, is handled safely:
  # the fields it does report are counted exactly, a missing one is charged at most one token, and
  # no counter is reset or pushed past what was used.
  Scenario: A response that omits token-usage fields leaves every counter consistent
    When I create LLM provider from "resources/templates/llm-provider.yaml" with values:
      | apiVersion         | ${CTX:gatewaySpecVersion}  |
      | name               | ${CTX:providerName}        |
      | displayName        | ${CTX:providerDisplayName} |
      | version            | ${CTX:providerVersion}     |
      | template           | ${CTX:templateName}        |
      | spec.context       | ${CTX:providerContext}     |
      | spec.upstream.url  | http://testbench:3008      |
      | accessControl.mode | allow_all                  |
      | spec.policies      | [{"name":"token-based-ratelimit","version":"v1","paths":[{"path":"/*","methods":["POST"],"params":{"promptTokenLimits":[{"count":100,"duration":"1h"}],"completionTokenLimits":[{"count":100,"duration":"1h"}],"totalTokenLimits":[{"count":100,"duration":"1h"}]}}]}] |
    Then the response status code should be 201
    # A request that reports no usage waits for the configured rate limit without spending quota.
    And I send a "POST" request to "${CTX:providerContext}/scripted/chat" until header "X-RateLimit-Limit" is not "0" with body:
      """
      {"x_testbench_reply":{"body":{"usage":{"prompt_tokens":0,"completion_tokens":0,"total_tokens":0}}}}
      """

    # The completion count is missing.
    When I send a "POST" request to "${CTX:providerContext}/scripted/chat" with body:
      """
      {"x_testbench_reply":{"body":{"model":"gpt-4o","usage":{"prompt_tokens":4,"total_tokens":9}}}}
      """
    Then the response status code should be 200
    And the response header "RateLimit" should match pattern "\x22prompt_tokens\x22;r=96;"
    And the response header "RateLimit" should match pattern "\x22completion_tokens\x22;r=(100|99);"
    And the response header "RateLimit" should match pattern "\x22total_tokens\x22;r=91;"

    # No usage at all.
    When I send a "POST" request to "${CTX:providerContext}/scripted/chat" with body:
      """
      {"x_testbench_reply":{"body":{"model":"gpt-4o","choices":[{"message":{"role":"assistant","content":"no usage"}}]}}}
      """
    Then the response status code should be 200
    And the response header "RateLimit" should match pattern "\x22prompt_tokens\x22;r=(96|95);"
    And the response header "RateLimit" should match pattern "\x22completion_tokens\x22;r=(100|99|98);"
    And the response header "RateLimit" should match pattern "\x22total_tokens\x22;r=(91|90);"

    # A complete report afterwards is counted exactly on top of what was counted before.
    When I send a "POST" request to "${CTX:providerContext}/scripted/chat" with body:
      """
      {"x_testbench_reply":{"body":{"model":"gpt-4o","usage":{"prompt_tokens":10,"completion_tokens":10,"total_tokens":20}}}}
      """
    Then the response status code should be 200
    And the response header "RateLimit" should match pattern "\x22prompt_tokens\x22;r=(86|85);"
    And the response header "RateLimit" should match pattern "\x22completion_tokens\x22;r=(90|89|88);"
    And the response header "RateLimit" should match pattern "\x22total_tokens\x22;r=(71|70);"

    When I delete the LLM provider "${CTX:providerName}"
    Then the response should be successful

  # TBR17: Negative, non-numeric and null token counts cannot give quota back or stop the counting:
  # a negative count is not credited, a non-numeric one is charged at most one token, and the
  # limit is still enforced at the expected point.
  Scenario: Negative or non-numeric token counts neither credit quota nor stop enforcement
    When I create LLM provider from "resources/templates/llm-provider.yaml" with values:
      | apiVersion         | ${CTX:gatewaySpecVersion}  |
      | name               | ${CTX:providerName}        |
      | displayName        | ${CTX:providerDisplayName} |
      | version            | ${CTX:providerVersion}     |
      | template           | ${CTX:templateName}        |
      | spec.context       | ${CTX:providerContext}     |
      | spec.upstream.url  | http://testbench:3008      |
      | accessControl.mode | allow_all                  |
      | spec.policies      | [{"name":"token-based-ratelimit","version":"v1","paths":[{"path":"/*","methods":["POST"],"params":{"totalTokenLimits":[{"count":20,"duration":"1h"}]}}]}] |
    Then the response status code should be 201
    # A request that reports no usage waits for the configured rate limit without spending quota.
    And I send a "POST" request to "${CTX:providerContext}/scripted/chat" until header "X-RateLimit-Limit" is not "0" with body:
      """
      {"x_testbench_reply":{"body":{"usage":{"total_tokens":0}}}}
      """

    When I send a "POST" request to "${CTX:providerContext}/scripted/chat" with body:
      """
      {"x_testbench_reply":{"body":{"usage":{"total_tokens":5}}}}
      """
    Then the response status code should be 200
    And the response header "X-RateLimit-Remaining" should be "15"

    # A negative count gives nothing back.
    When I send a "POST" request to "${CTX:providerContext}/scripted/chat" with body:
      """
      {"x_testbench_reply":{"body":{"usage":{"total_tokens":-50}}}}
      """
    Then the response status code should be 200
    And the response header "X-RateLimit-Remaining" should be "15"

    When I send a "POST" request to "${CTX:providerContext}/scripted/chat" with body:
      """
      {"x_testbench_reply":{"body":{"usage":{"total_tokens":"many"}}}}
      """
    Then the response status code should be 200
    And the response header "X-RateLimit-Remaining" should match pattern "^(15|14)$"

    When I send a "POST" request to "${CTX:providerContext}/scripted/chat" with body:
      """
      {"x_testbench_reply":{"body":{"usage":{"total_tokens":null}}}}
      """
    Then the response status code should be 200
    And the response header "X-RateLimit-Remaining" should match pattern "^(15|14|13)$"

    # 15 tokens at most remain. Had the negative count been credited, 65 would remain and the
    # request after this one would still pass.
    When I send a "POST" request to "${CTX:providerContext}/scripted/chat" with body:
      """
      {"x_testbench_reply":{"body":{"usage":{"total_tokens":15}}}}
      """
    Then the response status code should be 200
    And the response header "X-RateLimit-Remaining" should be "0"
    When I send a "POST" request to "${CTX:providerContext}/scripted/chat" until status 429 with body:
      """
      {"x_testbench_reply":{"body":{"usage":{"total_tokens":0}}}}
      """
    Then the response header "X-RateLimit-Quota" should be "total_tokens"

    When I delete the LLM provider "${CTX:providerName}"
    Then the response should be successful
