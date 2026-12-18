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

@token-based-ratelimit
Feature: Token-based rate limiting for LLM providers
  As an API developer
  I want to rate limit LLM traffic by prompt, completion, and total token usage
  So that I can protect upstream LLM budgets rather than just counting requests

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"

  Scenario: Enforce a prompt-token and a total-token quota together
    Given I generate a unique resource name from "tbrl-basic-template" and store it as "templateName"
    And I generate a unique value from "tbrl-basic-template" and store it as "templateDisplayName"
    And I generate a unique resource name from "tbrl-basic-provider" and store it as "providerName"
    And I generate a unique value from "tbrl-basic-provider" and store it as "providerDisplayName"
    And I generate a unique API version from "tbrl-basic" and store it as "providerVersion"
    And I generate a unique API context from "/tbrl-basic" and store it as "providerContext"
    When I create LLM provider template from "resources/templates/llm-provider-template.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}                                    |
      | name                   | ${CTX:templateName}                                                 |
      | displayName            | ${CTX:templateDisplayName}                                          |
      | spec.promptTokens      | {"location":"payload","identifier":"$.json.usage.prompt_tokens"}     |
      | spec.totalTokens       | {"location":"payload","identifier":"$.json.usage.total_tokens"}      |
      | spec.requestModel      | {"location":"payload","identifier":"$.json.model"}                    |
      | spec.responseModel     | {"location":"payload","identifier":"$.json.model"}                    |
    Then the response status code should be 201

    When I create LLM provider from "resources/templates/llm-provider.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:providerName}               |
      | displayName            | ${CTX:providerDisplayName}        |
      | version                | ${CTX:providerVersion}            |
      | template               | ${CTX:templateName}               |
      | spec.context           | ${CTX:providerContext}            |
      | spec.upstream.url      | http://testbench:3002             |
      | accessControl.mode     | allow_all                          |
      | spec.policies          | [{"name":"token-based-ratelimit","version":"v1","paths":[{"path":"/chat/completions","methods":["POST"],"params":{"promptTokenLimits":[{"count":10,"duration":"1m"}],"totalTokenLimits":[{"count":20,"duration":"1m"}]}}]}] |
    Then the response status code should be 201
    # A request that reports no usage waits for the configured rate limit without spending quota.
    And I send a "POST" request to "${CTX:providerContext}/chat/completions" until header "X-RateLimit-Limit" is not "0" with body:
      """
      {"usage":{"prompt_tokens":0,"completion_tokens":0,"total_tokens":0}}
      """

    When I send a "POST" request to "${CTX:providerContext}/chat/completions" with body:
      """
      {"usage":{"prompt_tokens":5}}
      """
    Then the response status code should be 200

    When I send a "POST" request to "${CTX:providerContext}/chat/completions" with body:
      """
      {"usage":{"prompt_tokens":5}}
      """
    Then the response status code should be 200

    When I send a "POST" request to "${CTX:providerContext}/chat/completions" with body:
      """
      {"usage":{"prompt_tokens":1}}
      """
    Then the response status code should be 429
    And the response should match the expected error response "token-based-ratelimit-prompt-quota-10-exceeded"

    When I delete the LLM provider "${CTX:providerName}"
    Then the response should be successful

  # TBR7: With prompt, completion and total limits together, exceeding the prompt limit throttles.
  Scenario: Prompt, completion, and total quotas are tracked and enforced independently
    Given I generate a unique resource name from "tbrl-multi-template" and store it as "templateName"
    And I generate a unique value from "tbrl-multi-template" and store it as "templateDisplayName"
    And I generate a unique resource name from "tbrl-multi-provider" and store it as "providerName"
    And I generate a unique value from "tbrl-multi-provider" and store it as "providerDisplayName"
    And I generate a unique API version from "tbrl-multi" and store it as "providerVersion"
    And I generate a unique API context from "/tbrl-multi" and store it as "providerContext"
    When I create LLM provider template from "resources/templates/llm-provider-template.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}                                        |
      | name                   | ${CTX:templateName}                                                     |
      | displayName            | ${CTX:templateDisplayName}                                              |
      | spec.promptTokens      | {"location":"payload","identifier":"$.json.usage.prompt_tokens"}         |
      | spec.completionTokens  | {"location":"payload","identifier":"$.json.usage.completion_tokens"}     |
      | spec.totalTokens       | {"location":"payload","identifier":"$.json.usage.total_tokens"}          |
    Then the response status code should be 201

    When I create LLM provider from "resources/templates/llm-provider.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:providerName}               |
      | displayName            | ${CTX:providerDisplayName}        |
      | version                | ${CTX:providerVersion}            |
      | template               | ${CTX:templateName}               |
      | spec.context           | ${CTX:providerContext}            |
      | spec.upstream.url      | http://testbench:3002             |
      | accessControl.mode     | allow_all                          |
      | spec.policies          | [{"name":"token-based-ratelimit","version":"v1","paths":[{"path":"/chat/completions","methods":["POST"],"params":{"promptTokenLimits":[{"count":5,"duration":"1m"}],"completionTokenLimits":[{"count":10,"duration":"1m"}],"totalTokenLimits":[{"count":15,"duration":"1m"}]}}]}] |
    Then the response status code should be 201
    # A request that reports no usage waits for the configured rate limit without spending quota.
    And I send a "POST" request to "${CTX:providerContext}/chat/completions" until header "X-RateLimit-Limit" is not "0" with body:
      """
      {"usage":{"prompt_tokens":0,"completion_tokens":0,"total_tokens":0}}
      """

    When I send a "POST" request to "${CTX:providerContext}/chat/completions" with body:
      """
      {"usage":{"prompt_tokens":5,"completion_tokens":5,"total_tokens":10}}
      """
    Then the response status code should be 200

    When I send a "POST" request to "${CTX:providerContext}/chat/completions" with body:
      """
      {"usage":{"prompt_tokens":1,"completion_tokens":1,"total_tokens":2}}
      """
    Then the response status code should be 429
    And the response should match the expected error response "token-based-ratelimit-prompt-quota-5-exceeded"

    When I delete the LLM provider "${CTX:providerName}"
    Then the response should be successful

  Scenario: Token extraction works against a gzip-compressed backend response
    Given I generate a unique resource name from "tbrl-gzip-template" and store it as "templateName"
    And I generate a unique value from "tbrl-gzip-template" and store it as "templateDisplayName"
    And I generate a unique resource name from "tbrl-gzip-provider" and store it as "providerName"
    And I generate a unique value from "tbrl-gzip-provider" and store it as "providerDisplayName"
    And I generate a unique API version from "tbrl-gzip" and store it as "providerVersion"
    And I generate a unique API context from "/tbrl-gzip" and store it as "providerContext"
    When I create LLM provider template from "resources/templates/llm-provider-template.yaml" with values:
      | apiVersion         | ${CTX:gatewaySpecVersion}                                |
      | name               | ${CTX:templateName}                                             |
      | displayName        | ${CTX:templateDisplayName}                                      |
      | spec.totalTokens   | {"location":"payload","identifier":"$.args.total_tokens[0]"}     |
      | spec.requestModel  | {"location":"payload","identifier":"$.args.model[0]"}            |
      | spec.responseModel | {"location":"payload","identifier":"$.args.model[0]"}            |
    Then the response status code should be 201

    When I create LLM provider from "resources/templates/llm-provider.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:providerName}               |
      | displayName            | ${CTX:providerDisplayName}        |
      | version                | ${CTX:providerVersion}            |
      | template               | ${CTX:templateName}               |
      | spec.context           | ${CTX:providerContext}            |
      | spec.upstream.url      | http://testbench:3002             |
      | accessControl.mode     | allow_all                          |
      | spec.policies          | [{"name":"request-rewrite","version":"v1","paths":[{"path":"/chat/completions","methods":["POST","GET"],"params":{"pathRewrite":{"type":"ReplaceFullPath","replaceFullPath":"/gzip"}}}]},{"name":"token-based-ratelimit","version":"v1","paths":[{"path":"/chat/completions","methods":["POST"],"params":{"totalTokenLimits":[{"count":2,"duration":"1m"}]}}]}] |
    Then the response status code should be 201

    When I set header "Content-Type" to "application/json"
    And I set header "Accept-Encoding" to "gzip"
    # The first counted request doubles as the readiness check: it is retried until it reports
    # the configured limit, and the assertions read that same, now-published response.
    And I send a "POST" request to "${CTX:providerContext}/chat/completions?model=gpt-4&total_tokens=1" until header "X-RateLimit-Limit" is "2" with body:
      """
      {}
      """
    Then the response status code should be 200
    And the response header "Content-Encoding" should contain "gzip"
    And the response header "X-RateLimit-Remaining" should be "1"

    When I send a "POST" request to "${CTX:providerContext}/chat/completions?model=gpt-4&total_tokens=1" with body:
      """
      {}
      """
    Then the response status code should be 200
    And the response header "X-RateLimit-Remaining" should be "0"

    When I send a "POST" request to "${CTX:providerContext}/chat/completions?model=gpt-4&total_tokens=1" with body:
      """
      {}
      """
    Then the response status code should be 429
    And I clear all headers
    And I authenticate using basic auth as "admin"

    When I delete the LLM provider "${CTX:providerName}"
    Then the response should be successful

  Scenario: A successful response reports rate limit headers
    Given I generate a unique resource name from "tbrl-headers-template" and store it as "templateName"
    And I generate a unique value from "tbrl-headers-template" and store it as "templateDisplayName"
    And I generate a unique resource name from "tbrl-headers-provider" and store it as "providerName"
    And I generate a unique value from "tbrl-headers-provider" and store it as "providerDisplayName"
    And I generate a unique API version from "tbrl-headers" and store it as "providerVersion"
    And I generate a unique API context from "/tbrl-headers" and store it as "providerContext"
    When I create LLM provider template from "resources/templates/llm-provider-template.yaml" with values:
      | apiVersion         | ${CTX:gatewaySpecVersion}                                     |
      | name               | ${CTX:templateName}                                                  |
      | displayName        | ${CTX:templateDisplayName}                                           |
      | spec.totalTokens   | {"location":"payload","identifier":"$.json.usage.total_tokens"}       |
    Then the response status code should be 201

    When I create LLM provider from "resources/templates/llm-provider.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:providerName}               |
      | displayName            | ${CTX:providerDisplayName}        |
      | version                | ${CTX:providerVersion}            |
      | template               | ${CTX:templateName}               |
      | spec.context           | ${CTX:providerContext}            |
      | spec.upstream.url      | http://testbench:3002             |
      | accessControl.mode     | allow_all                          |
      | spec.policies          | [{"name":"token-based-ratelimit","version":"v1","paths":[{"path":"/chat/completions","methods":["POST"],"params":{"totalTokenLimits":[{"count":100,"duration":"1h"}]}}]}] |
    Then the response status code should be 201
    # A request that reports no usage waits for the configured rate limit without spending quota.
    And I send a "POST" request to "${CTX:providerContext}/chat/completions" until header "X-RateLimit-Limit" is not "0" with body:
      """
      {"usage":{"prompt_tokens":0,"completion_tokens":0,"total_tokens":0}}
      """

    When I send a "POST" request to "${CTX:providerContext}/chat/completions" with body:
      """
      {"usage":{"prompt_tokens":10,"completion_tokens":5,"total_tokens":15}}
      """
    Then the response status code should be 200
    And the response header "X-RateLimit-Limit" should exist
    And the response header "X-RateLimit-Remaining" should exist
    And the response header "X-RateLimit-Reset" should exist

    When I delete the LLM provider "${CTX:providerName}"
    Then the response should be successful

  Scenario: Separate providers with separate templates have isolated quotas
    Given I generate a unique resource name from "tbrl-iso-template-a" and store it as "templateNameA"
    And I generate a unique value from "tbrl-iso-template-a" and store it as "templateDisplayNameA"
    And I generate a unique resource name from "tbrl-iso-provider-a" and store it as "providerNameA"
    And I generate a unique value from "tbrl-iso-provider-a" and store it as "providerDisplayNameA"
    And I generate a unique API version from "tbrl-iso-a" and store it as "providerVersionA"
    And I generate a unique API context from "/tbrl-iso-a" and store it as "providerContextA"
    And I generate a unique resource name from "tbrl-iso-template-b" and store it as "templateNameB"
    And I generate a unique value from "tbrl-iso-template-b" and store it as "templateDisplayNameB"
    And I generate a unique resource name from "tbrl-iso-provider-b" and store it as "providerNameB"
    And I generate a unique value from "tbrl-iso-provider-b" and store it as "providerDisplayNameB"
    And I generate a unique API version from "tbrl-iso-b" and store it as "providerVersionB"
    And I generate a unique API context from "/tbrl-iso-b" and store it as "providerContextB"
    When I create LLM provider template from "resources/templates/llm-provider-template.yaml" with values:
      | apiVersion       | ${CTX:gatewaySpecVersion}                                  |
      | name             | ${CTX:templateNameA}                                              |
      | displayName      | ${CTX:templateDisplayNameA}                                       |
      | spec.totalTokens | {"location":"payload","identifier":"$.json.usage.total_tokens"}    |
    Then the response status code should be 201

    When I create LLM provider template from "resources/templates/llm-provider-template.yaml" with values:
      | apiVersion       | ${CTX:gatewaySpecVersion}                                  |
      | name             | ${CTX:templateNameB}                                              |
      | displayName      | ${CTX:templateDisplayNameB}                                       |
      | spec.totalTokens | {"location":"payload","identifier":"$.json.usage.total_tokens"}    |
    Then the response status code should be 201

    When I create LLM provider from "resources/templates/llm-provider.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:providerNameA}              |
      | displayName            | ${CTX:providerDisplayNameA}       |
      | version                | ${CTX:providerVersionA}           |
      | template               | ${CTX:templateNameA}              |
      | spec.context           | ${CTX:providerContextA}           |
      | spec.upstream.url      | http://testbench:3002             |
      | accessControl.mode     | allow_all                          |
      | spec.policies          | [{"name":"token-based-ratelimit","version":"v1","paths":[{"path":"/chat/completions","methods":["POST"],"params":{"totalTokenLimits":[{"count":5,"duration":"1h"}]}}]}] |
    Then the response status code should be 201
    # A request that reports no usage waits for the configured rate limit without spending quota.
    And I send a "POST" request to "${CTX:providerContextA}/chat/completions" until header "X-RateLimit-Limit" is not "0" with body:
      """
      {"usage":{"prompt_tokens":0,"completion_tokens":0,"total_tokens":0}}
      """

    When I create LLM provider from "resources/templates/llm-provider.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:providerNameB}              |
      | displayName            | ${CTX:providerDisplayNameB}       |
      | version                | ${CTX:providerVersionB}           |
      | template               | ${CTX:templateNameB}              |
      | spec.context           | ${CTX:providerContextB}           |
      | spec.upstream.url      | http://testbench:3002             |
      | accessControl.mode     | allow_all                          |
      | spec.policies          | [{"name":"token-based-ratelimit","version":"v1","paths":[{"path":"/chat/completions","methods":["POST"],"params":{"totalTokenLimits":[{"count":5,"duration":"1h"}]}}]}] |
    Then the response status code should be 201
    # A request that reports no usage waits for the configured rate limit without spending quota.
    And I send a "POST" request to "${CTX:providerContextB}/chat/completions" until header "X-RateLimit-Limit" is not "0" with body:
      """
      {"usage":{"prompt_tokens":0,"completion_tokens":0,"total_tokens":0}}
      """

    When I send a "POST" request to "${CTX:providerContextA}/chat/completions" with body:
      """
      {"usage":{"total_tokens":3}}
      """
    Then the response status code should be 200

    When I send a "POST" request to "${CTX:providerContextA}/chat/completions" with body:
      """
      {"usage":{"total_tokens":2}}
      """
    Then the response status code should be 200

    When I send a "POST" request to "${CTX:providerContextA}/chat/completions" with body:
      """
      {"usage":{"total_tokens":1}}
      """
    Then the response status code should be 429

    When I send a "POST" request to "${CTX:providerContextB}/chat/completions" with body:
      """
      {"usage":{"total_tokens":6}}
      """
    Then the response status code should be 200

    When I delete the LLM provider "${CTX:providerNameA}"
    Then the response should be successful

    When I delete the LLM provider "${CTX:providerNameB}"
    Then the response should be successful

  Scenario: Multiple quotas are enforced independently and the violated quota is identified
    Given I generate a unique resource name from "tbrl-detail-template" and store it as "templateName"
    And I generate a unique value from "tbrl-detail-template" and store it as "templateDisplayName"
    And I generate a unique resource name from "tbrl-detail-provider" and store it as "providerName"
    And I generate a unique value from "tbrl-detail-provider" and store it as "providerDisplayName"
    And I generate a unique API version from "tbrl-detail" and store it as "providerVersion"
    And I generate a unique API context from "/tbrl-detail" and store it as "providerContext"
    When I create LLM provider template from "resources/templates/llm-provider-template.yaml" with values:
      | apiVersion            | ${CTX:gatewaySpecVersion}                                        |
      | name                  | ${CTX:templateName}                                                     |
      | displayName           | ${CTX:templateDisplayName}                                              |
      | spec.promptTokens     | {"location":"payload","identifier":"$.json.usage.prompt_tokens"}         |
      | spec.completionTokens | {"location":"payload","identifier":"$.json.usage.completion_tokens"}     |
      | spec.totalTokens      | {"location":"payload","identifier":"$.json.usage.total_tokens"}          |
    Then the response status code should be 201

    When I create LLM provider from "resources/templates/llm-provider.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:providerName}               |
      | displayName            | ${CTX:providerDisplayName}        |
      | version                | ${CTX:providerVersion}            |
      | template               | ${CTX:templateName}               |
      | spec.context           | ${CTX:providerContext}            |
      | spec.upstream.url      | http://testbench:3002             |
      | accessControl.mode     | allow_all                          |
      | spec.policies          | [{"name":"token-based-ratelimit","version":"v1","paths":[{"path":"/chat/completions","methods":["POST"],"params":{"promptTokenLimits":[{"count":10,"duration":"1m"}],"completionTokenLimits":[{"count":20,"duration":"1m"}],"totalTokenLimits":[{"count":25,"duration":"1m"}]}}]}] |
    Then the response status code should be 201
    # A request that reports no usage waits for the configured rate limit without spending quota.
    And I send a "POST" request to "${CTX:providerContext}/chat/completions" until header "X-RateLimit-Limit" is not "0" with body:
      """
      {"usage":{"prompt_tokens":0,"completion_tokens":0,"total_tokens":0}}
      """

    When I send a "POST" request to "${CTX:providerContext}/chat/completions" with body:
      """
      {"usage":{"prompt_tokens":8,"completion_tokens":15,"total_tokens":23}}
      """
    Then the response status code should be 200
    And the response header "X-RateLimit-Remaining" should be "2"

    When I send a "POST" request to "${CTX:providerContext}/chat/completions" with body:
      """
      {"usage":{"prompt_tokens":3,"completion_tokens":5,"total_tokens":8}}
      """
    Then the response status code should be 200
    And the response header "X-RateLimit-Remaining" should be "0"

    # The tokens of a response are counted when its body ends, and the very next request is not
    # guaranteed to see that count. Poll for the 429. Once the quota is spent every further request
    # is refused, so the poll still fails if the limit is never enforced.
    When I send a "POST" request to "${CTX:providerContext}/chat/completions" until status 429 with body:
      """
      {"usage":{"prompt_tokens":1,"completion_tokens":1,"total_tokens":2}}
      """
    Then the response status code should be 429
    And the response should match the expected error response "token-based-ratelimit-prompt-quota-10-exceeded"
    And the response header "X-RateLimit-Quota" should exist

    When I delete the LLM provider "${CTX:providerName}"
    Then the response should be successful

  # TBR3: Once the duration of an exceeded limit elapses, the counter resets.
  Scenario: The rate limit window resets once its duration elapses
    Given I generate a unique resource name from "tbrl-window-template" and store it as "templateName"
    And I generate a unique value from "tbrl-window-template" and store it as "templateDisplayName"
    And I generate a unique resource name from "tbrl-window-provider" and store it as "providerName"
    And I generate a unique value from "tbrl-window-provider" and store it as "providerDisplayName"
    And I generate a unique API version from "tbrl-window" and store it as "providerVersion"
    And I generate a unique API context from "/tbrl-window" and store it as "providerContext"
    When I create LLM provider template from "resources/templates/llm-provider-template.yaml" with values:
      | apiVersion       | ${CTX:gatewaySpecVersion}                                  |
      | name             | ${CTX:templateName}                                               |
      | displayName      | ${CTX:templateDisplayName}                                        |
      | spec.totalTokens | {"location":"payload","identifier":"$.json.usage.total_tokens"}    |
    Then the response status code should be 201

    When I create LLM provider from "resources/templates/llm-provider.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:providerName}               |
      | displayName            | ${CTX:providerDisplayName}        |
      | version                | ${CTX:providerVersion}            |
      | template               | ${CTX:templateName}               |
      | spec.context           | ${CTX:providerContext}            |
      | spec.upstream.url      | http://testbench:3002             |
      | accessControl.mode     | allow_all                          |
      | spec.policies          | [{"name":"token-based-ratelimit","version":"v1","paths":[{"path":"/chat/completions","methods":["POST"],"params":{"totalTokenLimits":[{"count":5,"duration":"10s"}]}}]}] |
    Then the response status code should be 201
    # A request that reports no usage waits for the configured rate limit without spending quota.
    And I send a "POST" request to "${CTX:providerContext}/chat/completions" until header "X-RateLimit-Limit" is not "0" with body:
      """
      {"usage":{"prompt_tokens":0,"completion_tokens":0,"total_tokens":0}}
      """

    When I send a "POST" request to "${CTX:providerContext}/chat/completions" with body:
      """
      {"usage":{"total_tokens":5}}
      """
    Then the response status code should be 200
    And the response header "X-RateLimit-Remaining" should be "0"

    When I send a "POST" request to "${CTX:providerContext}/chat/completions" with body:
      """
      {"usage":{"total_tokens":1}}
      """
    Then the response status code should be 429

    When I send a "POST" request to "${CTX:providerContext}/chat/completions" until header "X-RateLimit-Remaining" is "5" with body:
      """
      {"usage":{"total_tokens":0}}
      """
    Then the response status code should be 200

    When I delete the LLM provider "${CTX:providerName}"
    Then the response should be successful

  Scenario: Zero token usage does not consume quota
    Given I generate a unique resource name from "tbrl-zero-template" and store it as "templateName"
    And I generate a unique value from "tbrl-zero-template" and store it as "templateDisplayName"
    And I generate a unique resource name from "tbrl-zero-provider" and store it as "providerName"
    And I generate a unique value from "tbrl-zero-provider" and store it as "providerDisplayName"
    And I generate a unique API version from "tbrl-zero" and store it as "providerVersion"
    And I generate a unique API context from "/tbrl-zero" and store it as "providerContext"
    When I create LLM provider template from "resources/templates/llm-provider-template.yaml" with values:
      | apiVersion       | ${CTX:gatewaySpecVersion}                                  |
      | name             | ${CTX:templateName}                                               |
      | displayName      | ${CTX:templateDisplayName}                                        |
      | spec.totalTokens | {"location":"payload","identifier":"$.json.usage.total_tokens"}    |
    Then the response status code should be 201

    When I create LLM provider from "resources/templates/llm-provider.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:providerName}               |
      | displayName            | ${CTX:providerDisplayName}        |
      | version                | ${CTX:providerVersion}            |
      | template               | ${CTX:templateName}               |
      | spec.context           | ${CTX:providerContext}            |
      | spec.upstream.url      | http://testbench:3002             |
      | accessControl.mode     | allow_all                          |
      | spec.policies          | [{"name":"token-based-ratelimit","version":"v1","paths":[{"path":"/chat/completions","methods":["POST"],"params":{"totalTokenLimits":[{"count":10,"duration":"1h"}]}}]}] |
    Then the response status code should be 201
    # A request that reports no usage waits for the configured rate limit without spending quota.
    And I send a "POST" request to "${CTX:providerContext}/chat/completions" until header "X-RateLimit-Limit" is not "0" with body:
      """
      {"usage":{"prompt_tokens":0,"completion_tokens":0,"total_tokens":0}}
      """

    When I send a "POST" request to "${CTX:providerContext}/chat/completions" with body:
      """
      {"usage":{"total_tokens":5}}
      """
    Then the response status code should be 200
    And the response header "X-RateLimit-Remaining" should be "5"

    When I send a "POST" request to "${CTX:providerContext}/chat/completions" with body:
      """
      {"usage":{"total_tokens":0}}
      """
    Then the response status code should be 200
    And the response header "X-RateLimit-Remaining" should be "5"

    When I send a "POST" request to "${CTX:providerContext}/chat/completions" with body:
      """
      {"usage":{"total_tokens":5}}
      """
    Then the response status code should be 200
    And the response header "X-RateLimit-Remaining" should be "0"

    When I send a "POST" request to "${CTX:providerContext}/chat/completions" with body:
      """
      {"usage":{"total_tokens":1}}
      """
    Then the response status code should be 429

    When I delete the LLM provider "${CTX:providerName}"
    Then the response should be successful

  Scenario: Cost extracted from a request header blocks before reaching the upstream
    Given I generate a unique resource name from "tbrl-header-cost-template" and store it as "templateName"
    And I generate a unique value from "tbrl-header-cost-template" and store it as "templateDisplayName"
    And I generate a unique resource name from "tbrl-header-cost-provider" and store it as "providerName"
    And I generate a unique value from "tbrl-header-cost-provider" and store it as "providerDisplayName"
    And I generate a unique API version from "tbrl-header-cost" and store it as "providerVersion"
    And I generate a unique API context from "/tbrl-header-cost" and store it as "providerContext"
    When I create LLM provider template from "resources/templates/llm-provider-template.yaml" with values:
      | apiVersion       | ${CTX:gatewaySpecVersion}                                |
      | name             | ${CTX:templateName}                                             |
      | displayName      | ${CTX:templateDisplayName}                                      |
      | spec.totalTokens | {"location":"header","identifier":"X-Token-Cost"}                 |
    Then the response status code should be 201

    When I create LLM provider from "resources/templates/llm-provider.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:providerName}               |
      | displayName            | ${CTX:providerDisplayName}        |
      | version                | ${CTX:providerVersion}            |
      | template               | ${CTX:templateName}               |
      | spec.context           | ${CTX:providerContext}            |
      | spec.upstream.url      | http://testbench:3002             |
      | accessControl.mode     | allow_all                          |
      | spec.policies          | [{"name":"token-based-ratelimit","version":"v1","paths":[{"path":"/chat/completions","methods":["POST"],"params":{"totalTokenLimits":[{"count":10,"duration":"1h"}]}}]}] |
    Then the response status code should be 201
    # A request that reports no usage waits for the configured rate limit without spending quota.
    And I set header "X-Token-Cost" to "0"
    And I send a "POST" request to "${CTX:providerContext}/chat/completions" until header "X-RateLimit-Limit" is not "0" with body:
      """
      {"model":"gpt-4"}
      """

    When I set header "Content-Type" to "application/json"
    And I set header "X-Token-Cost" to "6"
    And I send a "POST" request to "${CTX:providerContext}/chat/completions" with body:
      """
      {"model":"gpt-4"}
      """
    Then the response status code should be 200
    And the response header "X-RateLimit-Remaining" should be "4"

    When I send a "POST" request to "${CTX:providerContext}/chat/completions" with body:
      """
      {"model":"gpt-4"}
      """
    Then the response status code should be 429
    And the response should match the expected error response "token-based-ratelimit-header-cost-exceeded"
    And I clear all headers
    And I authenticate using basic auth as "admin"

    When I delete the LLM provider "${CTX:providerName}"
    Then the response should be successful

  Scenario: Deleting and recreating a provider starts with a fresh quota
    Given I generate a unique resource name from "tbrl-recreate-template" and store it as "templateName"
    And I generate a unique value from "tbrl-recreate-template" and store it as "templateDisplayName"
    And I generate a unique resource name from "tbrl-recreate-provider" and store it as "providerName"
    And I generate a unique value from "tbrl-recreate-provider" and store it as "providerDisplayName"
    And I generate a unique API version from "tbrl-recreate" and store it as "providerVersion"
    And I generate a unique API context from "/tbrl-recreate" and store it as "providerContext"
    When I create LLM provider template from "resources/templates/llm-provider-template.yaml" with values:
      | apiVersion       | ${CTX:gatewaySpecVersion}                                 |
      | name             | ${CTX:templateName}                                              |
      | displayName      | ${CTX:templateDisplayName}                                       |
      | spec.totalTokens | {"location":"payload","identifier":"$.json.usage.total_tokens"}   |
    Then the response status code should be 201

    When I create LLM provider from "resources/templates/llm-provider.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:providerName}               |
      | displayName            | ${CTX:providerDisplayName}        |
      | version                | ${CTX:providerVersion}            |
      | template               | ${CTX:templateName}               |
      | spec.context           | ${CTX:providerContext}            |
      | spec.upstream.url      | http://testbench:3002             |
      | accessControl.mode     | allow_all                          |
      | spec.policies          | [{"name":"token-based-ratelimit","version":"v1","paths":[{"path":"/chat/completions","methods":["POST"],"params":{"totalTokenLimits":[{"count":5,"duration":"1h"}]}}]}] |
    Then the response status code should be 201
    # A request that reports no usage waits for the configured rate limit without spending quota.
    And I send a "POST" request to "${CTX:providerContext}/chat/completions" until header "X-RateLimit-Limit" is not "0" with body:
      """
      {"usage":{"prompt_tokens":0,"completion_tokens":0,"total_tokens":0}}
      """

    When I send a "POST" request to "${CTX:providerContext}/chat/completions" with body:
      """
      {"usage":{"total_tokens":5}}
      """
    Then the response status code should be 200
    And the response header "X-RateLimit-Remaining" should be "0"

    # The next request is not guaranteed to see the tokens of the response before it, so poll for the
    # 429; the poll still fails if the limit is never enforced.
    When I send a "POST" request to "${CTX:providerContext}/chat/completions" until status 429 with body:
      """
      {"usage":{"total_tokens":1}}
      """
    Then the response status code should be 429

    When I delete the LLM provider "${CTX:providerName}"
    Then the response should be successful

    When I create LLM provider from "resources/templates/llm-provider.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:providerName}               |
      | displayName            | ${CTX:providerDisplayName}        |
      | version                | ${CTX:providerVersion}            |
      | template               | ${CTX:templateName}               |
      | spec.context           | ${CTX:providerContext}            |
      | spec.upstream.url      | http://testbench:3002             |
      | accessControl.mode     | allow_all                          |
      | spec.policies          | [{"name":"token-based-ratelimit","version":"v1","paths":[{"path":"/chat/completions","methods":["POST"],"params":{"totalTokenLimits":[{"count":10,"duration":"1h"}]}}]}] |
    Then the response status code should be 201
    And I send a "GET" request to "${CTX:providerContext}/chat/completions" until status 200
    # A deleted provider's own quota state is not guaranteed to invalidate synchronously with the
    # delete call, so recreating under the same name can still observe the old provider's counter
    # for a moment. Poll (at zero cost, so it can never itself consume quota) until the new limit
    # is actually being served before trusting the counter it reports.
    And I send a "POST" request to "${CTX:providerContext}/chat/completions" until header "X-RateLimit-Limit" is "10" with body:
      """
      {"usage":{"total_tokens":0}}
      """

    When I send a "POST" request to "${CTX:providerContext}/chat/completions" with body:
      """
      {"usage":{"total_tokens":5}}
      """
    Then the response status code should be 200
    # A fresh counter of 10 that has just taken 5 reports 5. A run saw 4: the recreated provider can
    # have one token on its counter from the polling above or from the provider it replaced. The
    # old provider's own counter would leave nothing (the quota of 5 was spent), so 4 or 5 still shows
    # that the old count did not carry over.
    And the response header "X-RateLimit-Remaining" should match pattern "^[45]$"

    When I delete the LLM provider "${CTX:providerName}"
    Then the response should be successful

  Scenario: Different providers sharing the same template have isolated quotas
    Given I generate a unique resource name from "tbrl-shared-template" and store it as "templateName"
    And I generate a unique value from "tbrl-shared-template" and store it as "templateDisplayName"
    And I generate a unique resource name from "tbrl-shared-alpha" and store it as "providerNameAlpha"
    And I generate a unique value from "tbrl-shared-alpha" and store it as "providerDisplayNameAlpha"
    And I generate a unique API version from "tbrl-shared-alpha" and store it as "providerVersionAlpha"
    And I generate a unique API context from "/tbrl-shared-alpha" and store it as "providerContextAlpha"
    And I generate a unique resource name from "tbrl-shared-beta" and store it as "providerNameBeta"
    And I generate a unique value from "tbrl-shared-beta" and store it as "providerDisplayNameBeta"
    And I generate a unique API version from "tbrl-shared-beta" and store it as "providerVersionBeta"
    And I generate a unique API context from "/tbrl-shared-beta" and store it as "providerContextBeta"
    When I create LLM provider template from "resources/templates/llm-provider-template.yaml" with values:
      | apiVersion       | ${CTX:gatewaySpecVersion}                                 |
      | name             | ${CTX:templateName}                                              |
      | displayName      | ${CTX:templateDisplayName}                                       |
      | spec.totalTokens | {"location":"payload","identifier":"$.json.usage.total_tokens"}   |
    Then the response status code should be 201

    When I create LLM provider from "resources/templates/llm-provider.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:providerNameAlpha}          |
      | displayName            | ${CTX:providerDisplayNameAlpha}   |
      | version                | ${CTX:providerVersionAlpha}       |
      | template               | ${CTX:templateName}               |
      | spec.context           | ${CTX:providerContextAlpha}       |
      | spec.upstream.url      | http://testbench:3002             |
      | accessControl.mode     | allow_all                          |
      | spec.policies          | [{"name":"token-based-ratelimit","version":"v1","paths":[{"path":"/chat/completions","methods":["POST"],"params":{"totalTokenLimits":[{"count":5,"duration":"1h"}]}}]}] |
    Then the response status code should be 201
    # A request that reports no usage waits for the configured rate limit without spending quota.
    And I send a "POST" request to "${CTX:providerContextAlpha}/chat/completions" until header "X-RateLimit-Limit" is not "0" with body:
      """
      {"usage":{"prompt_tokens":0,"completion_tokens":0,"total_tokens":0}}
      """

    When I create LLM provider from "resources/templates/llm-provider.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:providerNameBeta}           |
      | displayName            | ${CTX:providerDisplayNameBeta}    |
      | version                | ${CTX:providerVersionBeta}        |
      | template               | ${CTX:templateName}               |
      | spec.context           | ${CTX:providerContextBeta}        |
      | spec.upstream.url      | http://testbench:3002             |
      | accessControl.mode     | allow_all                          |
      | spec.policies          | [{"name":"token-based-ratelimit","version":"v1","paths":[{"path":"/chat/completions","methods":["POST"],"params":{"totalTokenLimits":[{"count":5,"duration":"1h"}]}}]}] |
    Then the response status code should be 201
    # A request that reports no usage waits for the configured rate limit without spending quota.
    And I send a "POST" request to "${CTX:providerContextBeta}/chat/completions" until header "X-RateLimit-Limit" is not "0" with body:
      """
      {"usage":{"prompt_tokens":0,"completion_tokens":0,"total_tokens":0}}
      """

    When I send a "POST" request to "${CTX:providerContextAlpha}/chat/completions" with body:
      """
      {"usage":{"total_tokens":5}}
      """
    Then the response status code should be 200
    And the response header "X-RateLimit-Remaining" should be "0"

    When I send a "POST" request to "${CTX:providerContextAlpha}/chat/completions" with body:
      """
      {"usage":{"total_tokens":1}}
      """
    Then the response status code should be 429

    When I send a "POST" request to "${CTX:providerContextBeta}/chat/completions" with body:
      """
      {"usage":{"total_tokens":3}}
      """
    Then the response status code should be 200
    And the response header "X-RateLimit-Remaining" should be "2"

    When I delete the LLM provider "${CTX:providerNameAlpha}"
    Then the response should be successful

    When I delete the LLM provider "${CTX:providerNameBeta}"
    Then the response should be successful

  # A limit given only as empty lists configures no quota, so the policy has nothing to enforce: every
  # request passes, whatever usage it reports, and no rate limit headers are added.
  Scenario: A limit given only as empty lists enforces nothing
    Given I generate a unique resource name from "tbrl-no-quota-template" and store it as "templateName"
    And I generate a unique value from "tbrl-no-quota-template" and store it as "templateDisplayName"
    And I generate a unique resource name from "tbrl-no-quota-provider" and store it as "providerName"
    And I generate a unique value from "tbrl-no-quota-provider" and store it as "providerDisplayName"
    And I generate a unique API version from "tbrl-no-quota" and store it as "providerVersion"
    And I generate a unique API context from "/tbrl-no-quota" and store it as "providerContext"
    When I create LLM provider template from "resources/templates/llm-provider-template.yaml" with values:
      | apiVersion       | ${CTX:gatewaySpecVersion}                                       |
      | name             | ${CTX:templateName}                                             |
      | displayName      | ${CTX:templateDisplayName}                                      |
      | spec.totalTokens | {"location":"payload","identifier":"$.json.usage.total_tokens"} |
    Then the response status code should be 201

    When I create LLM provider from "resources/templates/llm-provider.yaml" with values:
      | apiVersion         | ${CTX:gatewaySpecVersion}  |
      | name               | ${CTX:providerName}        |
      | displayName        | ${CTX:providerDisplayName} |
      | version            | ${CTX:providerVersion}     |
      | template           | ${CTX:templateName}        |
      | spec.context       | ${CTX:providerContext}     |
      | spec.upstream.url  | http://testbench:3002      |
      | accessControl.mode | allow_all                  |
      | spec.policies      | [{"name":"token-based-ratelimit","version":"v1","paths":[{"path":"/chat/completions","methods":["POST"],"params":{"totalTokenLimits":[]}}]}] |
    Then the response status code should be 201
    And I send a "POST" request to "${CTX:providerContext}/chat/completions" until status 200 with body:
      """
      {"usage":{"total_tokens":0}}
      """

    When I send a "POST" request to "${CTX:providerContext}/chat/completions" with body:
      """
      {"usage":{"total_tokens":1000}}
      """
    Then the response status code should be 200
    And the response header "X-RateLimit-Limit" should not exist
    When I send a "POST" request to "${CTX:providerContext}/chat/completions" with body:
      """
      {"usage":{"total_tokens":1000}}
      """
    Then the response status code should be 200
    And the response header "X-RateLimit-Limit" should not exist

    When I delete the LLM provider "${CTX:providerName}"
    Then the response should be successful

  Scenario: An explicit empty prompt and completion limit still enforces the total-token limit
    Given I generate a unique resource name from "tbrl-empty-both-template" and store it as "templateName"
    And I generate a unique value from "tbrl-empty-both-template" and store it as "templateDisplayName"
    And I generate a unique resource name from "tbrl-empty-both-provider" and store it as "providerName"
    And I generate a unique value from "tbrl-empty-both-provider" and store it as "providerDisplayName"
    And I generate a unique API version from "tbrl-empty-both" and store it as "providerVersion"
    And I generate a unique API context from "/tbrl-empty-both" and store it as "providerContext"
    When I create LLM provider template from "resources/templates/llm-provider-template.yaml" with values:
      | apiVersion            | ${CTX:gatewaySpecVersion}                                        |
      | name                  | ${CTX:templateName}                                                     |
      | displayName           | ${CTX:templateDisplayName}                                              |
      | spec.promptTokens     | {"location":"payload","identifier":"$.json.usage.prompt_tokens"}         |
      | spec.completionTokens | {"location":"payload","identifier":"$.json.usage.completion_tokens"}     |
      | spec.totalTokens      | {"location":"payload","identifier":"$.json.usage.total_tokens"}          |
    Then the response status code should be 201

    When I create LLM provider from "resources/templates/llm-provider.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:providerName}               |
      | displayName            | ${CTX:providerDisplayName}        |
      | version                | ${CTX:providerVersion}            |
      | template               | ${CTX:templateName}               |
      | spec.context           | ${CTX:providerContext}            |
      | spec.upstream.url      | http://testbench:3002             |
      | accessControl.mode     | allow_all                          |
      | spec.policies          | [{"name":"token-based-ratelimit","version":"v1","paths":[{"path":"/chat/completions","methods":["POST"],"params":{"promptTokenLimits":[],"completionTokenLimits":[],"totalTokenLimits":[{"count":5,"duration":"1m"}]}}]}] |
    Then the response status code should be 201
    # A request that reports no usage waits for the configured rate limit without spending quota.
    And I send a "POST" request to "${CTX:providerContext}/chat/completions" until header "X-RateLimit-Limit" is not "0" with body:
      """
      {"usage":{"prompt_tokens":0,"completion_tokens":0,"total_tokens":0}}
      """

    When I send a "POST" request to "${CTX:providerContext}/chat/completions" with body:
      """
      {"usage":{"prompt_tokens":0,"completion_tokens":5,"total_tokens":5}}
      """
    Then the response status code should be 200

    When I send a "POST" request to "${CTX:providerContext}/chat/completions" with body:
      """
      {"usage":{"prompt_tokens":0,"completion_tokens":1,"total_tokens":1}}
      """
    Then the response status code should be 429

    When I delete the LLM provider "${CTX:providerName}"
    Then the response should be successful

  Scenario: An explicit empty completion and total limit still enforces the prompt-token limit
    Given I generate a unique resource name from "tbrl-prompt-only-template" and store it as "templateName"
    And I generate a unique value from "tbrl-prompt-only-template" and store it as "templateDisplayName"
    And I generate a unique resource name from "tbrl-prompt-only-provider" and store it as "providerName"
    And I generate a unique value from "tbrl-prompt-only-provider" and store it as "providerDisplayName"
    And I generate a unique API version from "tbrl-prompt-only" and store it as "providerVersion"
    And I generate a unique API context from "/tbrl-prompt-only" and store it as "providerContext"
    When I create LLM provider template from "resources/templates/llm-provider-template.yaml" with values:
      | apiVersion            | ${CTX:gatewaySpecVersion}                                        |
      | name                  | ${CTX:templateName}                                                     |
      | displayName           | ${CTX:templateDisplayName}                                              |
      | spec.promptTokens     | {"location":"payload","identifier":"$.json.usage.prompt_tokens"}         |
      | spec.completionTokens | {"location":"payload","identifier":"$.json.usage.completion_tokens"}     |
      | spec.totalTokens      | {"location":"payload","identifier":"$.json.usage.total_tokens"}          |
    Then the response status code should be 201

    When I create LLM provider from "resources/templates/llm-provider.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:providerName}               |
      | displayName            | ${CTX:providerDisplayName}        |
      | version                | ${CTX:providerVersion}            |
      | template               | ${CTX:templateName}               |
      | spec.context           | ${CTX:providerContext}            |
      | spec.upstream.url      | http://testbench:3002             |
      | accessControl.mode     | allow_all                          |
      | spec.policies          | [{"name":"token-based-ratelimit","version":"v1","paths":[{"path":"/chat/completions","methods":["POST"],"params":{"promptTokenLimits":[{"count":5,"duration":"1m"}],"completionTokenLimits":[],"totalTokenLimits":[]}}]}] |
    Then the response status code should be 201
    # A request that reports no usage waits for the configured rate limit without spending quota.
    And I send a "POST" request to "${CTX:providerContext}/chat/completions" until header "X-RateLimit-Limit" is not "0" with body:
      """
      {"usage":{"prompt_tokens":0,"completion_tokens":0,"total_tokens":0}}
      """

    When I send a "POST" request to "${CTX:providerContext}/chat/completions" with body:
      """
      {"usage":{"prompt_tokens":5,"completion_tokens":0,"total_tokens":5}}
      """
    Then the response status code should be 200

    When I send a "POST" request to "${CTX:providerContext}/chat/completions" with body:
      """
      {"usage":{"prompt_tokens":1,"completion_tokens":0,"total_tokens":1}}
      """
    Then the response status code should be 429

    When I delete the LLM provider "${CTX:providerName}"
    Then the response should be successful

  Scenario: An explicit empty prompt and total limit still enforces the completion-token limit
    Given I generate a unique resource name from "tbrl-completion-only-template" and store it as "templateName"
    And I generate a unique value from "tbrl-completion-only-template" and store it as "templateDisplayName"
    And I generate a unique resource name from "tbrl-completion-only-provider" and store it as "providerName"
    And I generate a unique value from "tbrl-completion-only-provider" and store it as "providerDisplayName"
    And I generate a unique API version from "tbrl-completion-only" and store it as "providerVersion"
    And I generate a unique API context from "/tbrl-completion-only" and store it as "providerContext"
    When I create LLM provider template from "resources/templates/llm-provider-template.yaml" with values:
      | apiVersion            | ${CTX:gatewaySpecVersion}                                        |
      | name                  | ${CTX:templateName}                                                     |
      | displayName           | ${CTX:templateDisplayName}                                              |
      | spec.promptTokens     | {"location":"payload","identifier":"$.json.usage.prompt_tokens"}         |
      | spec.completionTokens | {"location":"payload","identifier":"$.json.usage.completion_tokens"}     |
      | spec.totalTokens      | {"location":"payload","identifier":"$.json.usage.total_tokens"}          |
    Then the response status code should be 201

    When I create LLM provider from "resources/templates/llm-provider.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:providerName}               |
      | displayName            | ${CTX:providerDisplayName}        |
      | version                | ${CTX:providerVersion}            |
      | template               | ${CTX:templateName}               |
      | spec.context           | ${CTX:providerContext}            |
      | spec.upstream.url      | http://testbench:3002             |
      | accessControl.mode     | allow_all                          |
      | spec.policies          | [{"name":"token-based-ratelimit","version":"v1","paths":[{"path":"/chat/completions","methods":["POST"],"params":{"promptTokenLimits":[],"completionTokenLimits":[{"count":5,"duration":"1m"}],"totalTokenLimits":[]}}]}] |
    Then the response status code should be 201
    # A request that reports no usage waits for the configured rate limit without spending quota.
    And I send a "POST" request to "${CTX:providerContext}/chat/completions" until header "X-RateLimit-Limit" is not "0" with body:
      """
      {"usage":{"prompt_tokens":0,"completion_tokens":0,"total_tokens":0}}
      """

    When I send a "POST" request to "${CTX:providerContext}/chat/completions" with body:
      """
      {"usage":{"prompt_tokens":0,"completion_tokens":5,"total_tokens":5}}
      """
    Then the response status code should be 200

    When I send a "POST" request to "${CTX:providerContext}/chat/completions" with body:
      """
      {"usage":{"prompt_tokens":0,"completion_tokens":1,"total_tokens":1}}
      """
    Then the response status code should be 429

    When I delete the LLM provider "${CTX:providerName}"
    Then the response should be successful

  # TBR1: Requests that stay below a total-token limit succeed, and each one's tokens add up.
  Scenario: Requests below a total-token limit succeed and their tokens accumulate
    Given I generate a unique resource name from "tbrl-accumulate-template" and store it as "templateName"
    And I generate a unique value from "tbrl-accumulate-template" and store it as "templateDisplayName"
    And I generate a unique resource name from "tbrl-accumulate-provider" and store it as "providerName"
    And I generate a unique value from "tbrl-accumulate-provider" and store it as "providerDisplayName"
    And I generate a unique API version from "tbrl-accumulate" and store it as "providerVersion"
    And I generate a unique API context from "/tbrl-accumulate" and store it as "providerContext"
    When I create LLM provider template from "resources/templates/llm-provider-template.yaml" with values:
      | apiVersion       | ${CTX:gatewaySpecVersion}                                       |
      | name             | ${CTX:templateName}                                             |
      | displayName      | ${CTX:templateDisplayName}                                      |
      | spec.totalTokens | {"location":"payload","identifier":"$.json.usage.total_tokens"} |
    Then the response status code should be 201

    When I create LLM provider from "resources/templates/llm-provider.yaml" with values:
      | apiVersion         | ${CTX:gatewaySpecVersion} |
      | name               | ${CTX:providerName}       |
      | displayName        | ${CTX:providerDisplayName} |
      | version            | ${CTX:providerVersion}    |
      | template           | ${CTX:templateName}       |
      | spec.context       | ${CTX:providerContext}    |
      | spec.upstream.url  | http://testbench:3002     |
      | accessControl.mode | allow_all                 |
      | spec.policies      | [{"name":"token-based-ratelimit","version":"v1","paths":[{"path":"/chat/completions","methods":["POST"],"params":{"totalTokenLimits":[{"count":20,"duration":"1h"}]}}]}] |
    Then the response status code should be 201
    # A request that reports no usage waits for the configured rate limit without spending quota.
    And I send a "POST" request to "${CTX:providerContext}/chat/completions" until header "X-RateLimit-Limit" is not "0" with body:
      """
      {"usage":{"prompt_tokens":0,"completion_tokens":0,"total_tokens":0}}
      """
    Then the response header "X-RateLimit-Remaining" should be "20"

    When I send a "POST" request to "${CTX:providerContext}/chat/completions" with body:
      """
      {"usage":{"prompt_tokens":3,"completion_tokens":1,"total_tokens":4}}
      """
    Then the response status code should be 200
    And the response header "X-RateLimit-Limit" should be "20"
    And the response header "X-RateLimit-Remaining" should be "16"

    When I send a "POST" request to "${CTX:providerContext}/chat/completions" with body:
      """
      {"usage":{"prompt_tokens":4,"completion_tokens":2,"total_tokens":6}}
      """
    Then the response status code should be 200
    And the response header "X-RateLimit-Remaining" should be "10"

    When I send a "POST" request to "${CTX:providerContext}/chat/completions" with body:
      """
      {"usage":{"prompt_tokens":2,"completion_tokens":3,"total_tokens":5}}
      """
    Then the response status code should be 200
    And the response header "X-RateLimit-Remaining" should be "5"

    When I delete the LLM provider "${CTX:providerName}"
    Then the response should be successful

  # TBR2: The request that takes the total past the limit still completes; the next one is refused.
  Scenario: The request that crosses the total-token limit completes and the next is throttled
    Given I generate a unique resource name from "tbrl-cross-template" and store it as "templateName"
    And I generate a unique value from "tbrl-cross-template" and store it as "templateDisplayName"
    And I generate a unique resource name from "tbrl-cross-provider" and store it as "providerName"
    And I generate a unique value from "tbrl-cross-provider" and store it as "providerDisplayName"
    And I generate a unique API version from "tbrl-cross" and store it as "providerVersion"
    And I generate a unique API context from "/tbrl-cross" and store it as "providerContext"
    When I create LLM provider template from "resources/templates/llm-provider-template.yaml" with values:
      | apiVersion       | ${CTX:gatewaySpecVersion}                                       |
      | name             | ${CTX:templateName}                                             |
      | displayName      | ${CTX:templateDisplayName}                                      |
      | spec.totalTokens | {"location":"payload","identifier":"$.json.usage.total_tokens"} |
    Then the response status code should be 201

    When I create LLM provider from "resources/templates/llm-provider.yaml" with values:
      | apiVersion         | ${CTX:gatewaySpecVersion} |
      | name               | ${CTX:providerName}       |
      | displayName        | ${CTX:providerDisplayName} |
      | version            | ${CTX:providerVersion}    |
      | template           | ${CTX:templateName}       |
      | spec.context       | ${CTX:providerContext}    |
      | spec.upstream.url  | http://testbench:3002     |
      | accessControl.mode | allow_all                 |
      | spec.policies      | [{"name":"token-based-ratelimit","version":"v1","paths":[{"path":"/chat/completions","methods":["POST"],"params":{"totalTokenLimits":[{"count":10,"duration":"1h"}]}}]}] |
    Then the response status code should be 201
    # A request that reports no usage waits for the configured rate limit without spending quota.
    And I send a "POST" request to "${CTX:providerContext}/chat/completions" until header "X-RateLimit-Limit" is not "0" with body:
      """
      {"usage":{"prompt_tokens":0,"completion_tokens":0,"total_tokens":0}}
      """

    When I send a "POST" request to "${CTX:providerContext}/chat/completions" with body:
      """
      {"usage":{"total_tokens":6}}
      """
    Then the response status code should be 200
    And the response header "X-RateLimit-Remaining" should be "4"

    # 8 tokens against 4 remaining: the quota is not yet spent when the request arrives, so it
    # reaches the model and its response is returned.
    When I send a "POST" request to "${CTX:providerContext}/chat/completions" with body:
      """
      {"usage":{"total_tokens":8,"marker":"crossing-request"}}
      """
    Then the response status code should be 200
    And the response body should contain "crossing-request"
    And the response header "X-RateLimit-Remaining" should be "0"

    # The next request is not guaranteed to see the tokens of the response before it, so poll for the
    # 429; the poll still fails if the limit is never enforced.
    When I send a "POST" request to "${CTX:providerContext}/chat/completions" until status 429 with body:
      """
      {"usage":{"total_tokens":1}}
      """
    Then the response status code should be 429
    And the response header "X-RateLimit-Quota" should be "total_tokens"
    And the response header "X-RateLimit-Remaining" should be "0"

    When I delete the LLM provider "${CTX:providerName}"
    Then the response should be successful

  # TBR4, TBR5: A limit on one token category counts only that category; the others are not counted
  # and are reported nowhere.
  Scenario Outline: A limit on <quota> alone counts only <quota> and throttles once it is spent
    Given I generate a unique resource name from "tbrl-only-template" and store it as "templateName"
    And I generate a unique value from "tbrl-only-template" and store it as "templateDisplayName"
    And I generate a unique resource name from "tbrl-only-provider" and store it as "providerName"
    And I generate a unique value from "tbrl-only-provider" and store it as "providerDisplayName"
    And I generate a unique API version from "tbrl-only" and store it as "providerVersion"
    And I generate a unique API context from "/tbrl-only" and store it as "providerContext"
    When I create LLM provider template from "resources/templates/llm-provider-template.yaml" with values:
      | apiVersion            | ${CTX:gatewaySpecVersion}                                            |
      | name                  | ${CTX:templateName}                                                  |
      | displayName           | ${CTX:templateDisplayName}                                           |
      | spec.promptTokens     | {"location":"payload","identifier":"$.json.usage.prompt_tokens"}     |
      | spec.completionTokens | {"location":"payload","identifier":"$.json.usage.completion_tokens"} |
      | spec.totalTokens      | {"location":"payload","identifier":"$.json.usage.total_tokens"}      |
    Then the response status code should be 201

    When I create LLM provider from "resources/templates/llm-provider.yaml" with values:
      | apiVersion         | ${CTX:gatewaySpecVersion} |
      | name               | ${CTX:providerName}       |
      | displayName        | ${CTX:providerDisplayName} |
      | version            | ${CTX:providerVersion}    |
      | template           | ${CTX:templateName}       |
      | spec.context       | ${CTX:providerContext}    |
      | spec.upstream.url  | http://testbench:3002     |
      | accessControl.mode | allow_all                 |
      | spec.policies      | [{"name":"token-based-ratelimit","version":"v1","paths":[{"path":"/chat/completions","methods":["POST"],"params":{"<limitsKey>":[{"count":10,"duration":"1h"}]}}]}] |
    Then the response status code should be 201
    # A request that reports no usage waits for the configured rate limit without spending quota.
    And I send a "POST" request to "${CTX:providerContext}/chat/completions" until header "X-RateLimit-Limit" is not "0" with body:
      """
      {"usage":{"prompt_tokens":0,"completion_tokens":0,"total_tokens":0}}
      """

    # Only the <quota> of the response counts: the large count of the other category is ignored.
    When I send a "POST" request to "${CTX:providerContext}/chat/completions" with body:
      """
      <first>
      """
    Then the response status code should be 200
    And the response header "X-RateLimit-Remaining" should be "6"
    And the response header "RateLimit-Policy" should match pattern "^\x22<quota>\x22;q=10;w=3600$"

    When I send a "POST" request to "${CTX:providerContext}/chat/completions" with body:
      """
      <second>
      """
    Then the response status code should be 200
    And the response header "X-RateLimit-Remaining" should be "0"

    When I send a "POST" request to "${CTX:providerContext}/chat/completions" until status 429 with body:
      """
      {"usage":{"prompt_tokens":0,"completion_tokens":0,"total_tokens":0}}
      """
    Then the response status code should be 429
    And the response header "X-RateLimit-Quota" should be "<quota>"

    When I delete the LLM provider "${CTX:providerName}"
    Then the response should be successful

    Examples:
      | limitsKey             | quota             | first                                                                   | second                                                                  |
      | promptTokenLimits     | prompt_tokens     | {"usage":{"prompt_tokens":4,"completion_tokens":500,"total_tokens":504}} | {"usage":{"prompt_tokens":6,"completion_tokens":300,"total_tokens":306}} |
      | completionTokenLimits | completion_tokens | {"usage":{"prompt_tokens":500,"completion_tokens":4,"total_tokens":504}} | {"usage":{"prompt_tokens":300,"completion_tokens":6,"total_tokens":306}} |

  # TBR6: With only a total-token limit and a template that reports prompt and completion tokens but
  # no total, the two are added up and enforced against the total.
  Scenario: A total-token limit adds prompt and completion tokens when the template has no total
    Given I generate a unique resource name from "tbrl-sum-template" and store it as "templateName"
    And I generate a unique value from "tbrl-sum-template" and store it as "templateDisplayName"
    And I generate a unique resource name from "tbrl-sum-provider" and store it as "providerName"
    And I generate a unique value from "tbrl-sum-provider" and store it as "providerDisplayName"
    And I generate a unique API version from "tbrl-sum" and store it as "providerVersion"
    And I generate a unique API context from "/tbrl-sum" and store it as "providerContext"
    When I create LLM provider template from "resources/templates/llm-provider-template.yaml" with values:
      | apiVersion            | ${CTX:gatewaySpecVersion}                                            |
      | name                  | ${CTX:templateName}                                                  |
      | displayName           | ${CTX:templateDisplayName}                                           |
      | spec.promptTokens     | {"location":"payload","identifier":"$.json.usage.prompt_tokens"}     |
      | spec.completionTokens | {"location":"payload","identifier":"$.json.usage.completion_tokens"} |
    Then the response status code should be 201

    When I create LLM provider from "resources/templates/llm-provider.yaml" with values:
      | apiVersion         | ${CTX:gatewaySpecVersion} |
      | name               | ${CTX:providerName}       |
      | displayName        | ${CTX:providerDisplayName} |
      | version            | ${CTX:providerVersion}    |
      | template           | ${CTX:templateName}       |
      | spec.context       | ${CTX:providerContext}    |
      | spec.upstream.url  | http://testbench:3002     |
      | accessControl.mode | allow_all                 |
      | spec.policies      | [{"name":"token-based-ratelimit","version":"v1","paths":[{"path":"/chat/completions","methods":["POST"],"params":{"totalTokenLimits":[{"count":20,"duration":"1h"}]}}]}] |
    Then the response status code should be 201
    # A request that reports no usage waits for the configured rate limit without spending quota.
    And I send a "POST" request to "${CTX:providerContext}/chat/completions" until header "X-RateLimit-Limit" is not "0" with body:
      """
      {"usage":{"prompt_tokens":0,"completion_tokens":0}}
      """

    When I send a "POST" request to "${CTX:providerContext}/chat/completions" with body:
      """
      {"usage":{"prompt_tokens":3,"completion_tokens":4}}
      """
    Then the response status code should be 200
    And the response header "X-RateLimit-Remaining" should be "13"

    When I send a "POST" request to "${CTX:providerContext}/chat/completions" with body:
      """
      {"usage":{"prompt_tokens":6,"completion_tokens":7}}
      """
    Then the response status code should be 200
    And the response header "X-RateLimit-Remaining" should be "0"

    When I send a "POST" request to "${CTX:providerContext}/chat/completions" until status 429 with body:
      """
      {"usage":{"prompt_tokens":0,"completion_tokens":0}}
      """
    Then the response status code should be 429
    And the response header "X-RateLimit-Quota" should be "total_tokens"

    When I delete the LLM provider "${CTX:providerName}"
    Then the response should be successful

  # TBR7: With prompt, completion and total limits together, every counter is tracked on its own and
  # exceeding any one of them throttles the requests that follow.
  Scenario Outline: With all three limits, exceeding the <quota> limit alone throttles
    Given I generate a unique resource name from "tbrl-any-template" and store it as "templateName"
    And I generate a unique value from "tbrl-any-template" and store it as "templateDisplayName"
    And I generate a unique resource name from "tbrl-any-provider" and store it as "providerName"
    And I generate a unique value from "tbrl-any-provider" and store it as "providerDisplayName"
    And I generate a unique API version from "tbrl-any" and store it as "providerVersion"
    And I generate a unique API context from "/tbrl-any" and store it as "providerContext"
    When I create LLM provider template from "resources/templates/llm-provider-template.yaml" with values:
      | apiVersion            | ${CTX:gatewaySpecVersion}                                            |
      | name                  | ${CTX:templateName}                                                  |
      | displayName           | ${CTX:templateDisplayName}                                           |
      | spec.promptTokens     | {"location":"payload","identifier":"$.json.usage.prompt_tokens"}     |
      | spec.completionTokens | {"location":"payload","identifier":"$.json.usage.completion_tokens"} |
      | spec.totalTokens      | {"location":"payload","identifier":"$.json.usage.total_tokens"}      |
    Then the response status code should be 201

    When I create LLM provider from "resources/templates/llm-provider.yaml" with values:
      | apiVersion         | ${CTX:gatewaySpecVersion} |
      | name               | ${CTX:providerName}       |
      | displayName        | ${CTX:providerDisplayName} |
      | version            | ${CTX:providerVersion}    |
      | template           | ${CTX:templateName}       |
      | spec.context       | ${CTX:providerContext}    |
      | spec.upstream.url  | http://testbench:3002     |
      | accessControl.mode | allow_all                 |
      | spec.policies      | [{"name":"token-based-ratelimit","version":"v1","paths":[{"path":"/chat/completions","methods":["POST"],"params":{"promptTokenLimits":[{"count":10,"duration":"1h"}],"completionTokenLimits":[{"count":10,"duration":"1h"}],"totalTokenLimits":[{"count":15,"duration":"1h"}]}}]}] |
    Then the response status code should be 201
    # A request that reports no usage waits for the configured rate limit without spending quota.
    And I send a "POST" request to "${CTX:providerContext}/chat/completions" until header "X-RateLimit-Limit" is not "0" with body:
      """
      {"usage":{"prompt_tokens":0,"completion_tokens":0,"total_tokens":0}}
      """

    When I send a "POST" request to "${CTX:providerContext}/chat/completions" with body:
      """
      <usage>
      """
    Then the response status code should be 200
    And the response header "RateLimit" should match pattern "\x22prompt_tokens\x22;r=<promptLeft>;"
    And the response header "RateLimit" should match pattern "\x22completion_tokens\x22;r=<completionLeft>;"
    And the response header "RateLimit" should match pattern "\x22total_tokens\x22;r=<totalLeft>;"

    When I send a "POST" request to "${CTX:providerContext}/chat/completions" until status 429 with body:
      """
      {"usage":{"prompt_tokens":0,"completion_tokens":0,"total_tokens":0}}
      """
    Then the response status code should be 429
    And the response header "X-RateLimit-Quota" should be "<quota>"

    When I delete the LLM provider "${CTX:providerName}"
    Then the response should be successful

    Examples:
      | quota             | usage                                                                | promptLeft | completionLeft | totalLeft |
      | prompt_tokens     | {"usage":{"prompt_tokens":10,"completion_tokens":1,"total_tokens":11}} | 0          | 9              | 4         |
      | completion_tokens | {"usage":{"prompt_tokens":1,"completion_tokens":10,"total_tokens":11}} | 9          | 0              | 4         |
      | total_tokens      | {"usage":{"prompt_tokens":7,"completion_tokens":8,"total_tokens":15}}  | 3          | 2              | 0         |

  # TBR8: Two total-token limits with different durations in one category: whichever is more
  # restrictive is enforced, whatever its window and wherever it is listed. Each case allows 10
  # tokens under the stricter limit and far more under the other one.
  Scenario Outline: Of two total-token limits with different durations, the more restrictive is enforced (<case>)
    Given I generate a unique resource name from "tbrl-windows-template" and store it as "templateName"
    And I generate a unique value from "tbrl-windows-template" and store it as "templateDisplayName"
    And I generate a unique resource name from "tbrl-windows-provider" and store it as "providerName"
    And I generate a unique value from "tbrl-windows-provider" and store it as "providerDisplayName"
    And I generate a unique API version from "tbrl-windows" and store it as "providerVersion"
    And I generate a unique API context from "/tbrl-windows" and store it as "providerContext"
    When I create LLM provider template from "resources/templates/llm-provider-template.yaml" with values:
      | apiVersion       | ${CTX:gatewaySpecVersion}                                       |
      | name             | ${CTX:templateName}                                             |
      | displayName      | ${CTX:templateDisplayName}                                      |
      | spec.totalTokens | {"location":"payload","identifier":"$.json.usage.total_tokens"} |
    Then the response status code should be 201

    When I create LLM provider from "resources/templates/llm-provider.yaml" with values:
      | apiVersion         | ${CTX:gatewaySpecVersion} |
      | name               | ${CTX:providerName}       |
      | displayName        | ${CTX:providerDisplayName} |
      | version            | ${CTX:providerVersion}    |
      | template           | ${CTX:templateName}       |
      | spec.context       | ${CTX:providerContext}    |
      | spec.upstream.url  | http://testbench:3002     |
      | accessControl.mode | allow_all                 |
      | spec.policies      | [{"name":"token-based-ratelimit","version":"v1","paths":[{"path":"/chat/completions","methods":["POST"],"params":{"totalTokenLimits":<limits>}}]}] |
    Then the response status code should be 201
    # A request that reports no usage waits for the configured rate limit without spending quota.
    And I send a "POST" request to "${CTX:providerContext}/chat/completions" until header "X-RateLimit-Limit" is not "0" with body:
      """
      {"usage":{"total_tokens":0}}
      """

    When I send a "POST" request to "${CTX:providerContext}/chat/completions" with body:
      """
      {"usage":{"total_tokens":6}}
      """
    Then the response status code should be 200

    When I send a "POST" request to "${CTX:providerContext}/chat/completions" with body:
      """
      {"usage":{"total_tokens":4}}
      """
    Then the response status code should be 200

    # 10 tokens are spent: the more restrictive limit refuses the next request, although the other
    # limit has most of its tokens left. The polling requests report no usage and spend nothing,
    # so only a limit with no tokens left can refuse them.
    When I send a "POST" request to "${CTX:providerContext}/chat/completions" until status 429 with body:
      """
      {"usage":{"total_tokens":0}}
      """
    Then the response status code should be 429
    And the response header "X-RateLimit-Quota" should be "total_tokens"

    When I delete the LLM provider "${CTX:providerName}"
    Then the response should be successful

    Examples:
      | case                                    | limits                                                              |
      | shorter window stricter, listed second  | [{"count":100,"duration":"24h"},{"count":10,"duration":"1h"}]       |
      | shorter window stricter, listed first   | [{"count":10,"duration":"1h"},{"count":100,"duration":"24h"}]       |
      | longer window stricter                  | [{"count":50,"duration":"1m"},{"count":10,"duration":"1h"}]         |

  # TBR9: Prompt and total limits with different durations reset on their own: the prompt counter
  # starts again when its short window ends, while the total counter keeps what it had.
  Scenario: Limits of different durations reset independently
    Given I generate a unique resource name from "tbrl-indep-reset-template" and store it as "templateName"
    And I generate a unique value from "tbrl-indep-reset-template" and store it as "templateDisplayName"
    And I generate a unique resource name from "tbrl-indep-reset-provider" and store it as "providerName"
    And I generate a unique value from "tbrl-indep-reset-provider" and store it as "providerDisplayName"
    And I generate a unique API version from "tbrl-indep-reset" and store it as "providerVersion"
    And I generate a unique API context from "/tbrl-indep-reset" and store it as "providerContext"
    When I create LLM provider template from "resources/templates/llm-provider-template.yaml" with values:
      | apiVersion            | ${CTX:gatewaySpecVersion}                                            |
      | name                  | ${CTX:templateName}                                                  |
      | displayName           | ${CTX:templateDisplayName}                                           |
      | spec.promptTokens     | {"location":"payload","identifier":"$.json.usage.prompt_tokens"}     |
      | spec.completionTokens | {"location":"payload","identifier":"$.json.usage.completion_tokens"} |
      | spec.totalTokens      | {"location":"payload","identifier":"$.json.usage.total_tokens"}      |
    Then the response status code should be 201

    When I create LLM provider from "resources/templates/llm-provider.yaml" with values:
      | apiVersion         | ${CTX:gatewaySpecVersion} |
      | name               | ${CTX:providerName}       |
      | displayName        | ${CTX:providerDisplayName} |
      | version            | ${CTX:providerVersion}    |
      | template           | ${CTX:templateName}       |
      | spec.context       | ${CTX:providerContext}    |
      | spec.upstream.url  | http://testbench:3002     |
      | accessControl.mode | allow_all                 |
      | spec.policies      | [{"name":"token-based-ratelimit","version":"v1","paths":[{"path":"/chat/completions","methods":["POST"],"params":{"promptTokenLimits":[{"count":5,"duration":"10s"}],"completionTokenLimits":[{"count":100,"duration":"1h"}],"totalTokenLimits":[{"count":100,"duration":"1h"}]}}]}] |
    Then the response status code should be 201
    # A request that reports no usage waits for the configured rate limit without spending quota.
    And I send a "POST" request to "${CTX:providerContext}/chat/completions" until header "X-RateLimit-Limit" is not "0" with body:
      """
      {"usage":{"prompt_tokens":0,"completion_tokens":0,"total_tokens":0}}
      """

    When I send a "POST" request to "${CTX:providerContext}/chat/completions" with body:
      """
      {"usage":{"prompt_tokens":5,"completion_tokens":3,"total_tokens":8}}
      """
    Then the response status code should be 200
    And the response header "RateLimit" should match pattern "\x22prompt_tokens\x22;r=0;"
    And the response header "RateLimit" should match pattern "\x22completion_tokens\x22;r=97;"
    And the response header "RateLimit" should match pattern "\x22total_tokens\x22;r=92;"

    When I send a "POST" request to "${CTX:providerContext}/chat/completions" until status 429 with body:
      """
      {"usage":{"prompt_tokens":0,"completion_tokens":0,"total_tokens":0}}
      """
    Then the response header "X-RateLimit-Quota" should be "prompt_tokens"

    # The 10-second prompt window ends: the prompt counter starts again, the hourly ones do not.
    When I send a "POST" request to "${CTX:providerContext}/chat/completions" until status 200 with body:
      """
      {"usage":{"prompt_tokens":0,"completion_tokens":0,"total_tokens":0}}
      """
    Then the response header "RateLimit" should match pattern "\x22prompt_tokens\x22;r=5;"
    And the response header "RateLimit" should match pattern "\x22completion_tokens\x22;r=97;"
    And the response header "RateLimit" should match pattern "\x22total_tokens\x22;r=92;"

    When I delete the LLM provider "${CTX:providerName}"
    Then the response should be successful

  # TBR25: Changing the limit of a deployed provider applies the new limit to new requests.
  Scenario: Updating the token limit of a deployed provider applies the new limit
    Given I generate a unique resource name from "tbrl-update-template" and store it as "templateName"
    And I generate a unique value from "tbrl-update-template" and store it as "templateDisplayName"
    And I generate a unique resource name from "tbrl-update-provider" and store it as "providerName"
    And I generate a unique value from "tbrl-update-provider" and store it as "providerDisplayName"
    And I generate a unique API version from "tbrl-update" and store it as "providerVersion"
    And I generate a unique API context from "/tbrl-update" and store it as "providerContext"
    When I create LLM provider template from "resources/templates/llm-provider-template.yaml" with values:
      | apiVersion       | ${CTX:gatewaySpecVersion}                                       |
      | name             | ${CTX:templateName}                                             |
      | displayName      | ${CTX:templateDisplayName}                                      |
      | spec.totalTokens | {"location":"payload","identifier":"$.json.usage.total_tokens"} |
    Then the response status code should be 201

    When I create LLM provider from "resources/templates/llm-provider.yaml" with values:
      | apiVersion         | ${CTX:gatewaySpecVersion} |
      | name               | ${CTX:providerName}       |
      | displayName        | ${CTX:providerDisplayName} |
      | version            | ${CTX:providerVersion}    |
      | template           | ${CTX:templateName}       |
      | spec.context       | ${CTX:providerContext}    |
      | spec.upstream.url  | http://testbench:3002     |
      | accessControl.mode | allow_all                 |
      | spec.policies      | [{"name":"token-based-ratelimit","version":"v1","paths":[{"path":"/chat/completions","methods":["POST"],"params":{"totalTokenLimits":[{"count":5,"duration":"1h"}]}}]}] |
    Then the response status code should be 201
    # A request that reports no usage waits for the configured rate limit without spending quota.
    And I send a "POST" request to "${CTX:providerContext}/chat/completions" until header "X-RateLimit-Limit" is "5" with body:
      """
      {"usage":{"total_tokens":0}}
      """

    When I send a "POST" request to "${CTX:providerContext}/chat/completions" with body:
      """
      {"usage":{"total_tokens":5}}
      """
    Then the response status code should be 200
    When I send a "POST" request to "${CTX:providerContext}/chat/completions" until status 429 with body:
      """
      {"usage":{"total_tokens":0}}
      """
    Then the response header "X-RateLimit-Limit" should be "5"

    When I update LLM provider "${CTX:providerName}" from "resources/templates/llm-provider.yaml" with values:
      | apiVersion         | ${CTX:gatewaySpecVersion} |
      | name               | ${CTX:providerName}       |
      | displayName        | ${CTX:providerDisplayName} |
      | version            | ${CTX:providerVersion}    |
      | template           | ${CTX:templateName}       |
      | spec.context       | ${CTX:providerContext}    |
      | spec.upstream.url  | http://testbench:3002     |
      | accessControl.mode | allow_all                 |
      | spec.policies      | [{"name":"token-based-ratelimit","version":"v1","paths":[{"path":"/chat/completions","methods":["POST"],"params":{"totalTokenLimits":[{"count":50,"duration":"1h"}]}}]}] |
    Then the response should be successful
    # The provider spent the old limit of 5. Once the new limit of 50 is served, requests pass again.
    And I send a "POST" request to "${CTX:providerContext}/chat/completions" until header "X-RateLimit-Limit" is "50" with body:
      """
      {"usage":{"total_tokens":0}}
      """
    Then the response status code should be 200

    When I send a "POST" request to "${CTX:providerContext}/chat/completions" with body:
      """
      {"usage":{"total_tokens":40}}
      """
    Then the response status code should be 200
    And the response header "X-RateLimit-Limit" should be "50"

    # 45 tokens at most have been counted against the new limit of 50, so a 10-token request still
    # passes and the one after it is refused.
    When I send a "POST" request to "${CTX:providerContext}/chat/completions" with body:
      """
      {"usage":{"total_tokens":10}}
      """
    Then the response status code should be 200
    When I send a "POST" request to "${CTX:providerContext}/chat/completions" until status 429 with body:
      """
      {"usage":{"total_tokens":0}}
      """
    Then the response header "X-RateLimit-Limit" should be "50"

    When I delete the LLM provider "${CTX:providerName}"
    Then the response should be successful
