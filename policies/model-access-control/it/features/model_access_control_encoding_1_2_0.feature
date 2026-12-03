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

@model-access-control
Feature: Model access control on bodies the gateway does not decode (gateway 1.2.0)
  As an API developer
  I want a body in an encoding the gateway does not decode never to reach the upstream
  So that a compressed body cannot hide a denied model

  Gateway 1.2.0 hands the policy the encoded bytes. The policy cannot read them, so it rejects
  the request, even with onMissingModel skip.

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"
    And I resolve the "capture" service URL at "" and store it as "captureUpstream"
    And I generate a unique resource name from "mac-body-provider" and store it as "providerName"
    And I generate a unique value from "mac-body-provider" and store it as "providerDisplayName"
    And I generate a unique API version from "mac-body-provider" and store it as "providerVersion"
    And I generate a unique API context from "/mac-body-provider" and store it as "providerContext"
    When I create LLM provider from "resources/templates/llm-provider.yaml" with values:
      | apiVersion          | ${CTX:gatewaySpecVersion}                  |
      | name                | ${CTX:providerName}                        |
      | displayName         | ${CTX:providerDisplayName}                 |
      | version             | ${CTX:providerVersion}                     |
      | template            | openai                                     |
      | spec.context        | ${CTX:providerContext}                     |
      | spec.upstream.url   | ${CTX:captureUpstream}/${CTX:providerName} |
      | accessControl.mode  | allow_all                                  |
      | spec.globalPolicies | [{"name":"model-access-control","version":"v0","params":{"models":["gpt-4o","whisper-1","model-fb"],"onMissingModel":"skip","fallback":{"model":"model-fb"}}}] |
    Then the response status code should be 201
    When I send a "POST" request to "${CTX:providerContext}/chat/completions" until status 200 with body:
      """
      {"model":"gpt-4o","messages":[{"role":"user","content":"ready"}]}
      """

  Scenario: The policy rejects a body in an encoding the gateway does not decode
    When I set header "Content-Type" to "application/octet-stream"
    And I set header "Content-Encoding" to "compress"
    And I send a "POST" request to "${CTX:providerContext}/uploads" with the base64 body "AAFiaW5hcnktZmlsZQ=="
    Then the response should match the expected error response "model-access-control-invalid-model"
    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:providerName}/uploads"
    Then the response status code should be 204
    When I delete the LLM provider "${CTX:providerName}"
    Then the response should be successful
