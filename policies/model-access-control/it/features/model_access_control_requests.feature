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
Feature: Model access control on request bodies
  As an API developer
  I want the policy to read the model the way the provider reads it, whatever the body looks like
  So that no body shape or encoding lets a denied model through

  Every provider uses the openai template, lists gpt-4o, falls back to model-fb and skips requests
  that cannot carry a model. A body in an encoding the gateway does not decode is covered by the
  model_access_control_encoding features, because gateway versions reject it at different points. A body that a provider could read differently from the policy is
  rejected, whatever onMissingModel says.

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

  Scenario Outline: A JSON body the provider could read another way is rejected
    When I send a "POST" request to "${CTX:providerContext}/chat/completions" with body:
      """
      <body>
      """
    Then the response should match the expected error response "model-access-control-invalid-model"
    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:providerName}/chat/completions"
    Then the JSON response field "body" should contain "ready"
    When I delete the LLM provider "${CTX:providerName}"
    Then the response should be successful

    Examples:
      | case                 | body                                             |
      | no model             | {"messages":[]}                                  |
      | blank model          | {"model":"   ","messages":[]}                    |
      | number model         | {"model":4,"messages":[]}                        |
      | object model         | {"model":{"id":"gpt-4o"},"messages":[]}          |
      | repeated model key   | {"model":"gpt-4o","model":"o1"}                  |
      | model in two cases   | {"model":"gpt-4o","MODEL":"o1"}                  |
      | trailing data        | {"model":"gpt-4o"} {"model":"o1"}                |
      | top-level array      | [{"model":"gpt-4o"}]                             |
      | number out of range  | {"model":"gpt-4o","temperature":1e1000}          |
      | control character    | {"model":"gpt\u0001-4o","messages":[]}           |
      | invisible character  | {"model":"gpt-4o\u200b","messages":[]}           |

  Scenario: Encoded, mislabelled and binary bodies
    # Invalid UTF-8 and a byte order mark: rejected.
    When I set header "Content-Type" to "application/json"
    And I send a "POST" request to "${CTX:providerContext}/chat/completions" with the base64 body "eyJtb2RlbCI6ImdwdC00byIsIngiOiL/In0="
    Then the response should match the expected error response "model-access-control-invalid-model"
    When I send a "POST" request to "${CTX:providerContext}/chat/completions" with the base64 body "77u/eyJtb2RlbCI6ImdwdC00byJ9"
    Then the response should match the expected error response "model-access-control-invalid-model"

    # gzip is decoded before the policy. A denied model passes with the fallback. A body with no
    # model is rejected: had the policy seen the compressed bytes, it would have skipped them as
    # binary. The gateway compresses the body again before the upstream, so the capture cannot
    # show the rewritten model; the unit tests cover the rewrite.
    When I set header "Content-Encoding" to "gzip"
    And I send a "POST" request to "${CTX:providerContext}/chat/completions" with the base64 body "H4sIAAAAAAAC/6tWys1PSc1RslLKN1TSUcpNLS5OTE8tVrKKjq0FAPQLsG8cAAAA"
    Then the response status code should be 200
    When I send a "POST" request to "${CTX:providerContext}/chat/completions" with the base64 body "H4sIAAAAAAAAA6tWyk0tLk5MTy1WsoqOrQUAkcMwAA8AAAA="
    Then the response should match the expected error response "model-access-control-invalid-model"

    # JSON labelled as text is still read as JSON.
    When I reset the request
    And I set header "Content-Type" to "text/plain"
    And I send a "POST" request to "${CTX:providerContext}/chat/completions" with body:
      """
       {"model":"o1","messages":[{"role":"user","content":"as-text"}]}
      """
    Then the response status code should be 200
    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:providerName}/chat/completions"
    Then the JSON response field "body" should contain "model-fb"
    And the JSON response field "body" should contain "as-text"

    # A text body that is not JSON could still carry a model: not skipped.
    When I reset the request
    And I set header "Content-Type" to "text/plain"
    And I send a "POST" request to "${CTX:providerContext}/chat/completions" with body:
      """
      model=o1
      """
    Then the response should match the expected error response "model-access-control-invalid-model"

    # A binary body cannot carry a model: skipped and forwarded.
    When I reset the request
    And I set header "Content-Type" to "application/octet-stream"
    And I send a "POST" request to "${CTX:providerContext}/files" with the base64 body "AAFiaW5hcnktZmlsZQ=="
    Then the response status code should be 200
    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:providerName}/files"
    Then the response status code should be 200

    # A model of more than 1024 bytes: rejected.
    When I reset the request
    And I send a "POST" request to "${CTX:providerContext}/chat/completions" with body:
      """
      {"model":"xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"}
      """
    Then the response should match the expected error response "model-access-control-invalid-model"

    When I delete the LLM provider "${CTX:providerName}"
    Then the response should be successful

  Scenario: Form and multipart bodies are checked from their model field
    When I set header "Content-Type" to "application/x-www-form-urlencoded"
    And I send a "POST" request to "${CTX:providerContext}/audio/speech" with body:
      """
      language=en&model=other+model&x=1
      """
    Then the response status code should be 200
    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:providerName}/audio/speech"
    Then the JSON response field "body" should be "language=en&model=model-fb&x=1"
    When I send a "POST" request to "${CTX:providerContext}/audio/speech" with body:
      """
      model=whisper-1&model=other
      """
    Then the response should match the expected error response "model-access-control-invalid-model"
    # An encoded field name is the model field too, as the provider decodes it.
    When I send a "POST" request to "${CTX:providerContext}/audio/speech" with body:
      """
      mod%65l=other&input=encoded-key
      """
    Then the response status code should be 200
    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:providerName}/audio/speech"
    Then the JSON response field "body" should be "mod%65l=model-fb&input=encoded-key"

    When I reset the request
    And I set header "Content-Type" to "multipart/form-data; boundary=XB"
    And I send a "POST" request to "${CTX:providerContext}/audio/transcriptions" with body:
      """
      --XB
      Content-Disposition: form-data; name="file"; filename="a.wav"

      RIFF-data
      --XB
      Content-Disposition: form-data; name="model"

      other
      --XB--
      """
    Then the response status code should be 200
    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:providerName}/audio/transcriptions"
    Then the JSON response field "body" should contain "model-fb"
    And the JSON response field "body" should contain "RIFF-data"
    When I send a "POST" request to "${CTX:providerContext}/audio/transcriptions" with body:
      """
      --XB
      Content-Disposition: form-data; name="model"

      whisper-1
      --XB
      Content-Disposition: form-data; name="MODEL"

      other
      --XB--
      """
    Then the response should match the expected error response "model-access-control-invalid-model"

    # A multipart upload without a model part (POST /files) cannot carry a model: skipped.
    When I send a "POST" request to "${CTX:providerContext}/files" with body:
      """
      --XB
      Content-Disposition: form-data; name="purpose"

      batch
      --XB--
      """
    Then the response status code should be 200

    When I delete the LLM provider "${CTX:providerName}"
    Then the response should be successful

  Scenario Outline: A form the provider could read another way is rejected
    When I set header "Content-Type" to "<contentType>"
    And I send a "POST" request to "${CTX:providerContext}/audio/transcriptions" with the base64 body "<body>"
    Then the response should match the expected error response "model-access-control-invalid-model"
    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:providerName}/audio/transcriptions"
    Then the response status code should be 204
    When I delete the LLM provider "${CTX:providerName}"
    Then the response should be successful

    Examples:
      | case                         | contentType                       | body |
      | bad escape in a form         | application/x-www-form-urlencoded | bW9kZWw9JXp6 |
      | semicolon in a form value    | application/x-www-form-urlencoded | bW9kZWw9d2hpc3Blci0xO3g9MQ== |
      | bracket key in a form        | application/x-www-form-urlencoded | bW9kZWxbXT1vdGhlciZtb2RlbD13aGlzcGVyLTE= |
      | multipart without a boundary | multipart/form-data               | bW9kZWw9d2hpc3Blci0x |
      | multipart without parts      | multipart/form-data; boundary=XB  | bm8gcGFydHMgaGVyZQ0K |
      | multipart bracket name       | multipart/form-data; boundary=XB  | LS1YQg0KQ29udGVudC1EaXNwb3NpdGlvbjogZm9ybS1kYXRhOyBuYW1lPSJtb2RlbFtdIg0KDQpvdGhlcg0KLS1YQg0KQ29udGVudC1EaXNwb3NpdGlvbjogZm9ybS1kYXRhOyBuYW1lPSJtb2RlbCINCg0Kd2hpc3Blci0xDQotLVhCLS0NCg== |
      | multipart transfer encoding  | multipart/form-data; boundary=XB  | LS1YQg0KQ29udGVudC1EaXNwb3NpdGlvbjogZm9ybS1kYXRhOyBuYW1lPSJtb2RlbCINCkNvbnRlbnQtVHJhbnNmZXItRW5jb2Rpbmc6IGJhc2U2NA0KDQpkMmhwYzNCbGNpMHgNCi0tWEItLQ0K |
      | multipart two model parts    | multipart/form-data; boundary=XB  | LS1YQg0KQ29udGVudC1EaXNwb3NpdGlvbjogZm9ybS1kYXRhOyBuYW1lPSJtb2RlbCINCg0Kd2hpc3Blci0xDQotLVhCDQpDb250ZW50LURpc3Bvc2l0aW9uOiBmb3JtLWRhdGE7IG5hbWU9Im1vZGVsIg0KDQpvdGhlcg0KLS1YQi0tDQo= |
      | multipart with only the end  | multipart/form-data; boundary=XB  | LS1YQi0tDQo= |
      | multipart RFC 2231 name      | multipart/form-data; boundary=XB  | LS1YQg0KQ29udGVudC1EaXNwb3NpdGlvbjogZm9ybS1kYXRhOyBuYW1lKj11dGYtOCcnbW9kZWwNCg0Kb3RoZXINCi0tWEItLQ0K |
      | multipart attachment part    | multipart/form-data; boundary=XB  | LS1YQg0KQ29udGVudC1EaXNwb3NpdGlvbjogYXR0YWNobWVudDsgbmFtZT0ibW9kZWwiDQoNCm90aGVyDQotLVhCLS0NCg== |
      | JSON in UTF-16               | application/json                  | /v8AewAiAG0AbwBkAGUAbAAiADoAIgBnAHAAdAAtADQAbwAiAH0= |
