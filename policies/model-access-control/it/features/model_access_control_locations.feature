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
Feature: Model access control on header, query and resource-mapped locations
  As an API developer
  I want the policy to read the model wherever a custom provider template says it is
  So that a provider that takes the model in a header or the query string is checked too

  The custom template reads the model from the X-Model header. Its resource mappings read it from
  the model query parameter under /v2/*, from the body on /v2/body, and keep the header on
  /v2/tokens, which overrides only token locations. The provider lists m-allowed and m-fb and falls
  back to m-fb. A second template reads the model from a nested body field, from an array item
  under /a/*, from a path segment after a lookbehind under /m/*, and from a capture group under /g/*.

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"
    And I resolve the "capture" service URL at "" and store it as "captureUpstream"
    And I generate a unique resource name from "mac-loc-template" and store it as "templateName"
    And I generate a unique value from "mac-loc-template" and store it as "templateDisplayName"
    And I generate a unique resource name from "mac-loc-provider" and store it as "providerName"
    And I generate a unique value from "mac-loc-provider" and store it as "providerDisplayName"
    And I generate a unique API version from "mac-loc-provider" and store it as "providerVersion"
    And I generate a unique API context from "/mac-loc-provider" and store it as "providerContext"
    When I create LLM provider template from "resources/templates/llm-provider-template.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}                       |
      | name                   | ${CTX:templateName}                             |
      | displayName            | ${CTX:templateDisplayName}                      |
      | spec.requestModel      | {"location":"header","identifier":"x-model"}    |
      | spec.resourceMappings  | {"resources":[{"resource":"/v2/*","requestModel":{"location":"queryParam","identifier":"model"}},{"resource":"/v2/body","requestModel":{"location":"payload","identifier":"$.model"}},{"resource":"/v2/tokens","promptTokens":{"location":"payload","identifier":"$.usage.prompt_tokens"}}]} |
    Then the response status code should be 201
    When I create LLM provider from "resources/templates/llm-provider.yaml" with values:
      | apiVersion          | ${CTX:gatewaySpecVersion}                  |
      | name                | ${CTX:providerName}                        |
      | displayName         | ${CTX:providerDisplayName}                 |
      | version             | ${CTX:providerVersion}                     |
      | template            | ${CTX:templateName}                        |
      | spec.context        | ${CTX:providerContext}                     |
      | spec.upstream.url   | ${CTX:captureUpstream}/${CTX:providerName} |
      | accessControl.mode  | allow_all                                  |
      | spec.globalPolicies | [{"name":"model-access-control","version":"v0","params":{"models":["m-allowed","m-fb"],"fallback":{"model":"m-fb"}}}] |
    Then the response status code should be 201
    When I set header "X-Model" to "m-allowed"
    And I send a "POST" request to "${CTX:providerContext}/chat/completions" until status 200 with body:
      """
      {"messages":[{"role":"user","content":"ready"}]}
      """

  Scenario: The model is read from a header, and a denied one is replaced in the header
    # A listed model passes with the header unchanged.
    When I send a "POST" request to "${CTX:providerContext}/chat/completions" with body:
      """
      {"messages":[{"role":"user","content":"header-listed"}]}
      """
    Then the response status code should be 200
    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:providerName}/chat/completions"
    Then the JSON response field "headers.X-Model[0]" should be "m-allowed"
    And the JSON response field "body" should contain "header-listed"

    # A denied model is replaced by the fallback in the header.
    When I set header "X-Model" to "m-denied"
    And I send a "POST" request to "${CTX:providerContext}/chat/completions" with body:
      """
      {"messages":[{"role":"user","content":"header-denied"}]}
      """
    Then the response status code should be 200
    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:providerName}/chat/completions"
    Then the JSON response field "headers.X-Model[0]" should be "m-fb"
    And the JSON response field "body" should contain "header-denied"

    # A body that names another model than the header is rejected; the same model is fine.
    When I set header "X-Model" to "m-allowed"
    And I send a "POST" request to "${CTX:providerContext}/chat/completions" with body:
      """
      {"model":"m-other","messages":[]}
      """
    Then the response should match the expected error response "model-access-control-invalid-model"
    When I send a "POST" request to "${CTX:providerContext}/chat/completions" with body:
      """
      {"model":"m-allowed","messages":[{"role":"user","content":"header-and-body"}]}
      """
    Then the response status code should be 200
    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:providerName}/chat/completions"
    Then the JSON response field "body" should contain "header-and-body"

    # On a fallback the body model is replaced together with the header.
    When I set header "X-Model" to "m-denied"
    And I send a "POST" request to "${CTX:providerContext}/chat/completions" with body:
      """
      {"model":"m-denied","messages":[{"role":"user","content":"both-replaced"}]}
      """
    Then the response status code should be 200
    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:providerName}/chat/completions"
    Then the JSON response field "headers.X-Model[0]" should be "m-fb"
    And the JSON response field "body" should contain "m-fb"
    And the JSON response field "body" should contain "both-replaced"

    # No header: no model.
    When I reset the request
    And I send a "POST" request to "${CTX:providerContext}/chat/completions" with body:
      """
      {"messages":[]}
      """
    Then the response should match the expected error response "model-access-control-invalid-model"

    When I delete the LLM provider "${CTX:providerName}"
    Then the response should be successful
    When I delete the LLM provider template "${CTX:templateName}"
    Then the response should be successful

  Scenario: Resource mappings move the model to the query string or the body for some paths
    When I reset the request
    # /v2/*: the model is the query parameter. Percent-encoding is decoded before the check.
    And I send a "POST" request to "${CTX:providerContext}/v2/chat?model=m%2Dallowed&x=1" with body:
      """
      {"messages":[{"role":"user","content":"query-listed"}]}
      """
    Then the response status code should be 200
    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:providerName}/v2/chat"
    Then the JSON response field "query" should be "model=m%2Dallowed&x=1"

    # A denied model in the query is replaced; other parameters keep their place.
    When I send a "POST" request to "${CTX:providerContext}/v2/chat?x=1&model=m-denied" with body:
      """
      {"messages":[{"role":"user","content":"query-denied"}]}
      """
    Then the response status code should be 200
    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:providerName}/v2/chat"
    Then the JSON response field "query" should be "x=1&model=m-fb"

    # A '+' in the value is a space to some query parsers and a literal '+' to others: rejected.
    When I send a "POST" request to "${CTX:providerContext}/v2/chat?model=m+allowed" with body:
      """
      {"messages":[]}
      """
    Then the response should match the expected error response "model-access-control-invalid-model"

    # The path matches the /v2/* mapping only when case is ignored. An upstream that
    # ignores case would serve it, so it is rejected.
    When I set header "X-Model" to "m-allowed"
    And I send a "POST" request to "${CTX:providerContext}/V2/chat?model=m-denied" with body:
      """
      {"messages":[]}
      """
    Then the response should match the expected error response "model-access-control-invalid-model"
    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:providerName}/V2/chat"
    Then the response status code should be 204
    When I reset the request

    # No model parameter, or two of them: rejected.
    When I send a "POST" request to "${CTX:providerContext}/v2/chat?x=1" with body:
      """
      {"messages":[]}
      """
    Then the response should match the expected error response "model-access-control-invalid-model"
    When I send a "POST" request to "${CTX:providerContext}/v2/chat?model=m-allowed&model=m-denied" with body:
      """
      {"messages":[]}
      """
    Then the response should match the expected error response "model-access-control-invalid-model"

    # /v2/body: the exact mapping wins over /v2/* and reads the body.
    When I send a "POST" request to "${CTX:providerContext}/v2/body?model=m-denied" with body:
      """
      {"model":"m-denied","messages":[{"role":"user","content":"exact-body"}]}
      """
    Then the response status code should be 200
    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:providerName}/v2/body"
    Then the JSON response field "body" should contain "m-fb"
    And the JSON response field "body" should contain "exact-body"
    And the JSON response field "query" should be "model=m-denied"

    # /v2/tokens: the exact mapping sets no requestModel, so the template's header applies.
    When I set header "X-Model" to "m-denied"
    And I send a "POST" request to "${CTX:providerContext}/v2/tokens?model=m-allowed" with body:
      """
      {"messages":[{"role":"user","content":"exact-tokens"}]}
      """
    Then the response status code should be 200
    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:providerName}/v2/tokens"
    Then the JSON response field "headers.X-Model[0]" should be "m-fb"
    And the JSON response field "query" should be "model=m-allowed"

    When I delete the LLM provider "${CTX:providerName}"
    Then the response should be successful
    When I delete the LLM provider template "${CTX:templateName}"
    Then the response should be successful

  Scenario: Request-line edge cases, and fallbacks that cannot be written
    When I reset the request
    # Two models in one header, or a body model that is not a usable string next to a
    # header model: rejected.
    And I set header "X-Model" to "m-allowed, m-denied"
    And I send a "POST" request to "${CTX:providerContext}/chat/completions" with body:
      """
      {"messages":[]}
      """
    Then the response should match the expected error response "model-access-control-invalid-model"
    When I set header "X-Model" to "m-allowed"
    And I send a "POST" request to "${CTX:providerContext}/chat/completions" with body:
      """
      {"model":1,"messages":[]}
      """
    Then the response should match the expected error response "model-access-control-invalid-model"
    When I send a "POST" request to "${CTX:providerContext}/chat/completions" with body:
      """
      {"model":"   ","messages":[]}
      """
    Then the response should match the expected error response "model-access-control-invalid-model"

    # A path under /v2/* with no query string has no model.
    When I reset the request
    And I send a "POST" request to "${CTX:providerContext}/v2/chat" with body:
      """
      {"messages":[]}
      """
    Then the response should match the expected error response "model-access-control-invalid-model"

    # A long denied name falls back; analytics cut it at a character boundary.
    When I send a "POST" request to "${CTX:providerContext}/v2/body" with body:
      """
      {"model":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaé-long","messages":[{"role":"user","content":"long-name"}]}
      """
    Then the response status code should be 200
    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:providerName}/v2/body"
    Then the JSON response field "body" should contain "m-fb"
    And the JSON response field "body" should contain "long-name"

    # A second provider on the same template: a mapping that inserts a capture group,
    # the same mapping when the group is empty, and a fixed target with a comma, which
    # a header cannot hold.
    Given I generate a unique resource name from "mac-loc-provider-2" and store it as "provider2Name"
    And I generate a unique value from "mac-loc-provider-2" and store it as "provider2DisplayName"
    And I generate a unique API version from "mac-loc-provider-2" and store it as "provider2Version"
    And I generate a unique API context from "/mac-loc-provider-2" and store it as "provider2Context"
    When I create LLM provider from "resources/templates/llm-provider.yaml" with values:
      | apiVersion          | ${CTX:gatewaySpecVersion}                   |
      | name                | ${CTX:provider2Name}                        |
      | displayName         | ${CTX:provider2DisplayName}                 |
      | version             | ${CTX:provider2Version}                     |
      | template            | ${CTX:templateName}                         |
      | spec.context        | ${CTX:provider2Context}                     |
      | spec.upstream.url   | ${CTX:captureUpstream}/${CTX:provider2Name} |
      | accessControl.mode  | allow_all                                   |
      | spec.globalPolicies | [{"name":"model-access-control","version":"v0","params":{"models":["m-allowed"],"fallback":{"mappings":[{"fromPattern":"x-(.*)","to":"$1"},{"fromPattern":"c-.*","to":"m-a,m-b"}]}}}] |
    Then the response status code should be 201
    When I set header "X-Model" to "x-m-allowed"
    And I send a "POST" request to "${CTX:provider2Context}/chat/completions" until status 200 with body:
      """
      {"messages":[{"role":"user","content":"capture-group"}]}
      """
    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:provider2Name}/chat/completions"
    Then the JSON response field "headers.X-Model[0]" should be "m-allowed"
    And the JSON response field "body" should contain "capture-group"
    When I set header "X-Model" to "x-"
    And I send a "POST" request to "${CTX:provider2Context}/chat/completions" with body:
      """
      {"messages":[{"role":"user","content":"empty-group"}]}
      """
    Then the response should match the expected error response "model-access-control-configuration-error"
    When I set header "X-Model" to "c-1"
    And I send a "POST" request to "${CTX:provider2Context}/chat/completions" with body:
      """
      {"messages":[{"role":"user","content":"comma-target"}]}
      """
    Then the response should match the expected error response "model-access-control-configuration-error"
    # Neither reached the provider.
    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:provider2Name}/chat/completions"
    Then the JSON response field "body" should contain "capture-group"

    When I delete the LLM provider "${CTX:provider2Name}"
    Then the response should be successful
    When I delete the LLM provider "${CTX:providerName}"
    Then the response should be successful
    When I delete the LLM provider template "${CTX:templateName}"
    Then the response should be successful

  Scenario: A nested body field and a path segment after a lookbehind
    When I generate a unique resource name from "mac-loc-nested" and store it as "nestedTemplateName"
    And I generate a unique value from "mac-loc-nested" and store it as "nestedTemplateDisplayName"
    And I generate a unique resource name from "mac-loc-nested-provider" and store it as "nestedProviderName"
    And I generate a unique value from "mac-loc-nested-provider" and store it as "nestedProviderDisplayName"
    And I generate a unique API version from "mac-loc-nested-provider" and store it as "nestedProviderVersion"
    And I generate a unique API context from "/mac-loc-nested-provider" and store it as "nestedProviderContext"
    And I create LLM provider template from "resources/templates/llm-provider-template.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}                             |
      | name                   | ${CTX:nestedTemplateName}                             |
      | displayName            | ${CTX:nestedTemplateDisplayName}                      |
      | spec.requestModel      | {"location":"payload","identifier":"$.request.model"} |
      | spec.resourceMappings  | {"resources":[{"resource":"/m/*","requestModel":{"location":"pathParam","identifier":"(?<=\\\\/[m]/)[^/]+"}},{"resource":"/g/*","requestModel":{"location":"pathParam","identifier":"models/([^/:]+)"}},{"resource":"/a/*","requestModel":{"location":"payload","identifier":"$.items[1].model"}}]} |
    Then the response status code should be 201
    When I create LLM provider from "resources/templates/llm-provider.yaml" with values:
      | apiVersion          | ${CTX:gatewaySpecVersion}                        |
      | name                | ${CTX:nestedProviderName}                        |
      | displayName         | ${CTX:nestedProviderDisplayName}                 |
      | version             | ${CTX:nestedProviderVersion}                     |
      | template            | ${CTX:nestedTemplateName}                        |
      | spec.context        | ${CTX:nestedProviderContext}                     |
      | spec.upstream.url   | ${CTX:captureUpstream}/${CTX:nestedProviderName} |
      | accessControl.mode  | allow_all                                        |
      | spec.globalPolicies | [{"name":"model-access-control","version":"v0","params":{"models":["m-allowed","m:listed","m-fb"],"fallback":{"model":"m-fb"}}}] |
    Then the response status code should be 201

    # The nested field is read and replaced; the rest of the body keeps its bytes.
    When I reset the request
    And I send a "POST" request to "${CTX:nestedProviderContext}/run" until status 200 with body:
      """
      {"request":{"model":"m-allowed","n":[1,true,null,{"a":"x"}]},"tag":"nested-ready"}
      """
    When I send a "POST" request to "${CTX:nestedProviderContext}/run" with body:
      """
      {"request":{"opts":[1.5,false,{"k":[]}],"model":"m-denied"},"tag":"nested-denied"}
      """
    Then the response status code should be 200
    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:nestedProviderName}/run"
    Then the JSON response field "body" should contain "m-fb"
    And the JSON response field "body" should contain "nested-denied"
    When I send a "POST" request to "${CTX:nestedProviderContext}/run" with body:
      """
      {"request":{"n":1},"model":"m-allowed"}
      """
    Then the response should match the expected error response "model-access-control-invalid-model"

    # /m/*: the model is the path segment after /m/. Escapes are decoded before the check.
    When I send a "POST" request to "${CTX:nestedProviderContext}/m/m%3Alisted/invoke" with body:
      """
      {"tag":"path-encoded"}
      """
    Then the response status code should be 200
    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:nestedProviderName}/m/m%3Alisted/invoke"
    Then the JSON response field "body" should contain "path-encoded"
    When I send a "POST" request to "${CTX:nestedProviderContext}/m/m%3Adenied/invoke" with body:
      """
      {"tag":"path-denied"}
      """
    Then the response status code should be 200
    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:nestedProviderName}/m/m-fb/invoke"
    Then the JSON response field "body" should contain "path-denied"
    # An encoded slash stays part of the segment, so the model is "m-allowed/x", which is not
    # listed: it is replaced by the fallback.
    When I send a "POST" request to "${CTX:nestedProviderContext}/m/m-allowed%2Fx/invoke" with body:
      """
      {"tag":"path-slash"}
      """
    Then the response status code should be 200
    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:nestedProviderName}/m/m-fb/invoke"
    Then the JSON response field "body" should contain "path-slash"
    # Some servers drop ";name=value" from a segment and would read another model: rejected.
    When I send a "POST" request to "${CTX:nestedProviderContext}/m/m-allowed;v=m-denied/invoke" with body:
      """
      {"tag":"path-matrix"}
      """
    Then the response should match the expected error response "model-access-control-invalid-model"

    # /g/*: the model is the expression's capture group.
    When I send a "POST" request to "${CTX:nestedProviderContext}/g/models/m-allowed:run" with body:
      """
      {"tag":"group-listed"}
      """
    Then the response status code should be 200
    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:nestedProviderName}/g/models/m-allowed:run"
    Then the JSON response field "body" should contain "group-listed"
    When I send a "POST" request to "${CTX:nestedProviderContext}/g/models/m-denied:run" with body:
      """
      {"tag":"group-denied"}
      """
    Then the response status code should be 200
    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:nestedProviderName}/g/models/m-fb:run"
    Then the JSON response field "body" should contain "group-denied"

    # /g/*: the path names a model the expression cannot read (an empty name): rejected.
    When I send a "POST" request to "${CTX:nestedProviderContext}/g/models/:run" with body:
      """
      {"tag":"group-unreadable"}
      """
    Then the response should match the expected error response "model-access-control-invalid-model"

    # /a/*: the model is in the second array item, and only that item is replaced.
    When I send a "POST" request to "${CTX:nestedProviderContext}/a/run" with body:
      """
      {"items":[{"model":"m-other"},{"model":"m-denied"}],"tag":"array-denied"}
      """
    Then the response status code should be 200
    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:nestedProviderName}/a/run"
    Then the JSON response field "body" should contain "m-other"
    And the JSON response field "body" should contain "m-fb"
    And the JSON response field "body" should contain "array-denied"
    When I send a "POST" request to "${CTX:nestedProviderContext}/a/run" with body:
      """
      {"items":[{"model":"m-allowed"}]}
      """
    Then the response should match the expected error response "model-access-control-invalid-model"

    When I delete the LLM provider "${CTX:nestedProviderName}"
    Then the response should be successful
    When I delete the LLM provider template "${CTX:nestedTemplateName}"
    Then the response should be successful
