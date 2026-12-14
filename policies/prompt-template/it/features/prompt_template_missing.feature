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
Feature: Prompt template missing templates and placeholders
  As an API developer
  I want to choose what happens when a reference names no known template or leaves a placeholder empty
  So that clients get either a clear error or a predictable prompt

  # Two parameters decide what happens when a reference cannot be fully resolved:
  #   onMissingTemplate       - the reference names a template that is not configured.
  #                             "error" (the default) rejects the request; "passthrough" leaves
  #                             the reference in the body as it is.
  #   onUnresolvedPlaceholder - a placeholder of the template gets no value from the query string.
  #                             "keep" (the default) leaves [[name]] in the text, "empty" removes
  #                             it, and "error" rejects the request.
  #
  # A rejected request gets a 500 with a {"type":"PROMPT_TEMPLATE_ERROR","message":"..."} body
  # from the policy, and must not reach the backend. Those scenarios use the testbench capture
  # service as the backend. It keeps the last request it received on each path, and a test can ask
  # for it later. Each of them first sends a valid request until it is resolved and reaches capture,
  # which shows the policy is loaded, and then sends each failing request once. Afterwards capture
  # must still hold the valid request: a forwarded failing request would have replaced it.
  # They wait on the valid request, not a failing one: while a route is new, the gateway itself
  # answers 500 until the policy is loaded, so a 500 alone does not show the policy is running.
  # Capture's memory is shared by all scenarios in the block, so each scenario uses its own path.
  #
  # The scenarios where the request succeeds use the testbench echo service
  # (http://testbench:3002), which replies with the request it received: "data" holds the body
  # exactly as text, and "json" holds it parsed.

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"
    And I resolve the "capture" service URL at "" and store it as "captureUpstream"

  # PT33, PT34, PT36: With onMissingTemplate left at its default (error), a reference to a
  # template that is not configured fails the whole request. Three requests fail: an unknown name,
  # which must match the recorded error response; the configured name in a different case, because
  # template names are case-sensitive; and a body with one known and one unknown reference, where
  # the known one must not be forwarded half-resolved. None of them may reach the backend.
  Scenario: Reject a request that references an unknown template
    Given I generate a unique value from "pt-unknown" and store it as "apiName"
    And I generate a unique API version from "pt-unknown" and store it as "apiVersion"
    And I generate a unique API context from "/pt-unknown" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}                                                                                                                                                      |
      | name                   | ${CTX:apiName}                                                                                                                                                                 |
      | spec.displayName       | ${CTX:apiName}                                                                                                                                                                 |
      | spec.version           | ${CTX:apiVersion}                                                                                                                                                              |
      | spec.context           | ${CTX:apiContext}/$version                                                                                                                                                     |
      | spec.upstream.main.url | ${CTX:captureUpstream}                                                                                                                                                         |
      | spec.operations        | [{"method":"POST","path":"/pt-unknown/complete","policies":[{"name":"prompt-template","version":"v1","params":{"templates":[{"name":"existing","template":"This exists"}]}}]}] |
    Then the resource creation response should indicate successful deployment

    # Valid request first: it is resolved and forwarded, so the policy is loaded.
    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/pt-unknown/complete" until status 200 with body:
      """
      {"prompt":"template://existing"}
      """
    And I send a "GET" request to the "capture" service at "/test/captured?path=/pt-unknown/complete" until status 200
    Then the JSON response field "body" should be:
      """
      {"prompt":"This exists"}
      """

    # An unknown name.
    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/pt-unknown/complete" with body:
      """
      {"prompt":"template://nonexistent?param=value"}
      """
    Then the response should match the expected error response "prompt-template-template-not-found"

    # The configured name in a different case.
    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/pt-unknown/complete" with body:
      """
      {"prompt":"template://Existing"}
      """
    Then the response status code should be 500
    And the JSON response field "type" should be "PROMPT_TEMPLATE_ERROR"
    And the JSON response field "message" should be:
      """
      Error resolving templates: template "Existing" not found
      """

    # One known and one unknown reference in the same body.
    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/pt-unknown/complete" with body:
      """
      {"prompt":"template://existing and template://missing?x=1"}
      """
    Then the response status code should be 500
    And the JSON response field "type" should be "PROMPT_TEMPLATE_ERROR"
    And the JSON response field "message" should be:
      """
      Error resolving templates: template "missing" not found
      """

    # Capture still holds the valid request: none of the failing ones reached the backend.
    When I send a "GET" request to the "capture" service at "/test/captured?path=/pt-unknown/complete"
    Then the response status code should be 200
    And the JSON response field "body" should be:
      """
      {"prompt":"This exists"}
      """

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/pt-unknown/complete" until status 404

  # PT35, PT37: With onMissingTemplate set to passthrough, an unknown reference is not an error:
  # it reaches the backend as it was sent. The first request holds a known and an unknown
  # reference; the known one is resolved and the unknown one is left in place. That also shows
  # the policy runs on this route, so the second request, which holds only an unknown reference,
  # cannot pass just because nothing touched the body.
  Scenario: Forward an unknown template reference unchanged with passthrough
    Given I generate a unique value from "pt-passthrough" and store it as "apiName"
    And I generate a unique API version from "pt-passthrough" and store it as "apiVersion"
    And I generate a unique API context from "/pt-passthrough" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}                                                                                                                                                                              |
      | name                   | ${CTX:apiName}                                                                                                                                                                                         |
      | spec.displayName       | ${CTX:apiName}                                                                                                                                                                                         |
      | spec.version           | ${CTX:apiVersion}                                                                                                                                                                                      |
      | spec.context           | ${CTX:apiContext}/$version                                                                                                                                                                             |
      | spec.upstream.main.url | http://testbench:3002                                                                                                                                                                                  |
      | spec.operations        | [{"method":"POST","path":"/complete","policies":[{"name":"prompt-template","version":"v1","params":{"templates":[{"name":"greet","template":"Hello [[name]]."}],"onMissingTemplate":"passthrough"}}]}] |
    Then the resource creation response should indicate successful deployment

    # A known and an unknown reference: only the known one is resolved.
    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/complete" until status 200 with body:
      """
      {"prompt":"template://greet?name=Ann and template://missing?x=1"}
      """
    Then the JSON response field "data" should be:
      """
      {"prompt":"Hello Ann. and template://missing?x=1"}
      """

    # Only an unknown reference: the body arrives unchanged.
    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/complete" with body:
      """
      {"prompt":"template://missing?x=1"}
      """
    Then the response status code should be 200
    And the JSON response field "data" should be:
      """
      {"prompt":"template://missing?x=1"}
      """

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/complete" until status 404

  # PT18, PT38, PT39, PT42: The template has two placeholders, [[text]] and [[lang]]. In most cases
  # the reference fills only [[text]], so [[text]] being replaced shows the policy ran, and [[lang]]
  # shows what the setting does with a placeholder that gets no value. Left out of the
  # configuration or set to "keep", [[lang]] reaches the backend as it is; set to "empty", it is
  # removed. The last case, a reference with no query string at all (the placeholder half of PT18),
  # leaves both placeholders as they are. The setting column is added to the policy's params as it
  # is, so an empty cell means it is not set.
  Scenario Outline: Keep or remove a placeholder that gets no value (<case>)
    Given I generate a unique value from "pt-unfilled-<key>" and store it as "apiName"
    And I generate a unique API version from "pt-unfilled-<key>" and store it as "apiVersion"
    And I generate a unique API context from "/pt-unfilled-<key>" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}                                                                                                                                                                    |
      | name                   | ${CTX:apiName}                                                                                                                                                                               |
      | spec.displayName       | ${CTX:apiName}                                                                                                                                                                               |
      | spec.version           | ${CTX:apiVersion}                                                                                                                                                                            |
      | spec.context           | ${CTX:apiContext}/$version                                                                                                                                                                   |
      | spec.upstream.main.url | http://testbench:3002                                                                                                                                                                        |
      | spec.operations        | [{"method":"POST","path":"/complete","policies":[{"name":"prompt-template","version":"v1","params":{"templates":[{"name":"tr","template":"Translate [[text]] into [[lang]]."}]<setting>}}]}] |
    Then the resource creation response should indicate successful deployment

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/complete" until status 200 with body:
      """
      {"prompt":"<reference>"}
      """
    Then the JSON response field "data" should be:
      """
      {"prompt":"<forwarded>"}
      """

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/complete" until status 404

    Examples:
      | case                     | key      | setting                            | reference                | forwarded                         |
      | not set, keep by default | default  |                                    | template://tr?text=Hello | Translate Hello into [[lang]].    |
      | keep                     | keep     | ,"onUnresolvedPlaceholder":"keep"  | template://tr?text=Hello | Translate Hello into [[lang]].    |
      | empty                    | empty    | ,"onUnresolvedPlaceholder":"empty" | template://tr?text=Hello | Translate Hello into .            |
      | not set, no query string | no-query |                                    | template://tr            | Translate [[text]] into [[lang]]. |

  # PT40, PT41, PT42: With onUnresolvedPlaceholder set to error, a placeholder that gets no value
  # fails the request, and the message names every such placeholder once, in sorted order. The
  # template uses [[y]] twice and before [[x]]. A request with no value for either must list
  # "x,y"; one that fills only x must list "y". Neither may reach the backend.
  Scenario: Reject a request that leaves a placeholder without a value
    Given I generate a unique value from "pt-unfilled-error" and store it as "apiName"
    And I generate a unique API version from "pt-unfilled-error" and store it as "apiVersion"
    And I generate a unique API context from "/pt-unfilled-error" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}                                                                                                                                                                                                                          |
      | name                   | ${CTX:apiName}                                                                                                                                                                                                                                     |
      | spec.displayName       | ${CTX:apiName}                                                                                                                                                                                                                                     |
      | spec.version           | ${CTX:apiVersion}                                                                                                                                                                                                                                  |
      | spec.context           | ${CTX:apiContext}/$version                                                                                                                                                                                                                         |
      | spec.upstream.main.url | ${CTX:captureUpstream}                                                                                                                                                                                                                             |
      | spec.operations        | [{"method":"POST","path":"/pt-unfilled-error/complete","policies":[{"name":"prompt-template","version":"v1","params":{"templates":[{"name":"cmp","template":"Compare [[y]] with [[x]], then [[y]] again."}],"onUnresolvedPlaceholder":"error"}}]}] |
    Then the resource creation response should indicate successful deployment

    # Valid request first: both placeholders get a value, so it is resolved and forwarded.
    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/pt-unfilled-error/complete" until status 200 with body:
      """
      {"prompt":"template://cmp?x=1&y=2"}
      """
    And I send a "GET" request to the "capture" service at "/test/captured?path=/pt-unfilled-error/complete" until status 200
    Then the JSON response field "body" should be:
      """
      {"prompt":"Compare 2 with 1, then 2 again."}
      """

    # No value for either placeholder: both are named, once each, in sorted order.
    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/pt-unfilled-error/complete" with body:
      """
      {"prompt":"template://cmp?z=0"}
      """
    Then the response status code should be 500
    And the JSON response field "type" should be "PROMPT_TEMPLATE_ERROR"
    And the JSON response field "message" should be:
      """
      Error resolving templates: unresolved placeholders in template "cmp": x,y
      """

    # A value for x only: only y is named.
    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/pt-unfilled-error/complete" with body:
      """
      {"prompt":"template://cmp?x=1"}
      """
    Then the response status code should be 500
    And the JSON response field "type" should be "PROMPT_TEMPLATE_ERROR"
    And the JSON response field "message" should be:
      """
      Error resolving templates: unresolved placeholders in template "cmp": y
      """

    # Capture still holds the valid request: neither failing one reached the backend.
    When I send a "GET" request to the "capture" service at "/test/captured?path=/pt-unfilled-error/complete"
    Then the response status code should be 200
    And the JSON response field "body" should be:
      """
      {"prompt":"Compare 2 with 1, then 2 again."}
      """

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/pt-unfilled-error/complete" until status 404
