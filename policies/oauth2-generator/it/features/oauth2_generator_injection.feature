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

@oauth2-generator
Feature: OAuth2 generator credential injection
  As an API developer
  I want the gateway to put my backend's credential in the header I chose
  So that my backend receives exactly the credential it expects

  # The backend is the testbench service at port 3000, which replies with the request it
  # received, so a scenario reads the headers the backend got from the client's response.
  #
  # The token endpoint is the testbench oauth2 service. Its /debug/stats lists every token
  # request it received in "history", with the token it issued, so a scenario can compare the
  # header the backend got with that token. The Background clears that list. The service issues
  # tokens that live 300 seconds by default, which is no longer than the policy's default
  # 5-minute expiry buffer, so a scenario that needs the token reused asks for a longer life by
  # adding ?ttl=3600 to the token endpoint.
  #
  # The Background's basic auth also sends an Authorization header to the API. A scenario that
  # checks a header is absent, or sends its own Authorization header, clears the client's headers
  # first and authenticates again before deleting the API.

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"
    And I resolve the "oauth2" service URL at "/oauth2/token" and store it as "oauthTokenEndpoint"
    And I send a "POST" request to the "oauth2" service at "/debug/reset" with body:
      """
      {}
      """

  # OG01, OG19: Only bearerToken is configured. The API is accepted, and every request reaches
  # the backend with "Authorization: Bearer <that token>", the same value each time. The token
  # endpoint gets no request at all.
  Scenario: Inject a static bearer token on every request without calling the token endpoint
    Given I generate a unique resource name from "og-static" and store it as "apiName"
    And I generate a unique API version from "og-static" and store it as "apiVersion"
    And I generate a unique API context from "/og-static" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000      |
      | spec.operations        | [{"method":"GET","path":"/data","policies":[{"name":"oauth2-generator","version":"v0","params":{"bearerToken":"og-static-token-xyz"}}]}] |
    Then the resource creation response should indicate successful deployment

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/data" until status 200
    Then the response should contain echoed header "Authorization" with value "Bearer og-static-token-xyz"
    When I send 3 "GET" requests to "${CTX:apiContext}/${CTX:apiVersion}/data"
    Then the response status code should be 200
    And the response should contain echoed header "Authorization" with value "Bearer og-static-token-xyz"

    When I send a "GET" request to the "oauth2" service at "/debug/stats"
    Then the JSON response field "tokenRequestCount" should be 0

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/data" until status 404

  # OG15: With headerName and valuePrefix left out, the backend must receive the token the token
  # endpoint issued, as "Authorization: Bearer <token>". The token is read from the token
  # endpoint's history after the first request; the second request is served from the cache and
  # must carry that same token.
  Scenario: Inject the generated token as an Authorization Bearer header by default
    Given I generate a unique resource name from "og-default-header" and store it as "apiName"
    And I generate a unique API version from "og-default-header" and store it as "apiVersion"
    And I generate a unique API context from "/og-default-header" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000      |
      | spec.operations        | [{"method":"GET","path":"/data","policies":[{"name":"oauth2-generator","version":"v0","params":{"tokenEndpoint":"${CTX:oauthTokenEndpoint}?ttl=3600","clientId":"test-client","clientSecret":"test-secret"}}]}] |
    Then the resource creation response should indicate successful deployment

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/data" until status 200
    And I send a "GET" request to the "oauth2" service at "/debug/stats"
    Then the JSON response field "tokenRequestCount" should be 1
    And I store the JSON response field "history[0].token" as "issuedToken"

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/data"
    Then the response status code should be 200
    And the response should contain echoed header "Authorization" with value "Bearer ${CTX:issuedToken}"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/data" until status 404

  # OG16, OG17: The token goes into X-Upstream-Token instead of Authorization, with a custom
  # prefix or with none. With an empty prefix the header must hold the raw token, with no space
  # in front. The client sends no Authorization header, and the backend must not receive one, so
  # the policy wrote only the configured header.
  Scenario Outline: Inject the generated token into a custom header (<case>)
    Given I generate a unique resource name from "og-custom-header-<key>" and store it as "apiName"
    And I generate a unique API version from "og-custom-header-<key>" and store it as "apiVersion"
    And I generate a unique API context from "/og-custom-header-<key>" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000      |
      | spec.operations        | [{"method":"GET","path":"/data","policies":[{"name":"oauth2-generator","version":"v0","params":{"tokenEndpoint":"${CTX:oauthTokenEndpoint}?ttl=3600","clientId":"test-client","clientSecret":"test-secret","headerName":"X-Upstream-Token","valuePrefix":"<prefix>"}}]}] |
    Then the resource creation response should indicate successful deployment

    Given I clear all headers
    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/data" until status 200
    And I send a "GET" request to the "oauth2" service at "/debug/stats"
    Then the JSON response field "tokenRequestCount" should be 1
    And I store the JSON response field "history[0].token" as "issuedToken"

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/data"
    Then the response status code should be 200
    And the response should contain echoed header "X-Upstream-Token" with value "<expected>"
    And the response should not contain echoed header "Authorization"

    Given I authenticate using basic auth as "admin"
    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/data" until status 404

    Examples:
      | case          | key    | prefix | expected                    |
      | custom prefix | prefix | Token  | Token ${CTX:issuedToken}    |
      | empty prefix  | empty  |        | ${CTX:issuedToken}          |

  # OG18: The client sends its own "Authorization: Bearer og-client-token". In both modes the
  # backend must receive only the policy's credential: the client's value is replaced, not kept
  # beside it. The header check passes if any Authorization value holds the policy's credential,
  # so the body is also checked: the client's token must not reach the backend at all.
  Scenario Outline: Replace an Authorization header the client already sent (<case>)
    Given I generate a unique resource name from "og-replace-<key>" and store it as "apiName"
    And I generate a unique API version from "og-replace-<key>" and store it as "apiVersion"
    And I generate a unique API context from "/og-replace-<key>" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000      |
      | spec.operations        | [{"method":"GET","path":"/data","policies":[{"name":"oauth2-generator","version":"v0","params":<params>}]}] |
    Then the resource creation response should indicate successful deployment

    Given I clear all headers
    And I set header "Authorization" to "Bearer og-client-token"
    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/data" until status 200
    Then the response should contain echoed header "Authorization" containing "<expected>"
    And the response body should not contain "og-client-token"

    Given I clear all headers
    And I authenticate using basic auth as "admin"
    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/data" until status 404

    Examples:
      | case           | key      | params                                                                                              | expected                   |
      | static token   | static   | {"bearerToken":"og-static-token-xyz"}                                                               | Bearer og-static-token-xyz |
      | token endpoint | endpoint | {"tokenEndpoint":"${CTX:oauthTokenEndpoint}","clientId":"test-client","clientSecret":"test-secret"} | Bearer mock-token-         |

  # The policy is attached to /protected only. A request to /open, on the same API without the
  # policy, must reach the backend without any Authorization header, so the policy acts only on
  # the operation it is attached to. A request to /protected shows the policy is deployed and
  # does add the header there.
  Scenario: Leave an operation without the policy unchanged
    Given I generate a unique resource name from "og-unattached" and store it as "apiName"
    And I generate a unique API version from "og-unattached" and store it as "apiVersion"
    And I generate a unique API context from "/og-unattached" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000      |
      | spec.operations        | [{"method":"GET","path":"/open"},{"method":"GET","path":"/protected","policies":[{"name":"oauth2-generator","version":"v0","params":{"tokenEndpoint":"${CTX:oauthTokenEndpoint}","clientId":"test-client","clientSecret":"test-secret"}}]}] |
    Then the resource creation response should indicate successful deployment

    Given I clear all headers
    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected" until status 200
    Then the response should contain echoed header "Authorization" containing "Bearer mock-token-"
    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/open"
    Then the response status code should be 200
    And the response should not contain echoed header "Authorization"

    Given I authenticate using basic auth as "admin"
    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected" until status 404

  # An LLM provider whose upstream auth is of type oauth2 runs this policy for the provider's
  # upstream. The chat completion reaches the backend (the testbench echo service at port 3002)
  # with the generated Bearer token. Gateways up to 1.2.0 accept only api-key, other or none as
  # the upstream auth type of an LLM provider, so this runs on newer gateways only.
  Scenario: Authenticate an LLM provider's upstream with the policy
    Given the gateway version satisfies ">1.2.0"
    And I generate a unique resource name from "og-llm-provider" and store it as "providerName"
    And I generate a unique value from "og-llm-provider" and store it as "providerDisplayName"
    And I generate a unique API version from "og-llm-provider" and store it as "providerVersion"
    And I generate a unique API context from "/og-llm-provider" and store it as "providerContext"
    When I create LLM provider from "resources/templates/llm-provider.yaml" with values:
      | apiVersion         | ${CTX:gatewaySpecVersion}  |
      | name               | ${CTX:providerName}        |
      | displayName        | ${CTX:providerDisplayName} |
      | version            | ${CTX:providerVersion}     |
      | template           | openai                     |
      | spec.context       | ${CTX:providerContext}     |
      | spec.upstream.url  | http://testbench:3002      |
      | spec.upstream.auth | {"type":"oauth2","policyParams":{"tokenEndpoint":"${CTX:oauthTokenEndpoint}","clientId":"test-client","clientSecret":"test-secret"}} |
      | accessControl.mode | allow_all                  |
    Then the resource creation response should indicate successful deployment

    When I send a "POST" request to "${CTX:providerContext}/chat/completions" until status 200 with body:
      """
      {"model":"gpt-4","messages":[{"role":"user","content":"hi"}]}
      """
    Then the response body should contain "Bearer mock-token-"

    When I delete the LLM provider "${CTX:providerName}"
    Then the response should be successful
    And I send a "POST" request to "${CTX:providerContext}/chat/completions" until status 404 with body:
      """
      {"model":"gpt-4","messages":[{"role":"user","content":"hi"}]}
      """
