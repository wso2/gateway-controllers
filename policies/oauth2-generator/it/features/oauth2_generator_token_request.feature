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
Feature: OAuth2 generator token request
  As an API developer
  I want the gateway to request the backend's token the way I configured it
  So that my identity provider accepts the request and issues the token

  # The token endpoint is the testbench oauth2 service. It issues a token to client "test-client"
  # with secret "test-secret", and for the password grant also needs user "resource-owner" with
  # password "hunter2". Its /debug/stats lists every token request it received, oldest first, in
  # "history": the client ID, how the client authenticated ("basic" for an HTTP Basic header,
  # "post" for form fields), the grant type, the scope, any extra headers, and the outcome
  # ("issued" when it returned a token). The Background clears that list, so each scenario reads
  # only its own token requests.
  #
  # The backend is the testbench service at port 3000, which replies with the request it
  # received, so the client can see the header the policy added.

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"
    And I resolve the "oauth2" service URL at "/oauth2/token" and store it as "oauthTokenEndpoint"
    And I send a "POST" request to the "oauth2" service at "/debug/reset" with body:
      """
      {}
      """

  # OG04, OG07, OG08, OG09, OG12, OG13: Each example sets tokenEndpoint, clientId and
  # clientSecret, and either sets grantType and clientAuthMethod or leaves them out to get the
  # defaults (client_credentials and HTTP Basic). The API is accepted, and the first request makes
  # exactly one token request, which the token endpoint records with the expected grant type and
  # authentication style and answers with a token. The backend receives that token.
  Scenario Outline: Request a token with the configured grant type and client authentication (<case>)
    Given I generate a unique resource name from "og-grant-<key>" and store it as "apiName"
    And I generate a unique API version from "og-grant-<key>" and store it as "apiVersion"
    And I generate a unique API context from "/og-grant-<key>" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000      |
      | spec.operations        | [{"method":"GET","path":"/data","policies":[{"name":"oauth2-generator","version":"v0","params":{"tokenEndpoint":"${CTX:oauthTokenEndpoint}","clientId":"test-client","clientSecret":"test-secret"<extra>}}]}] |
    Then the resource creation response should indicate successful deployment

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/data" until status 200
    Then the response should contain echoed header "Authorization" containing "Bearer mock-token-"

    When I send a "GET" request to the "oauth2" service at "/debug/stats"
    Then the JSON response field "tokenRequestCount" should be 1
    And the JSON response field "history[0].clientId" should be "test-client"
    And the JSON response field "history[0].grantType" should be "<grant>"
    And the JSON response field "history[0].authStyle" should be "<authStyle>"
    And the JSON response field "history[0].outcome" should be "issued"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/data" until status 404

    Examples:
      | case                              | key      | extra                                                                       | grant              | authStyle |
      | default settings                  | default  |                                                                             | client_credentials | basic     |
      | explicit client_credentials grant | explicit | ,"grantType":"client_credentials"                                           | client_credentials | basic     |
      | password grant                    | password | ,"grantType":"password","username":"resource-owner","password":"hunter2"    | password           | basic     |
      | client_secret_post                | post     | ,"clientAuthMethod":"client_secret_post"                                    | client_credentials | post      |
      | explicit client_secret_basic      | basic    | ,"clientAuthMethod":"client_secret_basic"                                   | client_credentials | basic     |

  # OG33, OG34: tokenRequestParams adds a scope to the token request form, and tokenRequestHeaders
  # adds a header to the token request. The token endpoint must record both with the configured
  # values, and still issue the token.
  Scenario: Send extra form fields and headers with the token request
    Given I generate a unique resource name from "og-extras" and store it as "apiName"
    And I generate a unique API version from "og-extras" and store it as "apiVersion"
    And I generate a unique API context from "/og-extras" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000      |
      | spec.operations        | [{"method":"GET","path":"/data","policies":[{"name":"oauth2-generator","version":"v0","params":{"tokenEndpoint":"${CTX:oauthTokenEndpoint}","clientId":"test-client","clientSecret":"test-secret","tokenRequestParams":{"scope":"og-read og-write"},"tokenRequestHeaders":{"X-Og-Tenant":"og-tenant-a"}}}]}] |
    Then the resource creation response should indicate successful deployment

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/data" until status 200
    And I send a "GET" request to the "oauth2" service at "/debug/stats"
    Then the JSON response field "tokenRequestCount" should be 1
    And the JSON response field "history[0].scope" should be "og-read og-write"
    And the JSON response field "history[0].headers.X-Og-Tenant" should be "og-tenant-a"
    And the JSON response field "history[0].outcome" should be "issued"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/data" until status 404

  # OG35: tokenRequestHeaders tries to set Authorization (HTTP Basic for another client) and
  # Content-Type (text/plain). The client authenticates with form fields (client_secret_post),
  # because with HTTP Basic the policy's own Authorization header would replace the override and
  # hide it. If either header were sent, the token endpoint would read the other client from the
  # Basic header, or could not read the form, and refuse the request. It must instead record this
  # client, authenticated with form fields, and issue the token. The allowed header X-Og-Tenant,
  # set beside them, must still arrive, which shows the headers setting was read at all.
  Scenario: Ignore Authorization and Content-Type set in tokenRequestHeaders
    Given I generate a unique resource name from "og-protected-headers" and store it as "apiName"
    And I generate a unique API version from "og-protected-headers" and store it as "apiVersion"
    And I generate a unique API context from "/og-protected-headers" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000      |
      | spec.operations        | [{"method":"GET","path":"/data","policies":[{"name":"oauth2-generator","version":"v0","params":{"tokenEndpoint":"${CTX:oauthTokenEndpoint}","clientId":"test-client","clientSecret":"test-secret","clientAuthMethod":"client_secret_post","tokenRequestHeaders":{"Authorization":"Basic b3RoZXItY2xpZW50Om90aGVyLXNlY3JldA==","Content-Type":"text/plain","X-Og-Tenant":"og-tenant-a"}}}]}] |
    Then the resource creation response should indicate successful deployment

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/data" until status 200
    Then the response should contain echoed header "Authorization" containing "Bearer mock-token-"

    When I send a "GET" request to the "oauth2" service at "/debug/stats"
    Then the JSON response field "tokenRequestCount" should be 1
    And the JSON response field "history[0].clientId" should be "test-client"
    And the JSON response field "history[0].authStyle" should be "post"
    And the JSON response field "history[0].outcome" should be "issued"
    And the JSON response field "history[0].headers.X-Og-Tenant" should be "og-tenant-a"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/data" until status 404
