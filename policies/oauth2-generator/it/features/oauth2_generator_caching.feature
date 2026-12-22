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
Feature: OAuth2 generator token caching
  As an API developer
  I want the gateway to reuse a token while it is still valid
  So that my token endpoint is not called on every request

  # The policy keeps the token it got and reuses it until the token comes within expiryBuffer of
  # its expiry (default 5 minutes); then the next request fetches a new one. The expiry comes
  # from the token response's expires_in.
  #
  # The token endpoint is the testbench oauth2 service. It lists every token request it answered
  # in /debug/stats, and numbers the tokens it issues: mock-token-1-issued-<time>, then
  # mock-token-2-..., so the number in the token a request carries tells which fetch it came
  # from. The Background clears the list and restarts the numbering. The service's tokens live
  # 300 seconds; a ttl=<seconds> value, given here in the token endpoint's query string, sets
  # another life. A delayMs value makes it wait before it answers.
  #
  # The backend at port 3000 replies with the request it received, so a scenario reads the
  # header the backend got from the client's response. Each API also has an /open operation
  # without the policy. A scenario polls /open, not the policy's operation, until it answers 200,
  # so the wait makes no token request and the count covers only the scenario's own calls.

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"
    And I resolve the "oauth2" service URL at "/oauth2/token" and store it as "oauthTokenEndpoint"
    And I resolve the "capture" service URL at "" and store it as "captureUpstream"
    And I send a "POST" request to the "oauth2" service at "/debug/reset" with body:
      """
      {}
      """

  # OG20, OG37, OG38, OG39, OG41: Three requests in a row, with a token whose life is given as a
  # number of seconds. A token that lives an hour is fetched once and reused, and the third
  # request still carries token 1; the same with cacheStrategy "memory" set explicitly, which is
  # the default. A token that lives 120 seconds is already within the default 5-minute buffer, so
  # each request fetches a new one and the third carries token 3. With expiryBuffer "0s" the same
  # 120-second token is no longer refreshed early, so it is fetched once and reused.
  Scenario Outline: Reuse a cached token until it comes within the expiry buffer (<case>)
    Given I generate a unique resource name from "og-cache-<key>" and store it as "apiName"
    And I generate a unique API version from "og-cache-<key>" and store it as "apiVersion"
    And I generate a unique API context from "/og-cache-<key>" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000      |
      | spec.operations        | [{"method":"GET","path":"/open"},{"method":"GET","path":"/data","policies":[{"name":"oauth2-generator","version":"v0","params":{"tokenEndpoint":"${CTX:oauthTokenEndpoint}?ttl=<ttl>","clientId":"test-client","clientSecret":"test-secret"<extra>}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/open" until status 200

    When I send 3 "GET" requests to "${CTX:apiContext}/${CTX:apiVersion}/data"
    Then the response status code should be 200
    And the response should contain echoed header "Authorization" containing "Bearer mock-token-<fetches>-issued-"
    When I send a "GET" request to the "oauth2" service at "/debug/stats"
    Then the JSON response field "tokenRequestCount" should be <fetches>

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/open" until status 404

    Examples:
      | case                        | key       | ttl  | extra                     | fetches |
      | token outside the buffer    | outside   | 3600 |                           | 1       |
      | memory cache set explicitly | memory    | 3600 | ,"cacheStrategy":"memory" | 1       |
      | token inside the buffer     | inside    | 120  |                           | 3       |
      | no expiry buffer            | no-buffer | 120  | ,"expiryBuffer":"0s"      | 1       |

  # OG21: Some token endpoints send expires_in as a string, such as "3600". The token endpoint is
  # the capture service, which answers with the token response the scenario stores. The first
  # request gets token og-tok-a; then the stored response changes to og-tok-b. With "3600" the
  # policy reads an hour of life and the second request still carries og-tok-a. With "60", inside
  # the 5-minute buffer, it fetches again and carries og-tok-b; that shows the string was read as
  # a number of seconds, since a token without an expiry would be reused.
  Scenario Outline: Read an expires_in given as a string of digits (<case>)
    Given I generate a unique resource name from "og-cache-<key>" and store it as "apiName"
    And I generate a unique API version from "og-cache-<key>" and store it as "apiVersion"
    And I generate a unique API context from "/og-cache-<key>" and store it as "apiContext"
    When I send a "PUT" request to the "capture" service at "/test/responses?path=/${CTX:apiName}/token" with body:
      """
      {"contentType":"application/json","body":"{\"access_token\":\"og-tok-a\",\"token_type\":\"Bearer\",\"expires_in\":\"<expires>\"}"}
      """
    Then the response status code should be 200

    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000      |
      | spec.operations        | [{"method":"GET","path":"/open"},{"method":"GET","path":"/data","policies":[{"name":"oauth2-generator","version":"v0","params":{"tokenEndpoint":"${CTX:captureUpstream}/${CTX:apiName}/token","clientId":"test-client","clientSecret":"test-secret"}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/open" until status 200

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/data"
    Then the response status code should be 200
    And the response should contain echoed header "Authorization" with value "Bearer og-tok-a"

    When I send a "PUT" request to the "capture" service at "/test/responses?path=/${CTX:apiName}/token" with body:
      """
      {"contentType":"application/json","body":"{\"access_token\":\"og-tok-b\",\"token_type\":\"Bearer\",\"expires_in\":\"<expires>\"}"}
      """
    Then the response status code should be 200
    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/data"
    Then the response status code should be 200
    And the response should contain echoed header "Authorization" with value "Bearer <second>"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/open" until status 404

    Examples:
      | case                    | key           | expires | second   |
      | an hour, reused         | string-hour   | 3600    | og-tok-a |
      | a minute, fetched again | string-minute | 60      | og-tok-b |

  # OG22: The token response has no expires_in (the oauth2 service leaves it out when asked with
  # omitExpiresIn=true). defaultTokenTTL gives such a token its life: here 1 minute, which is
  # inside the 5-minute buffer, so the token is never fresh enough to reuse and each of two
  # requests fetches its own. The second request carries token 2.
  # Known issue: https://github.com/wso2/api-platform/issues/4730. The policy keeps the token in
  # two places. It gives the copy it checks first the defaultTokenTTL life, but the copy behind it
  # has no expiry and is reused until the backend answers 401, so the second request carries
  # token 1 (1.1.0, 1.2.0 and latest).
  @known-issue
  Scenario: Give a token without expires_in the life set by defaultTokenTTL
    Given I generate a unique resource name from "og-cache-default-ttl" and store it as "apiName"
    And I generate a unique API version from "og-cache-default-ttl" and store it as "apiVersion"
    And I generate a unique API context from "/og-cache-default-ttl" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000      |
      | spec.operations        | [{"method":"GET","path":"/open"},{"method":"GET","path":"/data","policies":[{"name":"oauth2-generator","version":"v0","params":{"tokenEndpoint":"${CTX:oauthTokenEndpoint}?omitExpiresIn=true","clientId":"test-client","clientSecret":"test-secret","defaultTokenTTL":"1m"}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/open" until status 200

    When I send 2 "GET" requests to "${CTX:apiContext}/${CTX:apiVersion}/data"
    Then the response status code should be 200
    And the response should contain echoed header "Authorization" containing "Bearer mock-token-2-issued-"
    When I send a "GET" request to the "oauth2" service at "/debug/stats"
    Then the JSON response field "tokenRequestCount" should be 2

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/open" until status 404

  # OG40: Ten requests arrive at once while the policy holds no token. The oauth2 service waits 3
  # seconds before it answers (delayMs), so all ten wait on the same token request. The token
  # lives 120 seconds, inside the 5-minute buffer, so a request arriving after the fetch would
  # fetch again; one token request in all shows that all ten shared it. The X-Og-Request header
  # only gives each request its own value; the concurrent send step needs one, and it also checks
  # that every request succeeds.
  Scenario: Share one token request among concurrent requests when no token is cached
    Given I generate a unique resource name from "og-cache-burst-empty" and store it as "apiName"
    And I generate a unique API version from "og-cache-burst-empty" and store it as "apiVersion"
    And I generate a unique API context from "/og-cache-burst-empty" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000      |
      | spec.operations        | [{"method":"GET","path":"/open"},{"method":"GET","path":"/data","policies":[{"name":"oauth2-generator","version":"v0","params":{"tokenEndpoint":"${CTX:oauthTokenEndpoint}?ttl=120","clientId":"test-client","clientSecret":"test-secret","tokenRequestParams":{"delayMs":"3000"}}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/open" until status 200

    When I send 10 concurrent "GET" requests to "${CTX:apiContext}/${CTX:apiVersion}/data" with per-request headers:
      | X-Og-Request | og-burst |
    When I send a "GET" request to the "oauth2" service at "/debug/stats"
    Then the JSON response field "tokenRequestCount" should be 1

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/open" until status 404

  # OG40: The same with a stale token cached. The token lives 120 seconds, inside the 5-minute
  # buffer, so it is stale as soon as the first request has fetched it. Ten requests then arrive
  # at once: they share one new token request, so the token endpoint got two requests in all. The
  # oauth2 service waits 3 seconds before it answers, so all ten arrive while the new token
  # request is still running. The X-Og-Request header is there only for the concurrent send step,
  # as above.
  Scenario: Share one token request among concurrent requests when the cached token is stale
    Given I generate a unique resource name from "og-cache-burst-stale" and store it as "apiName"
    And I generate a unique API version from "og-cache-burst-stale" and store it as "apiVersion"
    And I generate a unique API context from "/og-cache-burst-stale" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000      |
      | spec.operations        | [{"method":"GET","path":"/open"},{"method":"GET","path":"/data","policies":[{"name":"oauth2-generator","version":"v0","params":{"tokenEndpoint":"${CTX:oauthTokenEndpoint}?ttl=120","clientId":"test-client","clientSecret":"test-secret","tokenRequestParams":{"delayMs":"3000"}}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/open" until status 200

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/data"
    Then the response status code should be 200
    And the response should contain echoed header "Authorization" containing "Bearer mock-token-1-issued-"
    When I send 10 concurrent "GET" requests to "${CTX:apiContext}/${CTX:apiVersion}/data" with per-request headers:
      | X-Og-Request | og-burst |
    When I send a "GET" request to the "oauth2" service at "/debug/stats"
    Then the JSON response field "tokenRequestCount" should be 2

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/open" until status 404
