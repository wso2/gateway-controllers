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
Feature: OAuth2 generator token purge on a backend rejection
  As an API developer
  I want the gateway to drop a token my backend rejects
  So that the next request gets a fresh token instead of failing again

  # When the backend answers with one of tokenPurgeStatusCodes (default [401]), the policy drops
  # its cached token, so the next request fetches a new one. It does not send the rejected
  # request again: the client gets the backend's answer.
  #
  # The backend at port 3000 replies with the request it received. A ?statusCode=<code> query
  # parameter makes it reply with that status, which is how a scenario makes the backend reject a
  # request. Each operation has its own cached token, so the rejection is sent to the same
  # operation as the requests before and after it.
  #
  # The token endpoint is the testbench oauth2 service. It lists every token request it answered
  # in /debug/stats, and numbers the tokens it issues: mock-token-1-issued-<time>, then
  # mock-token-2-..., so the number in the token a request carries tells which fetch it came
  # from. The Background clears the list and restarts the numbering. The tokens here live an hour
  # (ttl=3600), so only a purge makes the policy fetch a second one. Each API also has an /open
  # operation without the policy; a scenario polls /open until it answers 200, so the wait makes
  # no token request.

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"
    And I resolve the "oauth2" service URL at "/oauth2/token" and store it as "oauthTokenEndpoint"
    And I send a "POST" request to the "oauth2" service at "/debug/reset" with body:
      """
      {}
      """

  # OG60, OG61, OG62, OG63, OG65: The first request fetches token 1. The backend then answers the
  # second request with <status>; the client gets that status, and the backend's reply shows the
  # request carried token 1: it was not sent again with a new token, and no token request was
  # made for it. The third request carries token 1 again when the status does not purge (500
  # with the default list, or 401 with an empty list), and token 2, freshly fetched, when it does
  # (401 with the default list, or 403 added to the list).
  Scenario Outline: Drop the cached token only when the backend answers a purge status (<case>)
    Given I generate a unique resource name from "og-purge-<key>" and store it as "apiName"
    And I generate a unique API version from "og-purge-<key>" and store it as "apiVersion"
    And I generate a unique API context from "/og-purge-<key>" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000      |
      | spec.operations        | [{"method":"GET","path":"/open"},{"method":"GET","path":"/data","policies":[{"name":"oauth2-generator","version":"v0","params":{"tokenEndpoint":"${CTX:oauthTokenEndpoint}?ttl=3600","clientId":"test-client","clientSecret":"test-secret"<extra>}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/open" until status 200

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/data"
    Then the response status code should be 200
    And the response should contain echoed header "Authorization" containing "Bearer mock-token-1-issued-"

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/data?statusCode=<status>"
    Then the response status code should be <status>
    And the response should contain echoed header "Authorization" containing "Bearer mock-token-1-issued-"
    When I send a "GET" request to the "oauth2" service at "/debug/stats"
    Then the JSON response field "tokenRequestCount" should be 1

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/data"
    Then the response status code should be 200
    And the response should contain echoed header "Authorization" containing "Bearer mock-token-<next>-issued-"
    When I send a "GET" request to the "oauth2" service at "/debug/stats"
    Then the JSON response field "tokenRequestCount" should be <next>

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/open" until status 404

    Examples: purged
      | case                         | key         | extra                              | status | next |
      | 401 with the default list    | default-401 |                                    | 401    | 2    |
      | 403 added to the list        | added-403   | ,"tokenPurgeStatusCodes":[401,403] | 403    | 2    |

    Examples: kept
      | case                         | key         | extra                              | status | next |
      | 500, not in the default list | default-500 |                                    | 500    | 1    |
      | 401 with an empty list       | empty-401   | ,"tokenPurgeStatusCodes":[]        | 401    | 1    |
