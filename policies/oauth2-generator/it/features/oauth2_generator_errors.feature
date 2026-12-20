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
Feature: OAuth2 generator token endpoint failures
  As an API developer
  I want the gateway to fail a request cleanly when it cannot get a token for my backend
  So that my backend never receives a request without its credential

  # When the policy cannot get a token, it stops the request and answers 502 with its own JSON
  # body, {"error":"Bad Gateway","message":"failed to authenticate request to upstream service"}.
  # The backend at port 3000 replies with the request it received, so a 502 with that body shows
  # the request stopped at the gateway.
  #
  # The policy retries a token request that failed for a reason that may not happen again: a network
  # error, a timeout, or a 429 or 5xx answer. It does not retry a 4xx answer or a 200 answer it
  # cannot use. tokenRequestMaxRetries sets how many retries it makes (default 2).
  #
  # Four testbench services play the token endpoint:
  # - oauth2 issues tokens and lists every token request it answered in /debug/stats; the
  #   Background clears that list. A request it gives up on because the caller left is not listed.
  # - fault-injection answers each call with the next step of a script the scenario stores under
  #   its own id: a status, or a delay before passing the call on. When the steps run out, it
  #   passes calls on to the oauth2 service (forwardPort 3011). A scenario points the policy at
  #   fault-injection's /<id>/<this block's partition>/oauth2/token; fault-injection drops the
  #   <id> and passes the rest on. /test/scripts/<id> reports in "received" how many calls the
  #   script got, so a scenario counts the policy's attempts there. The script is stored before
  #   the API is created, so no token request can arrive before it.
  # - capture answers a path with the status and body a scenario stores for it, so a scenario can
  #   return a 200 token response the policy cannot use.
  # - the backend at port 3000 answers with a JSON copy of the request it got, so a scenario can
  #   make a token response of any size.
  #
  # Each API also has an /open operation without the policy. A scenario waits for it to answer
  # 200 before it calls the operation with the policy, so the policy's first token request is the
  # one the scenario checks.

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"
    And I resolve the "oauth2" service URL at "/oauth2/token" and store it as "oauthTokenEndpoint"
    And I resolve the "capture" service URL at "" and store it as "captureUpstream"
    And I send a "POST" request to the "oauth2" service at "/debug/reset" with body:
      """
      {}
      """

  # OG26: The token endpoint answers 400, 401 or 403. That will not change by asking again, so
  # the policy makes one token request, although two retries are allowed by default, and the
  # client gets the policy's 502. The reply must match the recorded one exactly, so nothing of
  # the token endpoint's own answer reaches the client.
  Scenario Outline: Fail without retrying when the token endpoint refuses the request (<case>)
    Given I generate a unique resource name from "og-err-<key>" and store it as "apiName"
    And I generate a unique API version from "og-err-<key>" and store it as "apiVersion"
    And I generate a unique API context from "/og-err-<key>" and store it as "apiContext"
    And I resolve the "fault-injection" service URL at "/${CTX:apiName}/${CTX:testbenchPartition}/oauth2/token" and store it as "tokenEndpoint"
    When I send a "PUT" request to the "fault-injection" service at "/test/scripts/${CTX:apiName}" with body:
      """
      {"forwardPort":3011,"steps":[{"status":<status>}]}
      """
    Then the response status code should be 200

    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000      |
      | spec.operations        | [{"method":"GET","path":"/open"},{"method":"GET","path":"/data","policies":[{"name":"oauth2-generator","version":"v0","params":{"tokenEndpoint":"${CTX:tokenEndpoint}","clientId":"test-client","clientSecret":"test-secret"}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/open" until status 200

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/data"
    Then the response status code should be 502
    And the response should match the expected error response "oauth2-generator-invalid-client"

    When I send a "GET" request to the "fault-injection" service at "/test/scripts/${CTX:apiName}"
    Then the response status code should be 200
    And the JSON response field "received" should be 1

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/open" until status 404

    Examples:
      | case             | key        | status |
      | 400 Bad Request  | refuse-400 | 400    |
      | 401 Unauthorized | refuse-401 | 401    |
      | 403 Forbidden    | refuse-403 | 403    |

  # OG26: The same refusal from a real token endpoint: the oauth2 service answers 401 to a wrong
  # client secret. The client gets the policy's 502, held to the response recorded in
  # resources/expected-error-responses, so any change a client could see fails this scenario. The
  # token endpoint lists one refused request: the policy did not retry it.
  Scenario: Fail without retrying when the token endpoint rejects the client secret
    Given I generate a unique resource name from "og-err-wrong-secret" and store it as "apiName"
    And I generate a unique API version from "og-err-wrong-secret" and store it as "apiVersion"
    And I generate a unique API context from "/og-err-wrong-secret" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000      |
      | spec.operations        | [{"method":"GET","path":"/open"},{"method":"GET","path":"/data","policies":[{"name":"oauth2-generator","version":"v0","params":{"tokenEndpoint":"${CTX:oauthTokenEndpoint}","clientId":"test-client","clientSecret":"definitely-the-wrong-secret"}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/open" until status 200

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/data"
    Then the response status code should be 502
    And the response should match the expected error response "oauth2-generator-invalid-client"

    When I send a "GET" request to the "oauth2" service at "/debug/stats"
    Then the JSON response field "tokenRequestCount" should be 1
    And the JSON response field "history[0].outcome" should be "invalid_client"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/open" until status 404

  # OG27, OG28: The token endpoint answers 429 or 500 once, then issues a token. The policy retries,
  # the request reaches the backend, and the token endpoint saw two calls. The token lives an hour
  # (ttl=3600), so a second request reuses it from the cache: it carries the token the oauth2
  # service issued, and the script still counts two calls.
  Scenario Outline: Retry a token request after a 429 or 500 answer, then use the token (<case>)
    Given I generate a unique resource name from "og-err-<key>" and store it as "apiName"
    And I generate a unique API version from "og-err-<key>" and store it as "apiVersion"
    And I generate a unique API context from "/og-err-<key>" and store it as "apiContext"
    And I resolve the "fault-injection" service URL at "/${CTX:apiName}/${CTX:testbenchPartition}/oauth2/token" and store it as "tokenEndpoint"
    When I send a "PUT" request to the "fault-injection" service at "/test/scripts/${CTX:apiName}" with body:
      """
      {"forwardPort":3011,"steps":[{"status":<status>}]}
      """
    Then the response status code should be 200

    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000      |
      | spec.operations        | [{"method":"GET","path":"/open"},{"method":"GET","path":"/data","policies":[{"name":"oauth2-generator","version":"v0","params":{"tokenEndpoint":"${CTX:tokenEndpoint}?ttl=3600","clientId":"test-client","clientSecret":"test-secret"}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/open" until status 200

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/data"
    Then the response status code should be 200

    When I send a "GET" request to the "fault-injection" service at "/test/scripts/${CTX:apiName}"
    Then the response status code should be 200
    And the JSON response field "received" should be 2
    When I send a "GET" request to the "oauth2" service at "/debug/stats"
    Then the JSON response field "tokenRequestCount" should be 1
    And the JSON response field "history[0].outcome" should be "issued"
    And I store the JSON response field "history[0].token" as "issuedToken"

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/data"
    Then the response status code should be 200
    And the response should contain echoed header "Authorization" with value "Bearer ${CTX:issuedToken}"
    When I send a "GET" request to the "fault-injection" service at "/test/scripts/${CTX:apiName}"
    Then the JSON response field "received" should be 2

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/open" until status 404

    Examples:
      | case                  | key       | status |
      | 429 Too Many Requests | retry-429 | 429    |
      | 500 Server Error      | retry-500 | 500    |

  # OG29, OG30: Every token request fails with a status the policy retries. The policy makes one
  # request and then tokenRequestMaxRetries retries, and stops. The script has one more failing
  # step than the policy may use, so an extra attempt would still fail and would show in
  # "received". The client gets the policy's 502.
  Scenario Outline: Stop retrying a failing token request at the configured limit (<case>)
    Given I generate a unique resource name from "og-err-<key>" and store it as "apiName"
    And I generate a unique API version from "og-err-<key>" and store it as "apiVersion"
    And I generate a unique API context from "/og-err-<key>" and store it as "apiContext"
    And I resolve the "fault-injection" service URL at "/${CTX:apiName}/${CTX:testbenchPartition}/oauth2/token" and store it as "tokenEndpoint"
    When I send a "PUT" request to the "fault-injection" service at "/test/scripts/${CTX:apiName}" with body:
      """
      {"forwardPort":3011,"steps":<steps>}
      """
    Then the response status code should be 200

    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000      |
      | spec.operations        | [{"method":"GET","path":"/open"},{"method":"GET","path":"/data","policies":[{"name":"oauth2-generator","version":"v0","params":{"tokenEndpoint":"${CTX:tokenEndpoint}","clientId":"test-client","clientSecret":"test-secret","tokenRequestMaxRetries":<retries>}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/open" until status 200

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/data"
    Then the response status code should be 502
    And the JSON response field "message" should be "failed to authenticate request to upstream service"

    When I send a "GET" request to the "fault-injection" service at "/test/scripts/${CTX:apiName}"
    Then the response status code should be 200
    And the JSON response field "received" should be <attempts>

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/open" until status 404

    Examples:
      | case               | key       | retries | steps                                                         | attempts |
      | two retries, 503s  | limit-two | 2       | [{"status":503},{"status":503},{"status":503},{"status":503}] | 3        |
      | retries off, a 500 | limit-off | 0       | [{"status":500},{"status":500}]                               | 1        |

  # OG31: The token endpoint takes 3 seconds to answer, longer than the 1-second
  # tokenRequestTimeout. The policy gives up on the call, retries once as tokenRequestMaxRetries
  # allows, gives up again, and answers 502. The script counts both calls.
  Scenario: Retry a token request that timed out, then fail with 502
    Given I generate a unique resource name from "og-err-timeout" and store it as "apiName"
    And I generate a unique API version from "og-err-timeout" and store it as "apiVersion"
    And I generate a unique API context from "/og-err-timeout" and store it as "apiContext"
    And I resolve the "fault-injection" service URL at "/${CTX:apiName}/${CTX:testbenchPartition}/oauth2/token" and store it as "tokenEndpoint"
    When I send a "PUT" request to the "fault-injection" service at "/test/scripts/${CTX:apiName}" with body:
      """
      {"forwardPort":3011,"steps":[{"delayMs":3000},{"delayMs":3000}]}
      """
    Then the response status code should be 200

    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000      |
      | spec.operations        | [{"method":"GET","path":"/open"},{"method":"GET","path":"/data","policies":[{"name":"oauth2-generator","version":"v0","params":{"tokenEndpoint":"${CTX:tokenEndpoint}","clientId":"test-client","clientSecret":"test-secret","tokenRequestTimeout":"1s","tokenRequestMaxRetries":1}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/open" until status 200

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/data"
    Then the response status code should be 502
    And the JSON response field "message" should be "failed to authenticate request to upstream service"

    When I send a "GET" request to the "fault-injection" service at "/test/scripts/${CTX:apiName}"
    Then the response status code should be 200
    And the JSON response field "received" should be 2

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/open" until status 404

  # OG31: The token endpoint's host name does not resolve, so the token request fails before it
  # is sent. Retries are turned off to keep the scenario short. The client gets the policy's 502.
  Scenario: Fail with 502 when the token endpoint cannot be reached
    Given I generate a unique resource name from "og-err-unreachable" and store it as "apiName"
    And I generate a unique API version from "og-err-unreachable" and store it as "apiVersion"
    And I generate a unique API context from "/og-err-unreachable" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000      |
      | spec.operations        | [{"method":"GET","path":"/open"},{"method":"GET","path":"/data","policies":[{"name":"oauth2-generator","version":"v0","params":{"tokenEndpoint":"http://mock-oauth2-idp-does-not-exist:9601/oauth2/token","clientId":"test-client","clientSecret":"test-secret","tokenRequestTimeout":"3s","tokenRequestMaxRetries":0}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/open" until status 200

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/data"
    Then the response status code should be 502
    And the JSON response field "error" should be "Bad Gateway"
    And the JSON response field "message" should be "failed to authenticate request to upstream service"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/open" until status 404

  # OG32: The oauth2 service waits 2 seconds before it answers (the delayMs form field, sent
  # through tokenRequestParams). Two operations differ only in tokenRequestTimeout, with retries
  # off: /short waits 1 second and gives up with 502; /long waits up to 5 seconds and gets the
  # token. The oauth2 service lists only the request it answered, the one from /long. The token
  # lives an hour, so a second call to /long reuses it, and the backend gets exactly that token.
  Scenario: Wait for the token endpoint as long as tokenRequestTimeout allows
    Given I generate a unique resource name from "og-err-custom-timeout" and store it as "apiName"
    And I generate a unique API version from "og-err-custom-timeout" and store it as "apiVersion"
    And I generate a unique API context from "/og-err-custom-timeout" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000      |
      | spec.operations        | [{"method":"GET","path":"/open"},{"method":"GET","path":"/short","policies":[{"name":"oauth2-generator","version":"v0","params":{"tokenEndpoint":"${CTX:oauthTokenEndpoint}?ttl=3600","clientId":"test-client","clientSecret":"test-secret","tokenRequestParams":{"delayMs":"2000"},"tokenRequestTimeout":"1s","tokenRequestMaxRetries":0}}]},{"method":"GET","path":"/long","policies":[{"name":"oauth2-generator","version":"v0","params":{"tokenEndpoint":"${CTX:oauthTokenEndpoint}?ttl=3600","clientId":"test-client","clientSecret":"test-secret","tokenRequestParams":{"delayMs":"2000"},"tokenRequestTimeout":"5s","tokenRequestMaxRetries":0}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/open" until status 200

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/short"
    Then the response status code should be 502
    And the JSON response field "message" should be "failed to authenticate request to upstream service"
    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/long"
    Then the response status code should be 200

    When I send a "GET" request to the "oauth2" service at "/debug/stats"
    Then the JSON response field "tokenRequestCount" should be 1
    And the JSON response field "history[0].outcome" should be "issued"
    And I store the JSON response field "history[0].token" as "issuedToken"
    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/long"
    Then the response status code should be 200
    And the response should contain echoed header "Authorization" with value "Bearer ${CTX:issuedToken}"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/open" until status 404

  # OG23: The token endpoint answers 200 with a body that is not JSON. The client gets the
  # policy's 502, and nothing of that body: the marker it holds must not appear. Calling the
  # endpoint directly first shows it really serves the marker.
  Scenario: Fail with 502 without passing on a token response that is not JSON
    Given I generate a unique resource name from "og-err-not-json" and store it as "apiName"
    And I generate a unique API version from "og-err-not-json" and store it as "apiVersion"
    And I generate a unique API context from "/og-err-not-json" and store it as "apiContext"
    When I send a "PUT" request to the "capture" service at "/test/responses?path=/${CTX:apiName}/token" with body:
      """
      {"contentType":"application/json","body":"{not json og-marker"}
      """
    Then the response status code should be 200
    When I send a "POST" request to the "capture" service at "/${CTX:apiName}/token" with body:
      """
      grant_type=client_credentials
      """
    Then the response status code should be 200
    And the response body should contain "og-marker"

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
    Then the response status code should be 502
    And the JSON response field "error" should be "Bad Gateway"
    And the JSON response field "message" should be "failed to authenticate request to upstream service"
    And the response body should not contain "og-marker"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/open" until status 404

  # OG24: The oauth2 service answers 200 without an access_token to the client "malformed-client".
  # Each of two requests gets the policy's 502, and the token endpoint lists exactly two token
  # requests: one per request, so the policy neither retried the answer nor kept it as a token.
  Scenario: Fail with 502 and ask again next time when the token response has no access token
    Given I generate a unique resource name from "og-err-no-token" and store it as "apiName"
    And I generate a unique API version from "og-err-no-token" and store it as "apiVersion"
    And I generate a unique API context from "/og-err-no-token" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000      |
      | spec.operations        | [{"method":"GET","path":"/open"},{"method":"GET","path":"/data","policies":[{"name":"oauth2-generator","version":"v0","params":{"tokenEndpoint":"${CTX:oauthTokenEndpoint}","clientId":"malformed-client","clientSecret":"any-secret"}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/open" until status 200

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/data"
    Then the response status code should be 502
    And the JSON response field "message" should be "failed to authenticate request to upstream service"
    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/data"
    Then the response status code should be 502
    And the JSON response field "message" should be "failed to authenticate request to upstream service"

    When I send a "GET" request to the "oauth2" service at "/debug/stats"
    Then the JSON response field "tokenRequestCount" should be 2
    And the JSON response field "history[0].outcome" should be "malformed"
    And the JSON response field "history[1].outcome" should be "malformed"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/open" until status 404

  # OG25: The token endpoint answers 200 with an access_token that is an empty string. The policy
  # has no token to send, so the client gets the policy's 502 rather than a request sent on with
  # an empty credential.
  Scenario: Fail with 502 when the token endpoint returns an empty access token
    Given I generate a unique resource name from "og-err-empty-token" and store it as "apiName"
    And I generate a unique API version from "og-err-empty-token" and store it as "apiVersion"
    And I generate a unique API context from "/og-err-empty-token" and store it as "apiContext"
    When I send a "PUT" request to the "capture" service at "/test/responses?path=/${CTX:apiName}/token" with body:
      """
      {"contentType":"application/json","body":"{\"access_token\":\"\",\"token_type\":\"Bearer\",\"expires_in\":3600}"}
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
    Then the response status code should be 502
    And the JSON response field "error" should be "Bad Gateway"
    And the JSON response field "message" should be "failed to authenticate request to upstream service"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/open" until status 404

  # OG36: The policy reads at most 1 MiB of a token response, so a huge reply cannot fill the
  # gateway's memory. No token service sends a reply that large, so the echo backend (port 3000)
  # stands in for the token endpoint: it answers with a JSON copy of the request, body included.
  # The policy adds every tokenRequestParams field to its token request, so long padding fields make
  # the reply as long as we choose. The step that generates the padding makes at most 1024 KiB, too
  # close to the limit on its own, so the same 600 KiB value fills two fields (about 1.2 MiB of
  # reply). Both cases give the client a 502, so the policy's error line tells them apart: an
  # oversized reply is refused for its size, while the small reply (the control) is read in full and
  # refused because it has no access_token. A last request to /open shows the gateway still serves.
  # Retries are off, so each case makes one token request.
  Scenario Outline: Refuse a token response larger than 1 MiB (<case>)
    Given I generate a unique resource name from "og-err-big-<key>" and store it as "apiName"
    And I generate a unique API version from "og-err-big-<key>" and store it as "apiVersion"
    And I generate a unique API context from "/og-err-big-<key>" and store it as "apiContext"
    And I generate a unique value from "og-big-client" and store it as "clientId"
    And I generate a value of <size> KiB of "x" and store it as "pad"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000      |
      | spec.operations        | [{"method":"GET","path":"/open"},{"method":"GET","path":"/data","policies":[{"name":"oauth2-generator","version":"v0","params":{"tokenEndpoint":"http://testbench:3000/token","clientId":"${CTX:clientId}","clientSecret":"test-secret","tokenRequestParams":{"pad1":"${CTX:pad}","pad2":"${CTX:pad}"},"tokenRequestMaxRetries":0}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/open" until status 200

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/data"
    Then the response status code should be 502
    And the JSON response field "message" should be "failed to authenticate request to upstream service"
    And the "gateway-runtime" service log event containing "${CTX:clientId}" should contain "<error>"

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/open"
    Then the response status code should be 200

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/open" until status 404

    Examples:
      | case                  | key   | size | error                                           |
      | reply over 1 MiB      | over  | 600  | token response exceeded 1048576 bytes           |
      | reply under the limit | under | 1    | token endpoint response is missing access_token |
