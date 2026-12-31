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
Feature: OAuth2 generator logs, analytics and auth context
  As an API developer
  I want the gateway's logs and analytics to record what the policy did without its secrets
  So that operators can follow a failure without seeing my credentials or tokens

  # The gateway runtime logs at info level, so the log checks below see the policy's warnings and
  # errors, not its debug lines. The policy logs a failed token request as an error,
  # "OAuth2Generator: credential acquisition failed", with the client ID, and a purge as a warning,
  # "OAuth2Generator: upstream rejected the cached token, purging it for the next request". A
  # scenario finds its own error line by a client ID no other scenario uses, then checks that line.
  #
  # The gateway sends an analytics event for every request to the testbench analytics collector,
  # with every request and response header. A request the policy stops is recorded under the
  # API's context, without the operation path. The collector is cleared before each request, so
  # each check reads that request's event.
  #
  # The token endpoint is the testbench oauth2 service. It issues tokens to test-client with
  # test-secret and refuses any other client, and lists every token it issued in /debug/stats.
  # Each API also has an /open operation without the policy; a scenario polls /open until it
  # answers 200, so the wait makes no token request.

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"
    And I resolve the "oauth2" service URL at "/oauth2/token" and store it as "oauthTokenEndpoint"
    And I send a "POST" request to the "oauth2" service at "/debug/reset" with body:
      """
      {}
      """

  # OG49, OG67: The token endpoint refuses a client whose secret is og-secret-marker-49, a value
  # no other scenario uses. The client gets the policy's 502. The policy logs an error line naming
  # this client ID; the scenario first checks that line exists, then that it does not hold the
  # secret. No gateway log and no analytics event of the request may hold the secret.
  Scenario: Keep the client secret out of logs and analytics when the token request fails
    Given I generate a unique resource name from "og-obs-refused" and store it as "apiName"
    And I generate a unique API version from "og-obs-refused" and store it as "apiVersion"
    And I generate a unique API context from "/og-obs-refused" and store it as "apiContext"
    And I generate a unique value from "og-obs-client" and store it as "clientId"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000      |
      | spec.operations        | [{"method":"GET","path":"/open"},{"method":"GET","path":"/data","policies":[{"name":"oauth2-generator","version":"v0","params":{"tokenEndpoint":"${CTX:oauthTokenEndpoint}","clientId":"${CTX:clientId}","clientSecret":"og-secret-marker-49"}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/open" until status 200
    And I wait for the analytics collector to settle
    And I reset the analytics collector

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/data"
    Then the response status code should be 502
    And the response body should not contain "og-secret-marker-49"
    And the latest analytics event for path "${CTX:apiContext}/${CTX:apiVersion}" should have response status 502
    And the analytics events for path "${CTX:apiContext}/${CTX:apiVersion}" should not contain "og-secret-marker-49"
    And the "gateway-runtime" service log event containing "${CTX:clientId}" should contain "credential acquisition failed"
    And the "gateway-runtime" service log event containing "${CTX:clientId}" should not contain "og-secret-marker-49"
    And the "gateway-runtime" service logs should not contain "og-secret-marker-49"
    And the "gateway-controller" service logs should not contain "og-secret-marker-49"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/open" until status 404

  # OG49, OG67: A request that gets a token reaches the backend with it. The token, read from the
  # token endpoint's list, and the client secret must not appear in the request's analytics
  # event. A second request asks the backend to answer 401 (?statusCode=401), so the policy drops
  # the token and logs the purge warning; no gateway log may hold the token or the client secret.
  Scenario: Keep the token and the client secret out of analytics and the purge log
    Given I generate a unique resource name from "og-obs-success" and store it as "apiName"
    And I generate a unique API version from "og-obs-success" and store it as "apiVersion"
    And I generate a unique API context from "/og-obs-success" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000      |
      | spec.operations        | [{"method":"GET","path":"/open"},{"method":"GET","path":"/data","policies":[{"name":"oauth2-generator","version":"v0","params":{"tokenEndpoint":"${CTX:oauthTokenEndpoint}?ttl=3600","clientId":"test-client","clientSecret":"test-secret"}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/open" until status 200
    And I wait for the analytics collector to settle
    And I reset the analytics collector

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/data"
    Then the response status code should be 200
    And the response should contain echoed header "Authorization" containing "Bearer mock-token-1-issued-"
    And the latest analytics event for path "${CTX:apiContext}/${CTX:apiVersion}/data" should have response status 200
    When I send a "GET" request to the "oauth2" service at "/debug/stats"
    Then the JSON response field "tokenRequestCount" should be 1
    And I store the JSON response field "history[0].token" as "issuedToken"
    And the analytics events for path "${CTX:apiContext}/${CTX:apiVersion}/data" should not contain "${CTX:issuedToken}"
    And the analytics events for path "${CTX:apiContext}/${CTX:apiVersion}/data" should not contain "test-secret"

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/data?statusCode=401"
    Then the response status code should be 401
    And the "gateway-runtime" log since the latest request should contain "upstream rejected the cached token"
    And the "gateway-runtime" service logs should not contain "${CTX:issuedToken}"
    And the "gateway-controller" service logs should not contain "${CTX:issuedToken}"
    And the "gateway-runtime" service logs should not contain "test-secret"
    And the "gateway-controller" service logs should not contain "test-secret"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/open" until status 404

  # OG58: An earlier auth policy's entry in the request's auth context must survive the policy.
  # Analytics records as user_id the user of the first authenticated entry that names one; the
  # policy's own entry names none. If the policy replaced the auth context instead of keeping the
  # earlier entry, the event would have no user. basic-auth runs first and authenticates og-user,
  # so the event must name og-user. The collector holds only this request's event.
  Scenario: Keep the earlier auth policy's context when the policy gets a token
    Given I generate a unique resource name from "og-obs-context" and store it as "apiName"
    And I generate a unique API version from "og-obs-context" and store it as "apiVersion"
    And I generate a unique API context from "/og-obs-context" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000      |
      | spec.operations        | [{"method":"GET","path":"/open"},{"method":"GET","path":"/data","policies":[{"name":"basic-auth","version":"v1","params":{"username":"og-user","password":"og-pass"}},{"name":"oauth2-generator","version":"v0","params":{"tokenEndpoint":"${CTX:oauthTokenEndpoint}","clientId":"test-client","clientSecret":"test-secret"}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/open" until status 200
    And I wait for the analytics collector to settle
    And I reset the analytics collector

    When I clear all headers
    And I set header "Authorization" to "Basic b2ctdXNlcjpvZy1wYXNz"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/data"
    Then the response status code should be 200
    And the latest analytics event for path "${CTX:apiContext}/${CTX:apiVersion}/data" should have response status 200
    And the analytics collector should have received 1 event
    # The raw event list is a JSON array, so the user is matched as text: the pattern's dots stand
    # for the quotes around the key and its value, which a step argument cannot hold.
    When I send a "GET" request to the "analytics" service at "/test/events"
    Then the response status code should be 200
    And the response body should match pattern "user_id.:.og-user."

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/open" until status 404

  # OG59: basic-auth then the policy, as in OG58, but the token request fails: the client secret
  # is wrong, so the token endpoint refuses it and the client gets the policy's 502. The policy's
  # entry, now marked not authenticated, must still keep basic-auth's entry, so the event must name
  # og-user. Gateways up to 1.2.0 read the auth context for analytics only when the backend's
  # reply comes back, so a request a policy stops is recorded with no user at all; this runs on
  # newer gateways only.
  Scenario: Keep the earlier auth policy's context when the token request fails
    Given the gateway version satisfies ">1.2.0"
    And I generate a unique resource name from "og-obs-context-fail" and store it as "apiName"
    And I generate a unique API version from "og-obs-context-fail" and store it as "apiVersion"
    And I generate a unique API context from "/og-obs-context-fail" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000      |
      | spec.operations        | [{"method":"GET","path":"/open"},{"method":"GET","path":"/data","policies":[{"name":"basic-auth","version":"v1","params":{"username":"og-user","password":"og-pass"}},{"name":"oauth2-generator","version":"v0","params":{"tokenEndpoint":"${CTX:oauthTokenEndpoint}","clientId":"test-client","clientSecret":"definitely-the-wrong-secret"}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/open" until status 200
    And I wait for the analytics collector to settle
    And I reset the analytics collector

    When I clear all headers
    And I set header "Authorization" to "Basic b2ctdXNlcjpvZy1wYXNz"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/data"
    Then the response status code should be 502
    And the response should match the expected error response "oauth2-generator-invalid-client"
    And the latest analytics event for path "${CTX:apiContext}/${CTX:apiVersion}" should have response status 502
    And the analytics collector should have received 1 event
    When I send a "GET" request to the "analytics" service at "/test/events"
    Then the response status code should be 200
    And the response body should match pattern "user_id.:.og-user."

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/open" until status 404
