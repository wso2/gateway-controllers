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
Feature: OAuth2 generator when Redis is unreachable, failure mode closed
  As an operator
  I want to choose what the policy does when its Redis token cache cannot be reached
  So that requests either keep flowing with a directly fetched token or fail safely

  # This file runs in its own gateway, whose Redis host is a name that does not resolve, so
  # every Redis call fails at once. The gateway's failure_mode, set to "closed" here, decides what
  # a policy with cacheStrategy "redis" does then: "open" fetches the token from the token
  # endpoint as if there were no Redis; "closed" fails the request with the policy's 502.
  #
  # The token endpoint is the testbench oauth2 service. It lists every token request it answered
  # in /debug/stats, and numbers the tokens it issues (mock-token-1-issued-<time> first); the
  # backend at port 3000 echoes the token it received. The Background clears the list and
  # restarts the numbering. Each API also has an /open operation without the policy; a scenario
  # polls /open until it answers 200, so the wait makes no token request.

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"
    And I resolve the "oauth2" service URL at "/oauth2/token" and store it as "oauthTokenEndpoint"
    And I send a "POST" request to the "oauth2" service at "/debug/reset" with body:
      """
      {}
      """

  # OG46: With failure_mode "closed", /redis fails with the policy's 502 (the same body it gives
  # for any token it cannot get), its error line names the Redis failure, and no token request
  # is made. /redis has a client ID of its own so its error line can be found; it fails before
  # any token request, so the token endpoint never sees that ID. /memory, with the test client
  # and the memory cache, is the control: on this gateway the token endpoint is reachable and
  # issues token 1.
  Scenario: Fail the request when Redis is down and the failure mode is closed
    Given I generate a unique resource name from "og-redis-closed" and store it as "apiName"
    And I generate a unique API version from "og-redis-closed" and store it as "apiVersion"
    And I generate a unique API context from "/og-redis-closed" and store it as "apiContext"
    And I generate a unique value from "og-redis-closed" and store it as "clientId"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000      |
      | spec.operations        | [{"method":"GET","path":"/open"},{"method":"GET","path":"/redis","policies":[{"name":"oauth2-generator","version":"v0","params":{"tokenEndpoint":"${CTX:oauthTokenEndpoint}?ttl=3600","clientId":"${CTX:clientId}","clientSecret":"test-secret","cacheStrategy":"redis"}}]},{"method":"GET","path":"/memory","policies":[{"name":"oauth2-generator","version":"v0","params":{"tokenEndpoint":"${CTX:oauthTokenEndpoint}?ttl=3600","clientId":"test-client","clientSecret":"test-secret","cacheStrategy":"memory"}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/open" until status 200

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/redis"
    Then the response status code should be 502
    And the response should match the expected error response "oauth2-generator-invalid-client"
    And the "gateway-runtime" service log event containing "${CTX:clientId}" should contain "redis token cache unavailable"
    When I send a "GET" request to the "oauth2" service at "/debug/stats"
    Then the JSON response field "tokenRequestCount" should be 0

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/memory"
    Then the response status code should be 200
    And the response should contain echoed header "Authorization" containing "Bearer mock-token-1-issued-"
    When I send a "GET" request to the "oauth2" service at "/debug/stats"
    Then the JSON response field "tokenRequestCount" should be 1

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/open" until status 404
