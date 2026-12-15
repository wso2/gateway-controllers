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
Feature: OAuth2 generator when Redis is unreachable, failure mode open
  As an operator
  I want to choose what the policy does when its Redis token cache cannot be reached
  So that requests either keep flowing with a directly fetched token or fail safely

  # This file runs in its own gateway, whose Redis host is a name that does not resolve, so
  # every Redis call fails at once. The gateway's failure_mode, set to "open" here, decides what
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

  # OG45: With failure_mode "open", the request still gets a token: the policy logs that Redis
  # is unavailable and fetches token 1 from the token endpoint, which the backend receives.
  Scenario: Fetch the token directly when Redis is down and the failure mode is open
    Given I generate a unique resource name from "og-redis-open" and store it as "apiName"
    And I generate a unique API version from "og-redis-open" and store it as "apiVersion"
    And I generate a unique API context from "/og-redis-open" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000      |
      | spec.operations        | [{"method":"GET","path":"/open"},{"method":"GET","path":"/data","policies":[{"name":"oauth2-generator","version":"v0","params":{"tokenEndpoint":"${CTX:oauthTokenEndpoint}?ttl=3600","clientId":"test-client","clientSecret":"test-secret","cacheStrategy":"redis"}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/open" until status 200

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/data"
    Then the response status code should be 200
    And the response should contain echoed header "Authorization" containing "Bearer mock-token-1-issued-"
    And the "gateway-runtime" log since the latest request should contain "redis token cache unavailable, fetching directly from token endpoint"
    When I send a "GET" request to the "oauth2" service at "/debug/stats"
    Then the JSON response field "tokenRequestCount" should be 1

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/open" until status 404
