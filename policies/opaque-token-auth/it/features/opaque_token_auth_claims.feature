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

# Each scenario scripts the ota-claims provider (fault-injection script ota-claims, capture path
# /introspect/ota-claims), which only this runner uses.
@opaque-token-auth-claims
Feature: Opaque token auth checks the scopes, audiences and claims of an active token
  As an API developer
  I want a route to admit only tokens with the scopes, audiences and claims it requires
  So that an active token alone is not enough to reach a protected route

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"

  # OTA19: A token needs at least one required scope (OR semantics), from scope or scp, as a
  # space-separated string or an array.
  Scenario Outline: A token whose scopes are <case> gets <status>
    Given I generate a unique value from "ota-scopes" and store it as "apiName"
    And I generate a unique API version from "ota-scopes" and store it as "apiVersion"
    And I generate a unique API context from "/ota-scopes" and store it as "apiContext"
    And I generate a unique value from "otatok" and store it as "token"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000 |
      | spec.operations        | [{"method":"GET","path":"/get"},{"method":"GET","path":"/orders","policies":[{"name":"opaque-token-auth","version":"v1","params":{"issuers":["ota-claims"],"requiredScopes":["orders:read","orders:write"]}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get" until status 200

    When I send a "PUT" request to the "fault-injection" service at "/test/scripts/ota-claims" with body:
      """
      {"forwardPort":3010,"steps":[]}
      """
    Then the response status code should be 200
    When I send a "PUT" request to the "capture" service at "/test/responses?path=/introspect/ota-claims" with body:
      """
      {"status":200,"contentType":"application/json","body":"<response>"}
      """
    Then the response status code should be 200

    When I clear all headers
    And I set header "Authorization" to "Bearer ${CTX:token}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/orders"
    Then the response status code should be <status>

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful

    Examples:
      | case                                 | response                                                     | status |
      | a string holding one required scope  | {\"active\":true,\"scope\":\"profile orders:write\"}         | 200    |
      | a string holding no required scope   | {\"active\":true,\"scope\":\"profile\"}                      | 401    |
      | absent                               | {\"active\":true}                                            | 401    |
      | a scp string holding a required one  | {\"active\":true,\"scp\":\"orders:read other\"}              | 200    |
      | a scope array holding a required one | {\"active\":true,\"scope\":[\"orders:read\"]}                | 200    |
      | a scp array holding a required one   | {\"active\":true,\"scp\":[\"profile\",\"orders:write\"]}     | 200    |
      | a scp array holding none             | {\"active\":true,\"scp\":[\"profile\"]}                      | 401    |

  # OTA20: The audience must match one of audiences, whether aud is a string or an array, and each
  # required claim must match; numbers and booleans match their string form.
  Scenario Outline: A token whose audience and claims are <case> gets <status>
    Given I generate a unique value from "ota-claims" and store it as "apiName"
    And I generate a unique API version from "ota-claims" and store it as "apiVersion"
    And I generate a unique API context from "/ota-claims" and store it as "apiContext"
    And I generate a unique value from "otatok" and store it as "token"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000 |
      | spec.operations        | [{"method":"GET","path":"/get"},{"method":"GET","path":"/claims","policies":[{"name":"opaque-token-auth","version":"v1","params":{"issuers":["ota-claims"],"audiences":["ota-api"],"requiredClaims":{"tier":"gold","level":"5","beta":"true"}}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get" until status 200

    When I send a "PUT" request to the "fault-injection" service at "/test/scripts/ota-claims" with body:
      """
      {"forwardPort":3010,"steps":[]}
      """
    Then the response status code should be 200
    When I send a "PUT" request to the "capture" service at "/test/responses?path=/introspect/ota-claims" with body:
      """
      {"status":200,"contentType":"application/json","body":"<response>"}
      """
    Then the response status code should be 200

    When I clear all headers
    And I set header "Authorization" to "Bearer ${CTX:token}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/claims"
    Then the response status code should be <status>

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful

    Examples:
      | case                                     | response                                                                                                | status |
      | matching, aud as a string                | {\"active\":true,\"aud\":\"ota-api\",\"tier\":\"gold\",\"level\":5,\"beta\":true}                       | 200    |
      | matching, aud as an array                | {\"active\":true,\"aud\":[\"other-api\",\"ota-api\"],\"tier\":\"gold\",\"level\":5,\"beta\":true}       | 200    |
      | matching, claims as strings              | {\"active\":true,\"aud\":\"ota-api\",\"tier\":\"gold\",\"level\":\"5\",\"beta\":\"true\"}               | 200    |
      | another audience                         | {\"active\":true,\"aud\":\"other-api\",\"tier\":\"gold\",\"level\":5,\"beta\":true}                     | 401    |
      | missing the audience                     | {\"active\":true,\"tier\":\"gold\",\"level\":5,\"beta\":true}                                          | 401    |
      | a different number claim                 | {\"active\":true,\"aud\":\"ota-api\",\"tier\":\"gold\",\"level\":6,\"beta\":true}                       | 401    |
      | a different boolean claim                | {\"active\":true,\"aud\":\"ota-api\",\"tier\":\"gold\",\"level\":5,\"beta\":false}                      | 401    |
      | missing a required claim                 | {\"active\":true,\"aud\":\"ota-api\",\"level\":5,\"beta\":true}                                        | 401    |

  # OTA21: userIdClaim names the introspection member that becomes the analytics user ID; when the
  # member is absent the user ID falls back to sub. The backend never sees the user ID, so the
  # scenario waits for each request's analytics event and reads the block's collector. The username
  # and subject are generated for this scenario, so no other event can carry them.
  Scenario: userIdClaim chooses the analytics user ID
    Given I generate a unique value from "ota-user-id" and store it as "apiName"
    And I generate a unique API version from "ota-user-id" and store it as "apiVersion"
    And I generate a unique API context from "/ota-user-id" and store it as "apiContext"
    And I generate a unique value from "otatok" and store it as "namedToken"
    And I generate a unique value from "otatok" and store it as "unnamedToken"
    And I generate a unique value from "ota-username" and store it as "userName"
    And I generate a unique value from "ota-subject" and store it as "subject"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000 |
      | spec.operations        | [{"method":"GET","path":"/get"},{"method":"GET","path":"/named","policies":[{"name":"opaque-token-auth","version":"v1","params":{"issuers":["ota-claims"],"userIdClaim":"username"}}]},{"method":"GET","path":"/unnamed","policies":[{"name":"opaque-token-auth","version":"v1","params":{"issuers":["ota-claims"],"userIdClaim":"username"}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get" until status 200

    When I send a "PUT" request to the "fault-injection" service at "/test/scripts/ota-claims" with body:
      """
      {"forwardPort":3010,"steps":[]}
      """
    Then the response status code should be 200

    When I send a "PUT" request to the "capture" service at "/test/responses?path=/introspect/ota-claims" with body:
      """
      {"status":200,"contentType":"application/json","body":"{\"active\":true,\"sub\":\"${CTX:subject}\",\"username\":\"${CTX:userName}\"}"}
      """
    Then the response status code should be 200
    When I clear all headers
    And I set header "Authorization" to "Bearer ${CTX:namedToken}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/named"
    Then the response status code should be 200
    And the latest analytics event for path "${CTX:apiContext}/${CTX:apiVersion}/named" should have response status 200
    When I send a "GET" request to the "analytics" service at "/test/events"
    Then the response status code should be 200
    And the JSON response array "." should contain an item with "user_id" equal to "${CTX:userName}"
    And the JSON response array "." should not contain an item with "user_id" equal to "${CTX:subject}"

    When I send a "PUT" request to the "capture" service at "/test/responses?path=/introspect/ota-claims" with body:
      """
      {"status":200,"contentType":"application/json","body":"{\"active\":true,\"sub\":\"${CTX:subject}\"}"}
      """
    Then the response status code should be 200
    When I clear all headers
    And I set header "Authorization" to "Bearer ${CTX:unnamedToken}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/unnamed"
    Then the response status code should be 200
    And the latest analytics event for path "${CTX:apiContext}/${CTX:apiVersion}/unnamed" should have response status 200
    When I send a "GET" request to the "analytics" service at "/test/events"
    Then the response status code should be 200
    And the JSON response array "." should contain an item with "user_id" equal to "${CTX:subject}"

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
