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
# KIND, either express or implied. See the License for the
# specific language governing permissions and limitations
# under the License.
# --------------------------------------------------------------------

@redirect
Feature: Redirect policy attachment, other policies and API lifecycle
  As an API developer
  I want the redirect to apply wherever it is attached and through every change to the API
  So that clients are always sent to the configured target

  # Attachment level, authentication, rate limiting and rewriting before the redirect, concurrent
  # traffic, and API updates and recreation. Each API forwards to a capture service that records
  # each request under its path. A lookup returns 204 when no request reached that path.

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"
    And I resolve the "capture" service URL at "" and store it as "captureUpstream"

  # The second API has the same operations and upstream but no redirect. Its requests make the same
  # three lookups return 200, so the 204s before them show that no redirected request reached the
  # backend.
  Scenario: Apply Redirect at API level and invoke multiple operations
    Given I generate a unique value from "rd-api-level" and store it as "apiName"
    And I generate a unique API version from "rd-api-level" and store it as "apiVersion"
    And I generate a unique API context from "/rd-api-level" and store it as "apiContext"
    And I generate a unique value from "rd-api-level-plain" and store it as "plainName"
    And I generate a unique API version from "rd-api-level-plain" and store it as "plainVersion"
    And I generate a unique API context from "/rd-api-level-plain" and store it as "plainContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | ${CTX:captureUpstream}/${CTX:apiName} |
      | spec.policies          | [{"name":"redirect","version":"v0","params":{"statusCode":302,"scheme":"https","hostname":"shop.example.org","path":{"mode":"full","value":"/all"}}}] |
      | spec.operations        | [{"method":"GET","path":"/items"},{"method":"POST","path":"/orders"},{"method":"DELETE","path":"/carts"}] |
    Then the resource creation response should indicate successful deployment

    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:plainName} |
      | spec.displayName       | ${CTX:plainName} |
      | spec.version           | ${CTX:plainVersion} |
      | spec.context           | ${CTX:plainContext}/$version |
      | spec.upstream.main.url | ${CTX:captureUpstream}/${CTX:apiName} |
      | spec.operations        | [{"method":"GET","path":"/items"},{"method":"POST","path":"/orders"},{"method":"DELETE","path":"/carts"}] |
    Then the resource creation response should indicate successful deployment

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/items" until status 302
    Then the response header "Location" should be "https://shop.example.org/all"

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/orders"
    Then the response status code should be 302
    And the response header "Location" should be "https://shop.example.org/all"

    When I send a "DELETE" request to "${CTX:apiContext}/${CTX:apiVersion}/carts"
    Then the response status code should be 302
    And the response header "Location" should be "https://shop.example.org/all"

    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:apiName}/items"
    Then the response status code should be 204

    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:apiName}/orders"
    Then the response status code should be 204

    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:apiName}/carts"
    Then the response status code should be 204

    When I send a "GET" request to "${CTX:plainContext}/${CTX:plainVersion}/items" until status 200
    Then the response status code should be 200

    When I send a "POST" request to "${CTX:plainContext}/${CTX:plainVersion}/orders"
    Then the response status code should be 200

    When I send a "DELETE" request to "${CTX:plainContext}/${CTX:plainVersion}/carts"
    Then the response status code should be 200

    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:apiName}/items"
    Then the response status code should be 200

    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:apiName}/orders"
    Then the response status code should be 200

    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:apiName}/carts"
    Then the response status code should be 200

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/items" until status 404

    When I delete the API "${CTX:plainName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:plainContext}/${CTX:plainVersion}/items" until status 404

  Scenario: Apply Redirect only to one operation
    Given I generate a unique value from "rd-op-level" and store it as "apiName"
    And I generate a unique API version from "rd-op-level" and store it as "apiVersion"
    And I generate a unique API context from "/rd-op-level" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | ${CTX:captureUpstream}/${CTX:apiName} |
      | spec.operations        | [{"method":"GET","path":"/go","policies":[{"name":"redirect","version":"v0","params":{"statusCode":302,"scheme":"https","hostname":"shop.example.org","path":{"mode":"full","value":"/moved"}}}]},{"method":"GET","path":"/plain"}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/plain" until status 200

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/go"
    Then the response status code should be 302
    And the response header "Location" should be "https://shop.example.org/moved"

    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:apiName}/go"
    Then the response status code should be 204

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/plain"
    Then the response status code should be 200
    And the response header "Location" should not exist

    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:apiName}/plain"
    Then the response status code should be 200

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/plain" until status 404

  Scenario: Configure different redirect targets for different operations
    Given I generate a unique value from "rd-two-targets" and store it as "apiName"
    And I generate a unique API version from "rd-two-targets" and store it as "apiVersion"
    And I generate a unique API context from "/rd-two-targets" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | ${CTX:captureUpstream}/${CTX:apiName} |
      | spec.operations        | [{"method":"GET","path":"/first","policies":[{"name":"redirect","version":"v0","params":{"statusCode":301,"scheme":"https","hostname":"one.example.org","path":{"mode":"full","value":"/first"}}}]},{"method":"GET","path":"/second","policies":[{"name":"redirect","version":"v0","params":{"statusCode":307,"scheme":"https","hostname":"two.example.org","path":{"mode":"full","value":"/second"}}}]},{"method":"GET","path":"/plain"}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/plain" until status 200

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/first"
    Then the response status code should be 301
    And the response header "Location" should be "https://one.example.org/first"

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/second"
    Then the response status code should be 307
    And the response header "Location" should be "https://two.example.org/second"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/plain" until status 404

  # The request repeats to show that no redirected request reaches the backend, the first or a later
  # one.
  Scenario: Confirm backend behavior while Redirect is enabled
    Given I generate a unique value from "rd-no-backend" and store it as "apiName"
    And I generate a unique API version from "rd-no-backend" and store it as "apiVersion"
    And I generate a unique API context from "/rd-no-backend" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | ${CTX:captureUpstream}/${CTX:apiName} |
      | spec.operations        | [{"method":"GET","path":"/go","policies":[{"name":"redirect","version":"v0","params":{"statusCode":302,"scheme":"https","hostname":"shop.example.org","path":{"mode":"full","value":"/moved"}}}]},{"method":"GET","path":"/plain"}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/plain" until status 200

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/go"
    Then the response status code should be 302
    And the response header "Location" should be "https://shop.example.org/moved"

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/go"
    Then the response status code should be 302
    And the response header "Location" should be "https://shop.example.org/moved"

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/go"
    Then the response status code should be 302
    And the response header "Location" should be "https://shop.example.org/moved"

    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:apiName}/go"
    Then the response status code should be 204

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/plain"
    Then the response status code should be 200

    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:apiName}/plain"
    Then the response status code should be 200

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/plain" until status 404

  # The first Authorization value is rd-member:rd-wrong-pass-0123, the second
  # rd-member:rd-member-pass-0123.
  Scenario: Combine Redirect with authentication before it
    Given I generate a unique value from "rd-auth" and store it as "apiName"
    And I generate a unique API version from "rd-auth" and store it as "apiVersion"
    And I generate a unique API context from "/rd-auth" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | ${CTX:captureUpstream}/${CTX:apiName} |
      | spec.operations        | [{"method":"GET","path":"/go","policies":[{"name":"basic-auth","version":"v1","params":{"username":"rd-member","password":"rd-member-pass-0123"}},{"name":"redirect","version":"v0","params":{"statusCode":302,"scheme":"https","hostname":"shop.example.org","path":{"mode":"full","value":"/member"}}}]}] |
    Then the resource creation response should indicate successful deployment

    When I clear all headers
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/go" until status 401
    Then the response header "Location" should not exist

    When I set header "Authorization" to "Basic cmQtbWVtYmVyOnJkLXdyb25nLXBhc3MtMDEyMw=="
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/go"
    Then the response status code should be 401
    And the response header "Location" should not exist

    When I set header "Authorization" to "Basic cmQtbWVtYmVyOnJkLW1lbWJlci1wYXNzLTAxMjM="
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/go"
    Then the response status code should be 302
    And the response header "Location" should be "https://shop.example.org/member"

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/go" until status 404

  # The limit is two requests per hour. The first 302 is request one: a 404 before the route exists
  # does not count. The same request then repeats to use up the limit and to exceed it.
  Scenario: Combine Redirect with rate limiting before it
    Given I generate a unique value from "rd-ratelimit" and store it as "apiName"
    And I generate a unique API version from "rd-ratelimit" and store it as "apiVersion"
    And I generate a unique API context from "/rd-ratelimit" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | ${CTX:captureUpstream}/${CTX:apiName} |
      | spec.operations        | [{"method":"GET","path":"/go","policies":[{"name":"basic-ratelimit","version":"v1","params":{"limits":[{"requests":2,"duration":"1h"}]}},{"name":"redirect","version":"v0","params":{"statusCode":302,"scheme":"https","hostname":"shop.example.org","path":{"mode":"full","value":"/limited"}}}]}] |
    Then the resource creation response should indicate successful deployment

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/go" until status 302
    Then the response header "Location" should be "https://shop.example.org/limited"

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/go"
    Then the response status code should be 302
    And the response header "Location" should be "https://shop.example.org/limited"

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/go"
    Then the response status code should be 429
    And the response header "Location" should not exist

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/go" until status 404

  # statusCode is left at its default, 302. request-rewrite changes the path to /rewritten on both
  # operations. /rewritten-only has no redirect, so its request reaches the backend as /rewritten
  # and shows that the rewrite works. This scenario skips Gateway 1.1.0, where Location differs.
  Scenario: Place request transformation before Redirect
    Given the gateway version satisfies ">=1.2.0"
    And I generate a unique value from "rd-transform" and store it as "apiName"
    And I generate a unique API version from "rd-transform" and store it as "apiVersion"
    And I generate a unique API context from "/rd-transform" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | ${CTX:captureUpstream}/${CTX:apiName} |
      | spec.operations        | [{"method":"GET","path":"/go","policies":[{"name":"request-rewrite","version":"v1","params":{"pathRewrite":{"type":"ReplaceFullPath","replaceFullPath":"/rewritten"}}},{"name":"redirect","version":"v0","params":{"scheme":"https","hostname":"shop.example.org"}}]},{"method":"GET","path":"/rewritten-only","policies":[{"name":"request-rewrite","version":"v1","params":{"pathRewrite":{"type":"ReplaceFullPath","replaceFullPath":"/rewritten"}}}]}] |
    Then the resource creation response should indicate successful deployment

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/go" until status 302
    Then the response header "Location" should be "https://shop.example.org${CTX:apiContext}/${CTX:apiVersion}/go"

    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:apiName}/rewritten"
    Then the response status code should be 204

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/rewritten-only"
    Then the response status code should be 200

    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:apiName}/rewritten"
    Then the response status code should be 200

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/go" until status 404

  # After each update, the poll waits until a request shows the new configuration. The two requests
  # after it check that none falls back to the old configuration.
  Scenario: Add, modify, or remove Redirect on an already deployed API
    Given I generate a unique value from "rd-update" and store it as "apiName"
    And I generate a unique API version from "rd-update" and store it as "apiVersion"
    And I generate a unique API context from "/rd-update" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | ${CTX:captureUpstream}/${CTX:apiName} |
      | spec.operations        | [{"method":"GET","path":"/go"}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/go" until status 200

    When I update API "${CTX:apiName}" from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | ${CTX:captureUpstream}/${CTX:apiName} |
      | spec.operations        | [{"method":"GET","path":"/go","policies":[{"name":"redirect","version":"v0","params":{"statusCode":302,"scheme":"https","hostname":"old.example.org","path":{"mode":"full","value":"/old"}}}]}] |
    Then the API update response should indicate successful deployment

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/go" until status 302
    Then the response header "Location" should be "https://old.example.org/old"

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/go"
    Then the response status code should be 302
    And the response header "Location" should be "https://old.example.org/old"

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/go"
    Then the response status code should be 302
    And the response header "Location" should be "https://old.example.org/old"

    When I update API "${CTX:apiName}" from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | ${CTX:captureUpstream}/${CTX:apiName} |
      | spec.operations        | [{"method":"GET","path":"/go","policies":[{"name":"redirect","version":"v0","params":{"statusCode":307,"scheme":"https","hostname":"new.example.org","path":{"mode":"full","value":"/new"}}}]}] |
    Then the API update response should indicate successful deployment

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/go" until status 307
    Then the response header "Location" should be "https://new.example.org/new"

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/go"
    Then the response status code should be 307
    And the response header "Location" should be "https://new.example.org/new"

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/go"
    Then the response status code should be 307
    And the response header "Location" should be "https://new.example.org/new"

    When I update API "${CTX:apiName}" from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | ${CTX:captureUpstream}/${CTX:apiName} |
      | spec.operations        | [{"method":"GET","path":"/go"}] |
    Then the API update response should indicate successful deployment

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/go" until status 200
    Then the response header "Location" should not exist

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/go"
    Then the response status code should be 200
    And the response header "Location" should not exist

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/go"
    Then the response status code should be 200
    And the response header "Location" should not exist

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/go" until status 404

  # Both steps send 100 requests, up to 25 at a time. The Location of every response is checked
  # after the first. The second step checks every status itself: each response must return the 302
  # in the row of its header value.
  Scenario: Send high-volume/concurrent traffic to a redirected operation
    Given I generate a unique value from "rd-concurrent" and store it as "apiName"
    And I generate a unique API version from "rd-concurrent" and store it as "apiVersion"
    And I generate a unique API context from "/rd-concurrent" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | ${CTX:captureUpstream}/${CTX:apiName} |
      | spec.operations        | [{"method":"GET","path":"/go","policies":[{"name":"redirect","version":"v0","params":{"statusCode":302,"scheme":"https","hostname":"shop.example.org","path":{"mode":"full","value":"/busy"}}}]},{"method":"GET","path":"/plain"}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/plain" until status 200

    When I send 100 concurrent "GET" requests to "${CTX:apiContext}/${CTX:apiVersion}/go" identified by the "X-Request-Number" header, every other one also carrying the "X-Extra" header
    Then every concurrent response should carry the "Location" header with value "https://shop.example.org/busy"

    When I send 100 concurrent "GET" requests to "${CTX:apiContext}/${CTX:apiVersion}/go" alternating the "X-Request-Number" header:
      | first  | 302 |
      | second | 302 |

    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:apiName}/go"
    Then the response status code should be 204

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/plain"
    Then the response status code should be 200

    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:apiName}/plain"
    Then the response status code should be 200

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/plain" until status 404

  # The recreated API has the same name, version and context. The last poll stops at 301 or 307, so
  # an old 301 ends it and fails the status check.
  Scenario: Delete and recreate an API with different redirect configuration
    Given I generate a unique value from "rd-recreate" and store it as "apiName"
    And I generate a unique API version from "rd-recreate" and store it as "apiVersion"
    And I generate a unique API context from "/rd-recreate" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | ${CTX:captureUpstream}/${CTX:apiName} |
      | spec.operations        | [{"method":"GET","path":"/go","policies":[{"name":"redirect","version":"v0","params":{"statusCode":301,"scheme":"https","hostname":"old.example.org","path":{"mode":"full","value":"/old"}}}]}] |
    Then the resource creation response should indicate successful deployment

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/go" until status 301
    Then the response header "Location" should be "https://old.example.org/old"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/go" until status 404

    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | ${CTX:captureUpstream}/${CTX:apiName} |
      | spec.operations        | [{"method":"GET","path":"/go","policies":[{"name":"redirect","version":"v0","params":{"statusCode":307,"scheme":"https","hostname":"new.example.org","path":{"mode":"full","value":"/new"}}}]}] |
    Then the resource creation response should indicate successful deployment

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/go" until status 301 or 307
    Then the response status code should be 307
    And the response header "Location" should be "https://new.example.org/new"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/go" until status 404
