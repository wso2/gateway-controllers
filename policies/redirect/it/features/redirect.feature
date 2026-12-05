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
Feature: Redirect responses
  As an API user
  I want gateway routing behavior to follow the configured rules
  So that requests reach the intended endpoint and response

  # Redirect statuses, request methods, targets and prefix mode. The scenarios that check that the
  # backend is not called forward to a capture service that records each request under its path. A
  # lookup returns 204 when no request reached that path, and 200 for /plain, which has no redirect.

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"


  Scenario: Redirect to a different host defaults to 302 and preserves scheme, port and path
    Given I generate a unique value from "redirect-1" and store it as "apiName1"
    And I generate a unique API context from "/redirect-1" and store it as "apiContext1"

    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion                 | ${CTX:gatewaySpecVersion}        |
      | name                       | ${CTX:apiName1}                  |
      | spec.displayName            | Redirect-Host-Test                |
      | spec.version                | v1.0.0                            |
      | spec.context                | ${CTX:apiContext1}/$version       |
      | spec.upstream.main.url      | http://testbench:3000             |
      | spec.operations             | [{"method":"GET","path":"/probe"},{"method":"GET","path":"/go","policies":[{"name":"redirect","version":"v0","params":{"hostname":"example.org"}}]}] |
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext1}/v1.0.0/probe" until status 200
    When I send a "GET" request to "${CTX:apiContext1}/v1.0.0/go"
    Then the response status code should be 302
    And the response header "Location" should match pattern "^http://example\.org:[0-9]+${CTX:apiContext1}/v1\.0\.0/go$"

    When I delete the API "${CTX:apiName1}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext1}/v1.0.0/probe" until status 404


  Scenario Outline: Configure a permanent redirect such as 301 or 308 (<status>)
    Given I generate a unique value from "redirect-2" and store it as "apiName"
    And I generate a unique API version from "redirect-2" and store it as "apiVersion"
    And I generate a unique API context from "/redirect-2" and store it as "apiContext"
    And I resolve the "capture" service URL at "" and store it as "captureUpstream"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | ${CTX:captureUpstream}/${CTX:apiName} |
      | spec.operations        | [{"method":"GET","path":"/go","policies":[{"name":"redirect","version":"v0","params":{"statusCode":<status>,"scheme":"https","hostname":"moved.example.org"}}]},{"method":"GET","path":"/plain"}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/plain" until status 200

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/go"
    Then the response status code should be <status>
    And the response header "Location" should be "https://moved.example.org${CTX:apiContext}/${CTX:apiVersion}/go"

    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:apiName}/go"
    Then the response status code should be 204

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/plain"
    Then the response status code should be 200

    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:apiName}/plain"
    Then the response status code should be 200

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/plain" until status 404

    Examples:
      | status |
      | 301    |
      | 308    |


  Scenario: Scheme upgrade to https drops the default port and preserves host and path
    Given I generate a unique value from "redirect-3" and store it as "apiName3"
    And I generate a unique API context from "/redirect-3" and store it as "apiContext3"

    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion                 | ${CTX:gatewaySpecVersion}        |
      | name                       | ${CTX:apiName3}                  |
      | spec.displayName            | Redirect-Scheme-Test              |
      | spec.version                | v1.0.0                            |
      | spec.context                | ${CTX:apiContext3}/$version       |
      | spec.upstream.main.url      | http://testbench:3000             |
      | spec.operations             | [{"method":"GET","path":"/probe"},{"method":"GET","path":"/go","policies":[{"name":"redirect","version":"v0","params":{"scheme":"https"}}]}] |
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext3}/v1.0.0/probe" until status 200
    When I send a "GET" request to "${CTX:apiContext3}/v1.0.0/go"
    Then the response status code should be 302
    And the response header "Location" should match pattern "^https://[^/:]+${CTX:apiContext3}/v1\.0\.0/go$"

    When I delete the API "${CTX:apiName3}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext3}/v1.0.0/probe" until status 404


  Scenario: Full path replacement rewrites the entire path
    Given I generate a unique value from "redirect-4" and store it as "apiName4"
    And I generate a unique API context from "/redirect-4" and store it as "apiContext4"

    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion                 | ${CTX:gatewaySpecVersion}        |
      | name                       | ${CTX:apiName4}                  |
      | spec.displayName            | Redirect-FullPath-Test            |
      | spec.version                | v1.0.0                            |
      | spec.context                | ${CTX:apiContext4}/$version       |
      | spec.upstream.main.url      | http://testbench:3000             |
      | spec.operations             | [{"method":"GET","path":"/probe"},{"method":"GET","path":"/go","policies":[{"name":"redirect","version":"v0","params":{"hostname":"example.org","path":{"mode":"full","value":"/v2/target"}}}]}] |
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext4}/v1.0.0/probe" until status 200
    When I send a "GET" request to "${CTX:apiContext4}/v1.0.0/go"
    Then the response status code should be 302
    And the response header "Location" should match pattern "^http://example\.org:[0-9]+/v2/target$"

    When I delete the API "${CTX:apiName4}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext4}/v1.0.0/probe" until status 404


  Scenario: Configure a valid redirect URL and supported redirect status code, then invoke the API
    Given I generate a unique value from "redirect-5" and store it as "apiName"
    And I generate a unique API version from "redirect-5" and store it as "apiVersion"
    And I generate a unique API context from "/redirect-5" and store it as "apiContext"
    And I resolve the "capture" service URL at "" and store it as "captureUpstream"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | ${CTX:captureUpstream}/${CTX:apiName} |
      | spec.operations        | [{"method":"GET","path":"/go","policies":[{"name":"redirect","version":"v0","params":{"statusCode":308,"scheme":"https","hostname":"newhost.example.com","port":8443,"path":{"mode":"full","value":"/moved"}}}]},{"method":"GET","path":"/plain"}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/plain" until status 200

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/go"
    Then the response status code should be 308
    And the response header "Location" should be "https://newhost.example.com:8443/moved"

    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:apiName}/go"
    Then the response status code should be 204

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/plain"
    Then the response status code should be 200

    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:apiName}/plain"
    Then the response status code should be 200

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/plain" until status 404

  # The response must match the expected error response recorded from the policy before a
  # change (resources/expected-error-responses), so a change a client could observe fails.
  Scenario: redirect returns its configured permanent redirect unchanged
    Given I generate a unique value from "compat-redirect" and store it as "apiName"
    And I generate a unique API version from "compat-redirect" and store it as "apiVersion"
    And I generate a unique API context from "/compat-redirect" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000 |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"GET","path":"/old","policies":[{"name":"redirect","version":"v0","params":{"statusCode":301,"scheme":"https","hostname":"example.org","port":8443,"path":{"mode":"full","value":"/moved"}}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/old"
    Then the response status code should be 301
    And the response should match the expected error response "redirect-configured-301"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  Scenario Outline: Configure a temporary redirect such as 302 or 307 (<status>)
    Given I generate a unique value from "rd-temporary" and store it as "apiName"
    And I generate a unique API version from "rd-temporary" and store it as "apiVersion"
    And I generate a unique API context from "/rd-temporary" and store it as "apiContext"
    And I resolve the "capture" service URL at "" and store it as "captureUpstream"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | ${CTX:captureUpstream}/${CTX:apiName} |
      | spec.operations        | [{"method":"GET","path":"/go","policies":[{"name":"redirect","version":"v0","params":{"statusCode":<status>,"scheme":"https","hostname":"temp.example.org","path":{"mode":"full","value":"/maintenance"}}}]},{"method":"GET","path":"/plain"}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/plain" until status 200

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/go"
    Then the response status code should be <status>
    And the response header "Location" should be "https://temp.example.org/maintenance"

    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:apiName}/go"
    Then the response status code should be 204

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/plain"
    Then the response status code should be 200

    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:apiName}/plain"
    Then the response status code should be 200

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/plain" until status 404

    Examples:
      | status |
      | 302    |
      | 307    |

  Scenario: Verify redirect behavior for GET requests
    Given I generate a unique value from "rd-get" and store it as "apiName"
    And I generate a unique API version from "rd-get" and store it as "apiVersion"
    And I generate a unique API context from "/rd-get" and store it as "apiContext"
    And I resolve the "capture" service URL at "" and store it as "captureUpstream"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | ${CTX:captureUpstream}/${CTX:apiName} |
      | spec.operations        | [{"method":"GET","path":"/go","policies":[{"name":"redirect","version":"v0","params":{"statusCode":302,"scheme":"https","hostname":"shop.example.org","path":{"mode":"full","value":"/get"}}}]},{"method":"GET","path":"/plain"}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/plain" until status 200

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/go"
    Then the response status code should be 302
    And the response header "Location" should be "https://shop.example.org/get"

    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:apiName}/go"
    Then the response status code should be 204

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/plain"
    Then the response status code should be 200

    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:apiName}/plain"
    Then the response status code should be 200

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/plain" until status 404

  # POST uses two statuses, so a status chosen by the method and not by the configuration fails.
  Scenario Outline: Verify redirect behavior for POST/PUT/PATCH/DELETE where supported (<method>, <status>)
    Given I generate a unique value from "rd-methods" and store it as "apiName"
    And I generate a unique API version from "rd-methods" and store it as "apiVersion"
    And I generate a unique API context from "/rd-methods" and store it as "apiContext"
    And I resolve the "capture" service URL at "" and store it as "captureUpstream"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | ${CTX:captureUpstream}/${CTX:apiName} |
      | spec.operations        | [{"method":"<method>","path":"/go","policies":[{"name":"redirect","version":"v0","params":{"statusCode":<status>,"scheme":"https","hostname":"shop.example.org","path":{"mode":"full","value":"/orders"}}}]},{"method":"GET","path":"/plain"}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/plain" until status 200

    When I send a "<method>" request to "${CTX:apiContext}/${CTX:apiVersion}/go" with body:
      """
      {"item":"shoes"}
      """
    Then the response status code should be <status>
    And the response header "Location" should be "https://shop.example.org/orders"

    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:apiName}/go"
    Then the response status code should be 204

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/plain"
    Then the response status code should be 200

    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:apiName}/plain"
    Then the response status code should be 200

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/plain" until status 404

    Examples:
      | method | status |
      | POST   | 307    |
      | POST   | 302    |
      | PUT    | 308    |
      | PATCH  | 302    |
      | DELETE | 303    |

  # statusCode is left at its default, 302. 443 is the default port of https, so Location leaves it
  # out.
  Scenario: Configure an absolute HTTPS URL as the redirect target
    Given I generate a unique value from "rd-https" and store it as "apiName"
    And I generate a unique API version from "rd-https" and store it as "apiVersion"
    And I generate a unique API context from "/rd-https" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000 |
      | spec.operations        | [{"method":"GET","path":"/go","policies":[{"name":"redirect","version":"v0","params":{"scheme":"https","hostname":"secure.example.org","port":443,"path":{"mode":"full","value":"/account"}}}]},{"method":"GET","path":"/plain"}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/plain" until status 200

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/go"
    Then the response status code should be 302
    And the response header "Location" should be "https://secure.example.org/account"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/plain" until status 404

  # statusCode is left at its default, 302.
  Scenario: Configure an absolute HTTP URL where allowed
    Given I generate a unique value from "rd-http" and store it as "apiName"
    And I generate a unique API version from "rd-http" and store it as "apiVersion"
    And I generate a unique API context from "/rd-http" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000 |
      | spec.operations        | [{"method":"GET","path":"/go","policies":[{"name":"redirect","version":"v0","params":{"scheme":"http","hostname":"plain.example.org","path":{"mode":"full","value":"/account"}}}]},{"method":"GET","path":"/plain"}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/plain" until status 200

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/go"
    Then the response status code should be 302
    And the response header "Location" should be "http://plain.example.org/account"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/plain" until status 404

  # statusCode is left at its default, 302. The target of /configured has a query of its own. The
  # target of /kept has none, so Location keeps the query of the request.
  Scenario: Configure redirect target containing path and query parameters
    Given I generate a unique value from "rd-path-query" and store it as "apiName"
    And I generate a unique API version from "rd-path-query" and store it as "apiVersion"
    And I generate a unique API context from "/rd-path-query" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000 |
      | spec.operations        | [{"method":"GET","path":"/configured","policies":[{"name":"redirect","version":"v0","params":{"scheme":"https","hostname":"shop.example.org","path":{"mode":"full","value":"/v2/catalog?source=legacy&lang=en"}}}]},{"method":"GET","path":"/kept","policies":[{"name":"redirect","version":"v0","params":{"scheme":"https","hostname":"shop.example.org","path":{"mode":"full","value":"/v2/catalog"}}}]},{"method":"GET","path":"/plain"}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/plain" until status 200

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/configured"
    Then the response status code should be 302
    And the response header "Location" should be "https://shop.example.org/v2/catalog?source=legacy&lang=en"

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/kept?page=2&sort=asc"
    Then the response status code should be 302
    And the response header "Location" should be "https://shop.example.org/v2/catalog?page=2&sort=asc"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/plain" until status 404

  # statusCode is left at its default, 302.
  Scenario: Configure encoded characters or special URL characters in the redirect target
    Given I generate a unique value from "rd-encoded" and store it as "apiName"
    And I generate a unique API version from "rd-encoded" and store it as "apiVersion"
    And I generate a unique API context from "/rd-encoded" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000 |
      | spec.operations        | [{"method":"GET","path":"/go","policies":[{"name":"redirect","version":"v0","params":{"scheme":"https","hostname":"shop.example.org","path":{"mode":"full","value":"/caf%C3%A9/a%20b%2Fc;v=1,2/~user+x@home"}}}]},{"method":"GET","path":"/plain"}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/plain" until status 200

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/go"
    Then the response status code should be 302
    And the response header "Location" should be "https://shop.example.org/caf%C3%A9/a%20b%2Fc;v=1,2/~user+x@home"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/plain" until status 404

  # statusCode is left at its default, 302. Only the /shoes part of the path, which the operation
  # matches, should be replaced, so Location should keep the API context in front of /footwear/nike.
  # The policy looks for /shoes at the start of the full path, which starts with the context, so it
  # wrongly puts /footwear in front of the whole path.
  @known-issue
  Scenario: Prefix path replacement keeps the API context and the rest of the path
    Given I generate a unique value from "rd-prefix" and store it as "apiName"
    And I generate a unique API version from "rd-prefix" and store it as "apiVersion"
    And I generate a unique API context from "/rd-prefix" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000 |
      | spec.operations        | [{"method":"GET","path":"/shoes/*","policies":[{"name":"redirect","version":"v0","params":{"scheme":"https","hostname":"shop.example.org","path":{"mode":"prefix","value":"/footwear"}}}]},{"method":"GET","path":"/plain"}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/plain" until status 200

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/shoes/nike"
    Then the response status code should be 302
    And the response header "Location" should be "https://shop.example.org${CTX:apiContext}/${CTX:apiVersion}/footwear/nike"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/plain" until status 404

  # statusCode is left at its default, 302. The API context is /, so the generated value that starts
  # each operation path keeps the routes unique. It is part of the replaced prefix.
  Scenario: Prefix path replacement keeps the rest of the path when the API context is /
    Given I generate a unique value from "rd-prefix-root" and store it as "apiName"
    And I generate a unique API version from "rd-prefix-root" and store it as "apiVersion"
    And I generate a unique API context from "/rd-prefix-root" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | / |
      | spec.upstream.main.url | http://testbench:3000 |
      | spec.operations        | [{"method":"GET","path":"${CTX:apiContext}/shoes/*","policies":[{"name":"redirect","version":"v0","params":{"scheme":"https","hostname":"shop.example.org","path":{"mode":"prefix","value":"/footwear"}}}]},{"method":"GET","path":"${CTX:apiContext}/plain"}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/plain" until status 200

    When I send a "GET" request to "${CTX:apiContext}/shoes/nike"
    Then the response status code should be 302
    And the response header "Location" should be "https://shop.example.org/footwear/nike"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/plain" until status 404

  # statusCode is left at its default, 302. The API context is /, as in the scenario above. The
  # request path is the whole prefix, so nothing follows the replacement in Location.
  Scenario Outline: Prefix path replacement when the request path is exactly the matched prefix (<replacement>)
    Given I generate a unique value from "rd-prefix-exact" and store it as "apiName"
    And I generate a unique API version from "rd-prefix-exact" and store it as "apiVersion"
    And I generate a unique API context from "/rd-prefix-exact" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | / |
      | spec.upstream.main.url | http://testbench:3000 |
      | spec.operations        | [{"method":"GET","path":"${CTX:apiContext}/shoes/*","policies":[{"name":"redirect","version":"v0","params":{"scheme":"https","hostname":"shop.example.org","path":{"mode":"prefix","value":"<replacement>"}}}]},{"method":"GET","path":"${CTX:apiContext}/plain"}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/plain" until status 200

    When I send a "GET" request to "${CTX:apiContext}/shoes"
    Then the response status code should be 302
    And the response header "Location" should be "https://shop.example.org<replacement>"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/plain" until status 404

    Examples:
      | replacement |
      | /footwear   |
      | /           |

  # statusCode is left at its default, 302. The prefix of a /* operation is /, so the replacement
  # goes before the whole request path. The API context is / too. The API has a virtual host of its
  # own, so /* gets only the requests sent to that host.
  Scenario: Prefix path replacement on a /* operation
    Given I generate a unique value from "rd-prefix-wildcard" and store it as "apiName"
    And I generate a unique API version from "rd-prefix-wildcard" and store it as "apiVersion"
    And I generate a unique resource name from "rd-prefix-wildcard" and store it as "vhost"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | / |
      | spec.vhosts            | {"main":"${CTX:vhost}"} |
      | spec.upstream.main.url | http://testbench:3000 |
      | spec.operations        | [{"method":"GET","path":"/*","policies":[{"name":"redirect","version":"v0","params":{"scheme":"https","hostname":"shop.example.org","path":{"mode":"prefix","value":"/footwear"}}}]}] |
    Then the resource creation response should indicate successful deployment

    When I set request host to "${CTX:vhost}"
    And I send a "GET" request to "/shoes/nike" until status 302
    Then the response header "Location" should be "https://shop.example.org/footwear/shoes/nike"

    When I reset the request
    And I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
    When I set request host to "${CTX:vhost}"
    And I send a "GET" request to "/shoes/nike" until status 404

    When I reset the request
