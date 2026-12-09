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
# KIND, either express or implied.  See the License for the
# specific language governing permissions and limitations
# under the License.
# --------------------------------------------------------------------

@url-guardrail
Feature: URL guardrail policy URL forms
  As an API developer
  I want each URL in a request to be judged by the server it names
  So that only URLs that work reach my backend

  # Status codes, failed connections, HTTPS, repeated URLs and where a URL ends. Request validation
  # is on only with "enabled": true. The backend answers any path with the status given in its
  # statusCode query parameter, and /x?statusCode=404 with 404. Hosts under .invalid never resolve.

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"

  # The backend answers each URL with the 3xx status in its statusCode query parameter.
  Scenario: Validate a URL returning a redirect in the accepted 3xx range
    Given I generate a unique value from "ug-redirect" and store it as "apiName"
    And I generate a unique API version from "ug-redirect" and store it as "apiVersion"
    And I generate a unique API context from "/ug-redirect" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000 |
      | spec.operations        | [{"method":"GET","path":"/get"},{"method":"POST","path":"/chat","policies":[{"name":"url-guardrail","version":"v1","params":{"request":{"enabled":true,"timeout":5000}}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get" until status 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"messages":[{"role":"user","content":"see http://testbench:3000/x?statusCode=300 and http://testbench:3000/x?statusCode=301 and http://testbench:3000/x?statusCode=302 and http://testbench:3000/x?statusCode=303"}]}
      """
    Then the response status code should be 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"messages":[{"role":"user","content":"see http://testbench:3000/x?statusCode=304 and http://testbench:3000/x?statusCode=307 and http://testbench:3000/x?statusCode=308"}]}
      """
    Then the response status code should be 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"messages":[{"role":"user","content":"see http://testbench:3000/x?statusCode=404"}]}
      """
    Then the response status code should be 422
    And the JSON response field "type" should be "URL_GUARDRAIL"
    And the JSON response field "message.actionReason" should be "Violation of url validity detected."
    And the JSON response field "message.direction" should be "REQUEST"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get" until status 404

  Scenario Outline: Validate a URL returning HTTP 400, 404, or 500 (<status>)
    Given I generate a unique value from "ug-status" and store it as "apiName"
    And I generate a unique API version from "ug-status" and store it as "apiVersion"
    And I generate a unique API context from "/ug-status" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000 |
      | spec.operations        | [{"method":"GET","path":"/get"},{"method":"POST","path":"/chat","policies":[{"name":"url-guardrail","version":"v1","params":{"request":{"enabled":true,"timeout":5000}}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get" until status 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"messages":[{"role":"user","content":"see http://testbench:3000/x?statusCode=<status>"}]}
      """
    Then the response status code should be 422
    And the JSON response field "type" should be "URL_GUARDRAIL"
    And the JSON response field "message.actionReason" should be "Violation of url validity detected."
    And the JSON response field "message.direction" should be "REQUEST"

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"messages":[{"role":"user","content":"see http://testbench:3000/x?statusCode=200"}]}
      """
    Then the response status code should be 200

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get" until status 404

    Examples:
      | status |
      | 400    |
      | 404    |
      | 500    |

  # Nothing listens on port 1, so the connection is refused at once. The timeout is 5000 ms, so a
  # check that hung until its timeout would take longer than the 3 seconds allowed.
  Scenario: Validate a URL whose connection is refused, reset, or timed out (refused)
    Given I generate a unique value from "ug-conn-refused" and store it as "apiName"
    And I generate a unique API version from "ug-conn-refused" and store it as "apiVersion"
    And I generate a unique API context from "/ug-conn-refused" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000 |
      | spec.operations        | [{"method":"GET","path":"/get"},{"method":"POST","path":"/chat","policies":[{"name":"url-guardrail","version":"v1","params":{"request":{"enabled":true,"timeout":5000}}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get" until status 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"messages":[{"role":"user","content":"see http://testbench:1/"}]}
      """
    Then the response status code should be 422
    And the JSON response field "type" should be "URL_GUARDRAIL"
    And the JSON response field "message.actionReason" should be "Violation of url validity detected."
    And the JSON response field "message.direction" should be "REQUEST"
    And the gateway should have responded within "3" seconds

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"messages":[{"role":"user","content":"see http://testbench:3000/health"}]}
      """
    Then the response status code should be 200

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get" until status 404

  # The backend answers /delay/10 after 10 seconds, so the check ends at the 1000 ms timeout. The
  # answer takes at least 1 second and at most 2.5.
  Scenario: Validate a URL whose connection is refused, reset, or timed out (timed out)
    Given I generate a unique value from "ug-conn-timeout" and store it as "apiName"
    And I generate a unique API version from "ug-conn-timeout" and store it as "apiVersion"
    And I generate a unique API context from "/ug-conn-timeout" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000 |
      | spec.operations        | [{"method":"GET","path":"/get"},{"method":"POST","path":"/chat","policies":[{"name":"url-guardrail","version":"v1","params":{"request":{"enabled":true,"timeout":1000}}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get" until status 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"messages":[{"role":"user","content":"see http://testbench:3000/delay/10"}]}
      """
    Then the response status code should be 422
    And the JSON response field "type" should be "URL_GUARDRAIL"
    And the JSON response field "message.actionReason" should be "Violation of url validity detected."
    And the JSON response field "message.direction" should be "REQUEST"
    And the gateway should have timed out after "1" seconds with status 422
    And the gateway should have responded within "2.5" seconds

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"messages":[{"role":"user","content":"see http://testbench:3000/health"}]}
      """
    Then the response status code should be 200

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get" until status 404

  # The gateway trusts the certificate of the identity provider mock on port 3015, but not the one
  # the specs service uses on port 3025. The same file is served over http on port 3024.
  Scenario: Validate a valid HTTPS URL
    Given I generate a unique value from "ug-https" and store it as "apiName"
    And I generate a unique API version from "ug-https" and store it as "apiVersion"
    And I generate a unique API context from "/ug-https" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000 |
      | spec.operations        | [{"method":"GET","path":"/get"},{"method":"POST","path":"/chat","policies":[{"name":"url-guardrail","version":"v1","params":{"request":{"enabled":true,"timeout":5000}}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get" until status 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"messages":[{"role":"user","content":"see https://testbench:3015/oauth2/jwks"}]}
      """
    Then the response status code should be 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"messages":[{"role":"user","content":"see http://testbench:3024/specs/petstore-v1.yaml"}]}
      """
    Then the response status code should be 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"messages":[{"role":"user","content":"see https://testbench:3025/specs/petstore-v1.yaml"}]}
      """
    Then the response status code should be 422
    And the JSON response field "type" should be "URL_GUARDRAIL"
    And the JSON response field "message.actionReason" should be "Violation of url validity detected."
    And the JSON response field "message.direction" should be "REQUEST"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get" until status 404

  Scenario: Include the same URL multiple times
    Given I generate a unique value from "ug-duplicate" and store it as "apiName"
    And I generate a unique API version from "ug-duplicate" and store it as "apiVersion"
    And I generate a unique API context from "/ug-duplicate" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000 |
      | spec.operations        | [{"method":"GET","path":"/get"},{"method":"POST","path":"/chat","policies":[{"name":"url-guardrail","version":"v1","params":{"request":{"enabled":true,"timeout":5000}}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get" until status 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"messages":[{"role":"user","content":"see http://testbench:3000/health, again http://testbench:3000/health and once more http://testbench:3000/health"}]}
      """
    Then the response status code should be 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"messages":[{"role":"user","content":"see http://testbench:3000/x?statusCode=404, again http://testbench:3000/x?statusCode=404 and http://testbench:3000/health"}]}
      """
    Then the response status code should be 422
    And the JSON response field "type" should be "URL_GUARDRAIL"
    And the JSON response field "message.actionReason" should be "Violation of url validity detected."
    And the JSON response field "message.direction" should be "REQUEST"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get" until status 404

  # The backend reads the status from statusCode only when the URL ends at the character: a URL
  # that kept it would end in "404<character>", get a 200 and pass.
  Scenario Outline: Include URLs next to commas, quotes, braces, brackets, backslashes, backticks, or asterisks (<case>)
    Given I generate a unique value from "ug-delimiter" and store it as "apiName"
    And I generate a unique API version from "ug-delimiter" and store it as "apiVersion"
    And I generate a unique API context from "/ug-delimiter" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000 |
      | spec.operations        | [{"method":"GET","path":"/get"},{"method":"POST","path":"/validate","policies":[{"name":"url-guardrail","version":"v1","params":{"request":{"enabled":true,"jsonPath":"","timeout":5000}}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get" until status 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/validate" with body:
      """
      Check http://testbench:3000/x?statusCode=404<delimiter> tail
      """
    Then the response status code should be 422
    And the JSON response field "type" should be "URL_GUARDRAIL"
    And the JSON response field "message.actionReason" should be "Violation of url validity detected."
    And the JSON response field "message.direction" should be "REQUEST"

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/validate" with body:
      """
      Check http://testbench:3000/health<delimiter> tail
      """
    Then the response status code should be 200

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get" until status 404

    Examples:
      | case            | delimiter |
      | comma           | ,         |
      | single quote    | '         |
      | double quote    | "         |
      | opening brace   | {         |
      | closing brace   | }         |
      | opening bracket | [         |
      | closing bracket | ]         |
      | backslash       | \\        |
      | backtick        | `         |
      | asterisk        | *         |

  # The specs service serves petstore-v1.yaml and answers 404 for any other name, so the URL is
  # checked with the punctuation as part of it.
  Scenario Outline: Include a URL followed by punctuation such as ) or . (<case>)
    Given I generate a unique value from "ug-punctuation" and store it as "apiName"
    And I generate a unique API version from "ug-punctuation" and store it as "apiVersion"
    And I generate a unique API context from "/ug-punctuation" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000 |
      | spec.operations        | [{"method":"GET","path":"/get"},{"method":"POST","path":"/validate","policies":[{"name":"url-guardrail","version":"v1","params":{"request":{"enabled":true,"jsonPath":"","timeout":5000}}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get" until status 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/validate" with body:
      """
      See http://testbench:3024/specs/petstore-v1.yaml for details
      """
    Then the response status code should be 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/validate" with body:
      """
      See http://testbench:3024/specs/petstore-v1.yaml<punctuation>
      """
    Then the response status code should be 422
    And the JSON response field "type" should be "URL_GUARDRAIL"
    And the JSON response field "message.actionReason" should be "Violation of url validity detected."
    And the JSON response field "message.direction" should be "REQUEST"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get" until status 404

    Examples:
      | case                | punctuation |
      | closing parenthesis | )           |
      | full stop           | .           |

  # /dns checks names with DNS only, and /http with a HEAD request. The ordinary URL passes on both.
  Scenario: Include URL fragments, query strings, ports, IPv4 addresses, IPv6 literals, localhost, and internationalized hostnames (internationalized hostname)
    Given I generate a unique value from "ug-idn" and store it as "apiName"
    And I generate a unique API version from "ug-idn" and store it as "apiVersion"
    And I generate a unique API context from "/ug-idn" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000 |
      | spec.operations        | [{"method":"GET","path":"/get"},{"method":"POST","path":"/dns","policies":[{"name":"url-guardrail","version":"v1","params":{"request":{"enabled":true,"onlyDNS":true,"timeout":5000}}}]},{"method":"POST","path":"/http","policies":[{"name":"url-guardrail","version":"v1","params":{"request":{"enabled":true,"timeout":5000}}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get" until status 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/dns" with body:
      """
      {"messages":[{"role":"user","content":"see http://bücher.invalid/x"}]}
      """
    Then the response status code should be 422
    And the JSON response field "type" should be "URL_GUARDRAIL"
    And the JSON response field "message.actionReason" should be "Violation of url validity detected."
    And the JSON response field "message.direction" should be "REQUEST"

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/http" with body:
      """
      {"messages":[{"role":"user","content":"see http://bücher.invalid/x"}]}
      """
    Then the response status code should be 422
    And the JSON response field "type" should be "URL_GUARDRAIL"
    And the JSON response field "message.actionReason" should be "Violation of url validity detected."
    And the JSON response field "message.direction" should be "REQUEST"

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/dns" with body:
      """
      {"messages":[{"role":"user","content":"see http://testbench:3000/health"}]}
      """
    Then the response status code should be 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/http" with body:
      """
      {"messages":[{"role":"user","content":"see http://testbench:3000/health"}]}
      """
    Then the response status code should be 200

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get" until status 404
