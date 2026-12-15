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
Feature: OAuth2 generator token endpoint transport
  As an API developer
  I want to choose which certificate authorities the gateway trusts for my token endpoint
  So that tokens are fetched only over connections I trust, and a bad setting fails safely

  # tlsCaCert replaces the trusted certificate authorities (CAs) for the token endpoint call:
  # the policy then trusts only the PEM certificates it holds. tlsInsecureSkipVerify turns the
  # certificate check off. proxyURL sends the call through a proxy.
  #
  # The token endpoints here are two HTTPS ports of the tls-backend service, 8446 and 8444. Both
  # serve certificates for the name tls-backend. Port 8446's certificate is signed by the test CA
  # backend-ca, and it answers 200 with a JSON body that has no access_token. Port 8444's is
  # signed by backend-ca-b, and it answers 400 because the policy sends no client certificate.
  # No public CA signed either one. In the TLS scenarios the client always gets the policy's 502,
  # since no token is ever issued; the policy's error log line tells the cases apart:
  #   - "token endpoint response is missing access_token" or "token endpoint returned 400": the
  #     TLS handshake succeeded and the endpoint answered;
  #   - "certificate signed by unknown authority": the policy did not trust the certificate.
  # A scenario finds its own error line by a value no other scenario uses: a generated client ID,
  # or (in the separate-trust scenario) a token endpoint path. Retries are off, so each request
  # makes one attempt.
  #
  # The @mtls tag makes the test CAs' certificates available as ${CTX:fixture.<name>.pem},
  # escaped for JSON.

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"

  # OG51, OG52: The policy trusts only the CAs in tlsCaCert. With backend-ca it completes the
  # handshake with port 8446; with both test CAs it completes it with 8446 and with 8444, whose
  # certificates come from different CAs. The last two examples are the controls: a CA that did
  # not sign the server's certificate is refused, so the trusted cases are not passing because
  # the check is off.
  @mtls
  Scenario Outline: Trust the token endpoint only through the configured CAs (<case>)
    Given I generate a unique resource name from "og-tls-<key>" and store it as "apiName"
    And I generate a unique API version from "og-tls-<key>" and store it as "apiVersion"
    And I generate a unique API context from "/og-tls-<key>" and store it as "apiContext"
    And I generate a unique value from "og-tls-<key>" and store it as "clientId"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}                                                                                                                                                                                                                                                                               |
      | name                   | ${CTX:apiName}                                                                                                                                                                                                                                                                                          |
      | spec.displayName       | ${CTX:apiName}                                                                                                                                                                                                                                                                                          |
      | spec.version           | ${CTX:apiVersion}                                                                                                                                                                                                                                                                                       |
      | spec.context           | ${CTX:apiContext}/$version                                                                                                                                                                                                                                                                              |
      | spec.upstream.main.url | http://testbench:3000                                                                                                                                                                                                                                                                                   |
      | spec.operations        | [{"method":"GET","path":"/open"},{"method":"GET","path":"/data","policies":[{"name":"oauth2-generator","version":"v0","params":{"tokenEndpoint":"https://tls-backend:<port>/oauth2/token","clientId":"${CTX:clientId}","clientSecret":"test-secret","tlsCaCert":"<cas>","tokenRequestMaxRetries":0}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/open" until status 200

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/data"
    Then the response status code should be 502
    And the "gateway-runtime" service log event containing "${CTX:clientId}" should contain "<logged>"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/open" until status 404

    Examples: trusted
      | case                                 | key      | cas                                                          | port | logged                                          |
      | the CA that signed the server        | one-ca   | ${CTX:fixture.backend-ca.pem}                                | 8446 | token endpoint response is missing access_token |
      | two CAs, server signed by the first  | two-ca-a | ${CTX:fixture.backend-ca.pem}${CTX:fixture.backend-ca-b.pem} | 8446 | token endpoint response is missing access_token |
      | two CAs, server signed by the second | two-ca-b | ${CTX:fixture.backend-ca.pem}${CTX:fixture.backend-ca-b.pem} | 8444 | token endpoint returned 400                     |

    Examples: not trusted
      | case                                      | key        | cas                             | port | logged                                  |
      | a CA that did not sign the server         | other-ca   | ${CTX:fixture.backend-ca-b.pem} | 8446 | certificate signed by unknown authority |
      | the first CA, server signed by the second | other-ca-b | ${CTX:fixture.backend-ca.pem}   | 8444 | certificate signed by unknown authority |

  # OG50: Two policies on one API differ in tlsCaCert (and in the token endpoint path, only so
  # their log lines can be told apart), and both call port 8446, whose certificate backend-ca
  # signed. The policy shares one HTTP transport among policies with the same CA, proxy and
  # skip-verify settings; the trust of one setting must not carry over to another. /ca-a
  # (backend-ca) is called first and completes the handshake; /ca-b (backend-ca-b) is then
  # refused; /ca-a is called again and still completes it.
  @mtls
  Scenario: Keep the trust of each CA setting apart
    Given I generate a unique resource name from "og-tls-split" and store it as "apiName"
    And I generate a unique API version from "og-tls-split" and store it as "apiVersion"
    And I generate a unique API context from "/og-tls-split" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                     |
      | name                   | ${CTX:apiName}                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                |
      | spec.displayName       | ${CTX:apiName}                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                |
      | spec.version           | ${CTX:apiVersion}                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                             |
      | spec.context           | ${CTX:apiContext}/$version                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    |
      | spec.upstream.main.url | http://testbench:3000                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                         |
      | spec.operations        | [{"method":"GET","path":"/open"},{"method":"GET","path":"/ca-a","policies":[{"name":"oauth2-generator","version":"v0","params":{"tokenEndpoint":"https://tls-backend:8446/${CTX:apiName}/a","clientId":"og-tls-split","clientSecret":"test-secret","tlsCaCert":"${CTX:fixture.backend-ca.pem}","tokenRequestMaxRetries":0}}]},{"method":"GET","path":"/ca-b","policies":[{"name":"oauth2-generator","version":"v0","params":{"tokenEndpoint":"https://tls-backend:8446/${CTX:apiName}/b","clientId":"og-tls-split","clientSecret":"test-secret","tlsCaCert":"${CTX:fixture.backend-ca-b.pem}","tokenRequestMaxRetries":0}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/open" until status 200

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/ca-a"
    Then the response status code should be 502
    And the "gateway-runtime" service log event containing "${CTX:apiName}/a" should contain "token endpoint response is missing access_token"

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/ca-b"
    Then the response status code should be 502
    And the "gateway-runtime" service log event containing "${CTX:apiName}/b" should contain "certificate signed by unknown authority"

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/ca-a"
    Then the response status code should be 502
    And the "gateway-runtime" log since the latest request should contain "${CTX:apiName}/a"
    And the "gateway-runtime" log since the latest request should contain "token endpoint response is missing access_token"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/open" until status 404

  # OG54: tlsInsecureSkipVerify lets the policy call port 8446 without trusting its certificate:
  # the handshake completes and the endpoint's answer is read. The policy logs a warning when it
  # is built with the setting, which happens after the API is created. /checked, the same
  # policy without the setting, is the control: it refuses the certificate.
  Scenario: Skip the certificate check only when tlsInsecureSkipVerify is set, with a warning
    Given I generate a unique resource name from "og-tls-skip" and store it as "apiName"
    And I generate a unique API version from "og-tls-skip" and store it as "apiVersion"
    And I generate a unique API context from "/og-tls-skip" and store it as "apiContext"
    And I generate a unique value from "og-tls-skip" and store it as "skipClient"
    And I generate a unique value from "og-tls-checked" and store it as "checkedClient"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                |
      | name                   | ${CTX:apiName}                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                           |
      | spec.displayName       | ${CTX:apiName}                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                           |
      | spec.version           | ${CTX:apiVersion}                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                        |
      | spec.context           | ${CTX:apiContext}/$version                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               |
      | spec.upstream.main.url | http://testbench:3000                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    |
      | spec.operations        | [{"method":"GET","path":"/open"},{"method":"GET","path":"/skip","policies":[{"name":"oauth2-generator","version":"v0","params":{"tokenEndpoint":"https://tls-backend:8446/oauth2/token","clientId":"${CTX:skipClient}","clientSecret":"test-secret","tlsInsecureSkipVerify":true,"tokenRequestMaxRetries":0}}]},{"method":"GET","path":"/checked","policies":[{"name":"oauth2-generator","version":"v0","params":{"tokenEndpoint":"https://tls-backend:8446/oauth2/token","clientId":"${CTX:checkedClient}","clientSecret":"test-secret","tokenRequestMaxRetries":0}}]}] |
    Then the resource creation response should indicate successful deployment
    And the "gateway-runtime" log since the latest request should contain "tlsInsecureSkipVerify is enabled - TLS certificate verification for the token endpoint is disabled"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/open" until status 200

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/skip"
    Then the response status code should be 502
    And the "gateway-runtime" service log event containing "${CTX:skipClient}" should contain "token endpoint response is missing access_token"

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/checked"
    Then the response status code should be 502
    And the "gateway-runtime" service log event containing "${CTX:checkedClient}" should contain "certificate signed by unknown authority"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/open" until status 404

  # OG53, OG56: The schema accepts any string for tlsCaCert and proxyURL, so the API is created.
  # The policy then refuses to build with a CA that is not a PEM certificate, or a proxy URL it
  # cannot parse, and logs why. The scenario waits for that log line before sending a request,
  # because the gateway gives the same 500 to a route whose policies have not loaded yet. The
  # gateway then answers the route with its own 500 instead of calling the backend without a
  # token: the body is the gateway's, not the backend's echo. The /open operation has no policy
  # and still answers. For the proxy URL, the password in it (og-proxy-secret) must appear in
  # neither the runtime nor the controller log.
  Scenario Outline: Fail safely when the transport setting is unusable (<case>)
    Given I generate a unique resource name from "og-tls-bad-<key>" and store it as "apiName"
    And I generate a unique API version from "og-tls-bad-<key>" and store it as "apiVersion"
    And I generate a unique API context from "/og-tls-bad-<key>" and store it as "apiContext"
    And I resolve the "oauth2" service URL at "/oauth2/token" and store it as "oauthTokenEndpoint"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}                                                                                                                                                                                                                        |
      | name                   | ${CTX:apiName}                                                                                                                                                                                                                                   |
      | spec.displayName       | ${CTX:apiName}                                                                                                                                                                                                                                   |
      | spec.version           | ${CTX:apiVersion}                                                                                                                                                                                                                                |
      | spec.context           | ${CTX:apiContext}/$version                                                                                                                                                                                                                       |
      | spec.upstream.main.url | http://testbench:3000                                                                                                                                                                                                                            |
      | spec.operations        | [{"method":"GET","path":"/open"},{"method":"GET","path":"/data","policies":[{"name":"oauth2-generator","version":"v0","params":{"tokenEndpoint":"${CTX:oauthTokenEndpoint}","clientId":"test-client","clientSecret":"test-secret",<setting>}}]}] |
    Then the resource creation response should indicate successful deployment
    And the "gateway-runtime" log since the latest request should contain "<logged>"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/open" until status 200

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/data"
    Then the response status code should be 500
    And the JSON response field "error" should be "Internal Server Error"
    And the "gateway-runtime" service logs should not contain "og-proxy-secret"
    And the "gateway-controller" service logs should not contain "og-proxy-secret"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/open" until status 404

    Examples:
      | case                          | key   | setting                                          | logged                                       |
      | CA that is not PEM            | ca    | "tlsCaCert":"not a certificate"                  | no valid PEM certificates found in tlsCaCert |
      | proxy URL that does not parse | proxy | "proxyURL":"http://og-user:og-proxy-secret@[::1" | invalid proxyURL                             |
