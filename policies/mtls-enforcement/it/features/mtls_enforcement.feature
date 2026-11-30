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

@mtls-enforcement
Feature: mTLS enforcement policy requires a client certificate
  As an API developer
  I want a caller without a client certificate turned away before the backend
  So that an API that is mutual-TLS by rule cannot be reached without one

  # The certificate below is a throwaway self-signed certificate, in the shape header mode expects
  # with isClientCertificateEncoded false: a PEM whose line breaks arrived flattened to spaces.
  # Nothing verifies who issued it -- this policy only requires that a certificate is there and
  # parses. Deciding which issuers are acceptable is the mtls-auth policy's job.
  #
  # The requests below go over plain HTTP, so no client certificate is ever on the connection.
  # That is what makes the connection-mode scenario a real rejection rather than a contrivance,
  # and why every header-mode scenario turns on the header alone.

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"

  # MTE-101 and the pass-through beside it: in header mode the certificate header is the whole
  # decision, so the same API admits a request carrying it and rejects one that is not.
  Scenario: Header mode admits a request carrying a certificate and rejects one without
    Given I generate a unique value from "mte-header" and store it as "apiName"
    And I generate a unique API version from "mte-header" and store it as "apiVersion"
    And I generate a unique API context from "/mte-header" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000      |
      | spec.operations        | [{"method":"GET","path":"/get","policies":[{"name":"mtls-enforcement","version":"v1","params":{"transportCertAsHeaderEnabled":true,"transportCertHeaderName":"x-wso2-mutual-auth-cert","isClientCertificateEncoded":false}}]}] |
    Then the resource creation response should indicate successful deployment

    When I clear all headers
    And I set header "x-wso2-mutual-auth-cert" to "-----BEGIN CERTIFICATE----- MIIDKTCCAhGgAwIBAgIUNRQlr5FqQxNM81zm4Rd9jlmfd30wDQYJKoZIhvcNAQEL BQAwIzETMBEGA1UEAwwKdHBwLWNsaWVudDEMMAoGA1UECgwDVFBQMCAXDTI2MTEz MDA1NDgyNloYDzIxMjYxMTA2MDU0ODI2WjAjMRMwEQYDVQQDDAp0cHAtY2xpZW50 MQwwCgYDVQQKDANUUFAwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQCh jVSv19fj6CQ5P5fk/13cXUdKEbPEXCmABKo8soNhDf01dfY3QcNqXKlQ7qifuHLn bWGhxwYHYznTz5K+zxzq8NdrXOvuQ0Aw5XCGJrYG/ccPkV6UptLG4z/s7c+RWBXW e8Ja5npsUijhRGSeIVmdV8jU6JgTWtXcMx0znmHpvI61YtRPQlCnSbzuiGk3OkzX 8AEa1bJ7Q6rPU90eubjoYGwPfteZl54lGDxMs44TnPnbyAR4qqIlgGcJa5nFy4b6 mmpVCTX06UNPJvZEcVLdV8uLqvDCxRcjhh1ZUEHuURP1ETgcDcslFQoFpojPf/co vxLUOSbmBiZjYuQsd6irAgMBAAGjUzBRMB0GA1UdDgQWBBTURJhMjveEqowWUEOm YeHQANjpsjAfBgNVHSMEGDAWgBTURJhMjveEqowWUEOmYeHQANjpsjAPBgNVHRMB Af8EBTADAQH/MA0GCSqGSIb3DQEBCwUAA4IBAQBB5kB0H1w2MlNRfWxHyK4lRoeP sMDRiJfXNPvF0G3Tzk9RKSHvj78g062d0Le3kDItKMXwHvPNqWrVBL+zZXVAZmVy lGF8h/YXA2vFDHGwFymEOuMG9lRtt8fQN8J0V2vOOPr7Z/Nta0g+sB7nAigBQt6P UMy5T14tlFJyXSnPNJqbFPVy9As0siKpTAMg4tyOgE6fRPAOPBBLa+9JRz0nd+BE iTbB1BoiCOciJBCkssB9aTeBvdjL3GGk+dOGKXbGQ/LlTT5M6jXKvKpnL7S+VuDs EVw7Z8muCmb9BVfcCxtkN9/ni9mCEnImbrL3QeJJOW22mXTs5q06Z39fSEYj -----END CERTIFICATE-----"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get" until status 200
    Then the response status code should be 200

    When I clear all headers
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get" until status 401
    Then the response status code should be 401
    And the response body should contain "MTE-101"
    And the response body should contain "Certificate not found in the header"
    And the response body should contain "MTLS Enforcement Error"

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful

  # MTE-102: the header is there but is not a certificate. A different problem from MTE-101, with
  # a different fix -- usually isClientCertificateEncoded not matching what the proxy sends -- so
  # the rejection has to say which of the two it is.
  Scenario: Header mode rejects a header that does not parse as a certificate
    Given I generate a unique value from "mte-unparseable" and store it as "apiName"
    And I generate a unique API version from "mte-unparseable" and store it as "apiVersion"
    And I generate a unique API context from "/mte-unparseable" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000      |
      | spec.operations        | [{"method":"GET","path":"/get","policies":[{"name":"mtls-enforcement","version":"v1","params":{"transportCertAsHeaderEnabled":true,"transportCertHeaderName":"x-wso2-mutual-auth-cert","isClientCertificateEncoded":false}}]}] |
    Then the resource creation response should indicate successful deployment

    When I clear all headers
    And I set header "x-wso2-mutual-auth-cert" to "definitely not a certificate"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get" until status 401
    Then the response status code should be 401
    And the response body should contain "MTE-102"
    And the response body should contain "Error parsing the certificate from the header"

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful

  # MTE-201. The defaults are connection mode, and these requests arrive over plain HTTP, so there
  # is no client certificate on the connection and every request is rejected -- which is also the
  # answer an operator gets when the gateway's TLS listener is not asking callers for a
  # certificate. The status is 401 and is not configurable, in either mode.
  Scenario: Connection mode rejects a request with no certificate on the connection
    Given I generate a unique value from "mte-connection" and store it as "apiName"
    And I generate a unique API version from "mte-connection" and store it as "apiVersion"
    And I generate a unique API context from "/mte-connection" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000      |
      | spec.operations        | [{"method":"GET","path":"/get","policies":[{"name":"mtls-enforcement","version":"v1","params":{}}]},{"method":"GET","path":"/headers","policies":[{"name":"mtls-enforcement","version":"v1","params":{"requireValidPeerCert":false}}]}] |
    Then the resource creation response should indicate successful deployment

    When I clear all headers
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get" until status 401
    Then the response status code should be 401
    And the response body should contain "MTE-201"
    And the response body should contain "Certificate not found in the request"
    And the response body should contain "Unauthorized"

    # requireValidPeerCert false drops the verdict check, not the presence check: with no
    # certificate on the connection at all, the rejection is still MTE-201 and still a 401.
    When I clear all headers
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/headers" until status 401
    Then the response status code should be 401
    And the response body should contain "MTE-201"

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful

  # The header is read only in header mode. In connection mode a caller that sets the header itself
  # must still be rejected, because a header is something a caller can forge and the connection is
  # not.
  Scenario: Connection mode never accepts a certificate relayed in a header
    Given I generate a unique value from "mte-no-fallback" and store it as "apiName"
    And I generate a unique API version from "mte-no-fallback" and store it as "apiVersion"
    And I generate a unique API context from "/mte-no-fallback" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000      |
      | spec.operations        | [{"method":"GET","path":"/get","policies":[{"name":"mtls-enforcement","version":"v1","params":{}}]}] |
    Then the resource creation response should indicate successful deployment

    When I clear all headers
    And I set header "x-wso2-mutual-auth-cert" to "-----BEGIN CERTIFICATE----- MIIDKTCCAhGgAwIBAgIUNRQlr5FqQxNM81zm4Rd9jlmfd30wDQYJKoZIhvcNAQEL BQAwIzETMBEGA1UEAwwKdHBwLWNsaWVudDEMMAoGA1UECgwDVFBQMCAXDTI2MTEz MDA1NDgyNloYDzIxMjYxMTA2MDU0ODI2WjAjMRMwEQYDVQQDDAp0cHAtY2xpZW50 MQwwCgYDVQQKDANUUFAwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQCh jVSv19fj6CQ5P5fk/13cXUdKEbPEXCmABKo8soNhDf01dfY3QcNqXKlQ7qifuHLn bWGhxwYHYznTz5K+zxzq8NdrXOvuQ0Aw5XCGJrYG/ccPkV6UptLG4z/s7c+RWBXW e8Ja5npsUijhRGSeIVmdV8jU6JgTWtXcMx0znmHpvI61YtRPQlCnSbzuiGk3OkzX 8AEa1bJ7Q6rPU90eubjoYGwPfteZl54lGDxMs44TnPnbyAR4qqIlgGcJa5nFy4b6 mmpVCTX06UNPJvZEcVLdV8uLqvDCxRcjhh1ZUEHuURP1ETgcDcslFQoFpojPf/co vxLUOSbmBiZjYuQsd6irAgMBAAGjUzBRMB0GA1UdDgQWBBTURJhMjveEqowWUEOm YeHQANjpsjAfBgNVHSMEGDAWgBTURJhMjveEqowWUEOmYeHQANjpsjAPBgNVHRMB Af8EBTADAQH/MA0GCSqGSIb3DQEBCwUAA4IBAQBB5kB0H1w2MlNRfWxHyK4lRoeP sMDRiJfXNPvF0G3Tzk9RKSHvj78g062d0Le3kDItKMXwHvPNqWrVBL+zZXVAZmVy lGF8h/YXA2vFDHGwFymEOuMG9lRtt8fQN8J0V2vOOPr7Z/Nta0g+sB7nAigBQt6P UMy5T14tlFJyXSnPNJqbFPVy9As0siKpTAMg4tyOgE6fRPAOPBBLa+9JRz0nd+BE iTbB1BoiCOciJBCkssB9aTeBvdjL3GGk+dOGKXbGQ/LlTT5M6jXKvKpnL7S+VuDs EVw7Z8muCmb9BVfcCxtkN9/ni9mCEnImbrL3QeJJOW22mXTs5q06Z39fSEYj -----END CERTIFICATE-----"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get" until status 401
    Then the response status code should be 401
    And the response body should contain "MTE-201"

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
