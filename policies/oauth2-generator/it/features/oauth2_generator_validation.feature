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
Feature: OAuth2 generator configuration validation
  As an API developer
  I want an invalid OAuth2 generator configuration to be rejected when the API is created
  So that a gateway never runs with a credential setup that cannot work

  # The gateway controller checks the policy's params against its schema
  # (policy-definition.yaml) when the API is created. An invalid configuration gets a 400 that
  # lists each error with the parameter's path and the schema validator's message, and no API is
  # stored. The schema allows exactly one of two setups: a static bearerToken alone, or
  # tokenEndpoint with clientId and clientSecret. The password grant also needs username and
  # password.
  #
  # The two setups are alternatives (a oneOf rule), so a mix of them, or neither, is reported
  # against params itself; each such example checks the message that names what is wrong, such
  # as "tokenEndpoint is required" or "Must not validate the schema (not)" for a static token
  # mixed with an endpoint field.
  #
  # Each example breaks one rule; where it can, it starts from a valid configuration. Where the
  # message is known, the example checks the path and the message together. Valid configurations
  # of the same shape deploy in the other feature files of this policy. No token endpoint is
  # called here, so the endpoint URL is a placeholder.

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"

  # OG02, OG03, OG05, OG06 (empty), OG10, OG11, OG14, OG66 (range and type): each example breaks
  # one schema rule. The API is not created: the response is a 400 that names the parameter and
  # the rule, and the API cannot be found afterwards. The enum messages end with the allowed
  # values in double quotes, which a step argument cannot hold, so only their start is checked.
  # The gateway turns a numeric string such as "401" into a number before it checks the schema,
  # so the wrong-type purge code is a string that is not a number.
  Scenario Outline: Reject an invalid OAuth2 generator configuration (<case>)
    Given I generate a unique resource name from "og-invalid-<key>" and store it as "apiName"
    And I generate a unique API version from "og-invalid-<key>" and store it as "apiVersion"
    And I generate a unique API context from "/og-invalid-<key>" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000      |
      | spec.operations        | [{"method":"GET","path":"/data","policies":[{"name":"oauth2-generator","version":"v0","params":<params>}]}] |
    Then the response status code should be 400
    And the response should list a validation error for field "spec.operations[0].policies[0].params<field>" <match> "<message>"

    When I get the API "${CTX:apiName}"
    Then the response status code should be 404

    Examples:
      | case                                  | key             | field                    | match        | message                                          | params                                                                                                                                |
      | static token with all endpoint fields | static-endpoint |                          | with message | Must not validate the schema (not)               | {"bearerToken":"og-static","tokenEndpoint":"http://og-idp/token","clientId":"og-client","clientSecret":"og-secret"}                   |
      | static token with tokenEndpoint       | static-url      |                          | with message | Must not validate the schema (not)               | {"bearerToken":"og-static","tokenEndpoint":"http://og-idp/token"}                                                                     |
      | static token with clientId            | static-id       |                          | with message | Must not validate the schema (not)               | {"bearerToken":"og-static","clientId":"og-client"}                                                                                    |
      | static token with clientSecret        | static-secret   |                          | with message | Must not validate the schema (not)               | {"bearerToken":"og-static","clientSecret":"og-secret"}                                                                                |
      | no credentials at all                 | empty           |                          | with message | bearerToken is required                          | {}                                                                                                                                    |
      | only a header name                    | header-only     |                          | with message | bearerToken is required                          | {"headerName":"X-Og-Token"}                                                                                                           |
      | tokenEndpoint missing                 | no-url          |                          | with message | tokenEndpoint is required                        | {"clientId":"og-client","clientSecret":"og-secret"}                                                                                   |
      | clientId missing                      | no-id           |                          | with message | clientId is required                             | {"tokenEndpoint":"http://og-idp/token","clientSecret":"og-secret"}                                                                    |
      | clientSecret missing                  | no-secret       |                          | with message | clientSecret is required                         | {"tokenEndpoint":"http://og-idp/token","clientId":"og-client"}                                                                        |
      | empty tokenEndpoint                   | empty-url       | .tokenEndpoint           | with message | String length must be greater than or equal to 1 | {"tokenEndpoint":"","clientId":"og-client","clientSecret":"og-secret"}                                                                |
      | empty clientId                        | empty-id        | .clientId                | with message | String length must be greater than or equal to 1 | {"tokenEndpoint":"http://og-idp/token","clientId":"","clientSecret":"og-secret"}                                                      |
      | empty clientSecret                    | empty-secret    | .clientSecret            | with message | String length must be greater than or equal to 1 | {"tokenEndpoint":"http://og-idp/token","clientId":"og-client","clientSecret":""}                                                      |
      | empty bearerToken                     | empty-static    | .bearerToken             | with message | String length must be greater than or equal to 1 | {"bearerToken":""}                                                                                                                    |
      | password grant without username       | no-username     |                          | with message | username is required                             | {"tokenEndpoint":"http://og-idp/token","clientId":"og-client","clientSecret":"og-secret","grantType":"password","password":"og-pass"} |
      | password grant without password       | no-password     |                          | with message | password is required                             | {"tokenEndpoint":"http://og-idp/token","clientId":"og-client","clientSecret":"og-secret","grantType":"password","username":"og-user"} |
      | password grant without either         | no-user-pass    |                          | with message | username is required                             | {"tokenEndpoint":"http://og-idp/token","clientId":"og-client","clientSecret":"og-secret","grantType":"password"}                      |
      | unsupported grant type                | grant-code      | .grantType               | containing   | grantType must be one of the following:          | {"tokenEndpoint":"http://og-idp/token","clientId":"og-client","clientSecret":"og-secret","grantType":"authorization_code"}            |
      | unsupported client auth method        | auth-jwt        | .clientAuthMethod        | containing   | clientAuthMethod must be one of the following:   | {"tokenEndpoint":"http://og-idp/token","clientId":"og-client","clientSecret":"og-secret","clientAuthMethod":"private_key_jwt"}        |
      | purge status below 100                | purge-99        | .tokenPurgeStatusCodes.0 | with message | Must be greater than or equal to 100             | {"tokenEndpoint":"http://og-idp/token","clientId":"og-client","clientSecret":"og-secret","tokenPurgeStatusCodes":[99]}                |
      | purge status above 599                | purge-600       | .tokenPurgeStatusCodes.0 | with message | Must be less than or equal to 599                | {"tokenEndpoint":"http://og-idp/token","clientId":"og-client","clientSecret":"og-secret","tokenPurgeStatusCodes":[600]}               |
      | purge statuses not a list             | purge-scalar    | .tokenPurgeStatusCodes   | with message | Invalid type. Expected: array, given: integer    | {"tokenEndpoint":"http://og-idp/token","clientId":"og-client","clientSecret":"og-secret","tokenPurgeStatusCodes":401}                 |
      | purge status not a number             | purge-string    | .tokenPurgeStatusCodes.0 | with message | Invalid type. Expected: integer, given: string   | {"tokenEndpoint":"http://og-idp/token","clientId":"og-client","clientSecret":"og-secret","tokenPurgeStatusCodes":["abc"]}             |

  # OG06 (whitespace): a credential made only of spaces should be refused when the API is
  # created, like an empty one. Only the field is checked, not the message: any schema rule that
  # refuses a blank string is acceptable, and each words its message differently.
  # Known issue: https://github.com/wso2/api-platform/issues/4727. The schema only requires one
  # character, so the API is created (201); the policy trims the value and refuses it when it is
  # built, and every request on the route gets the gateway's 500 (1.1.0, 1.2.0 and latest).
  @known-issue
  Scenario Outline: Reject whitespace-only credentials (<case>)
    Given I generate a unique resource name from "og-invalid-<key>" and store it as "apiName"
    And I generate a unique API version from "og-invalid-<key>" and store it as "apiVersion"
    And I generate a unique API context from "/og-invalid-<key>" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000      |
      | spec.operations        | [{"method":"GET","path":"/data","policies":[{"name":"oauth2-generator","version":"v0","params":<params>}]}] |
    Then the response status code should be 400
    And the response should list a validation error for field "spec.operations[0].policies[0].params<field>"

    When I get the API "${CTX:apiName}"
    Then the response status code should be 404

    Examples:
      | case                     | key          | field          | params                                                                              |
      | whitespace tokenEndpoint | blank-url    | .tokenEndpoint | {"tokenEndpoint":"   ","clientId":"og-client","clientSecret":"og-secret"}           |
      | whitespace clientId      | blank-id     | .clientId      | {"tokenEndpoint":"http://og-idp/token","clientId":"   ","clientSecret":"og-secret"} |
      | whitespace clientSecret  | blank-secret | .clientSecret  | {"tokenEndpoint":"http://og-idp/token","clientId":"og-client","clientSecret":"   "} |
      | whitespace bearerToken   | blank-static | .bearerToken   | {"bearerToken":"   "}                                                               |

  # OG53, OG56: a tlsCaCert that holds no PEM certificate, or a proxyURL that does not parse,
  # should be refused when the API is created, so the mistake shows at deploy time. Only the field
  # is checked, not the message. The refusal must not repeat the proxy password (og-proxy-secret).
  # Known issue: https://github.com/wso2/api-platform/issues/4761. The schema accepts any string,
  # so the API is created (201); the policy refuses the value when it is built, and every request
  # on the route gets the gateway's 500 (1.1.0, 1.2.0 and latest).
  @known-issue
  Scenario Outline: Reject an unusable transport setting (<case>)
    Given I generate a unique resource name from "og-invalid-<key>" and store it as "apiName"
    And I generate a unique API version from "og-invalid-<key>" and store it as "apiVersion"
    And I generate a unique API context from "/og-invalid-<key>" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000      |
      | spec.operations        | [{"method":"GET","path":"/data","policies":[{"name":"oauth2-generator","version":"v0","params":{"tokenEndpoint":"https://og-idp/token","clientId":"og-client","clientSecret":"og-secret",<setting>}}]}] |
    Then the response status code should be 400
    And the response should list a validation error for field "spec.operations[0].policies[0].params<field>"
    And the response body should not contain "og-proxy-secret"

    When I get the API "${CTX:apiName}"
    Then the response status code should be 404

    Examples:
      | case                          | key       | field      | setting                                          |
      | CA that is not PEM            | bad-ca    | .tlsCaCert | "tlsCaCert":"not a certificate"                  |
      | proxy URL that does not parse | bad-proxy | .proxyURL  | "proxyURL":"http://og-user:og-proxy-secret@[::1" |
