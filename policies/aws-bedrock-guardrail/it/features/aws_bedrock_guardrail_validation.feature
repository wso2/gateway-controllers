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

@aws-bedrock-guardrail
Feature: AWS Bedrock guardrail policy configuration validation
  As an API developer
  I want invalid AWS Bedrock guardrail configurations to be rejected
  So that no request is served through a guardrail that could never be called

  # Configurations rejected when the API is created, from the policy's parameter schema, and settings
  # the schema accepts but the policy cannot use. Those APIs deploy, but refuse every request; they
  # forward to the capture service, which shows that nothing reached the backend.

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"
    And I resolve the "capture" service URL at "" and store it as "captureUpstream"

  Scenario Outline: Validate invalid, missing, expired, or incomplete AWS credentials (<case>, rejected at creation)
    Given I generate a unique value from "bedrock-incomplete-credentials" and store it as "apiName"
    And I generate a unique API version from "bedrock-incomplete-credentials" and store it as "apiVersion"
    And I generate a unique API context from "/bedrock-incomplete-credentials" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}                  |
      | name                   | ${CTX:apiName}                             |
      | spec.displayName       | ${CTX:apiName}                             |
      | spec.version           | ${CTX:apiVersion}                          |
      | spec.context           | ${CTX:apiContext}/$version                 |
      | spec.upstream.main.url | http://testbench:3002                      |
      | spec.operations        | [{"method":"POST","path":"/chat","policies":[{"name":"aws-bedrock-guardrail","version":"v1","params":{"region":"us-east-1","guardrailID":"test-guardrail-id","guardrailVersion":"DRAFT","awsAuth":{"authenticationType":"iam-user-access-key"<credentials>},"request":{"jsonPath":"$.messages[-1].content"}}}]}] |
    Then the response status code should be 400
    And the response should be valid JSON
    And the JSON response field "status" should be "error"
    And the response body should contain "Configuration validation failed"
    And the response body should contain "<error>"
    And the response body should not contain "SecretAccessKey000"

    Examples:
      | case                            | credentials                                                                                              | error                          |
      | no access key or secret         |                                                                                                          | awsAccessKeyID is required     |
      | access key without its secret   | ,"awsAccessKeyID":"AKIATESTPERMANENT001"                                                                 | awsSecretAccessKey is required |
      | secret without its access key   | ,"awsSecretAccessKey":"testPermanentSecretAccessKey000000000001"                                         | awsAccessKeyID is required     |

  Scenario Outline: Configure an incorrect AWS region, guardrail ID, or guardrail version (<case>, rejected at creation)
    Given I generate a unique value from "bedrock-invalid-guardrail" and store it as "apiName"
    And I generate a unique API version from "bedrock-invalid-guardrail" and store it as "apiVersion"
    And I generate a unique API context from "/bedrock-invalid-guardrail" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}                  |
      | name                   | ${CTX:apiName}                             |
      | spec.displayName       | ${CTX:apiName}                             |
      | spec.version           | ${CTX:apiVersion}                          |
      | spec.context           | ${CTX:apiContext}/$version                 |
      | spec.upstream.main.url | http://testbench:3002                      |
      | spec.operations        | [{"method":"POST","path":"/chat","policies":[{"name":"aws-bedrock-guardrail","version":"v1","params":{<guardrail>,"awsAuth":{"authenticationType":"iam-user-access-key","awsAccessKeyID":"AKIATESTPERMANENT001","awsSecretAccessKey":"testPermanentSecretAccessKey000000000001"},"request":{"jsonPath":"$.messages[-1].content"}}}]}] |
    Then the response status code should be 400
    And the response should be valid JSON
    And the JSON response field "status" should be "error"
    And the response body should contain "Configuration validation failed"
    And the response body should contain "<field>"
    And the response body should contain "<error>"

    Examples:
      | case                     | guardrail                                                                         | field            | error                                             |
      | malformed region         | "region":"US-East-1","guardrailID":"test-guardrail-id","guardrailVersion":"DRAFT" | region           | Does not match pattern                            |
      | empty guardrail ID       | "region":"us-east-1","guardrailID":"","guardrailVersion":"DRAFT"                  | guardrailID      | String length must be greater than or equal to 1 |
      | empty guardrail version  | "region":"us-east-1","guardrailID":"test-guardrail-id","guardrailVersion":""      | guardrailVersion | String length must be greater than or equal to 1 |

  # The parameter schema accepts these settings, but the policy cannot use them. Before any request,
  # the gateway runtime logs, for this API's route, that this policy failed to load and why. The
  # engine answers 500 both for that and for a route whose policies have not arrived yet.
  Scenario Outline: Configure invalid policy settings, such as an invalid fallbackJsonPaths entry, streamingJsonPath or applicableStatusCodes value, or no guardrail ID (<case>)
    Given I generate a unique value from "bedrock-unusable-cfg" and store it as "apiName"
    And I generate a unique API version from "bedrock-unusable-cfg" and store it as "apiVersion"
    And I generate a unique API context from "/bedrock-unusable-cfg" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | ${CTX:captureUpstream}/${CTX:apiName} |
      | spec.operations        | <operations> |
    Then the resource creation response should indicate successful deployment
    And the "gateway-runtime" service log event containing "${CTX:apiContext}/" should contain "failed to create policy instance aws-bedrock-guardrail"
    And the "gateway-runtime" service log event containing "${CTX:apiContext}/" should contain "<refusal>"

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" until status 500 with body:
      """
      {"messages":[{"role":"user","content":"What is the capital of France?"}]}
      """
    Then the response status code should be 500
    And the response body should not contain "SecretAccessKey000"

    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:apiName}/chat"
    Then the response status code should be 204

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" until status 404

    Examples:
      | case                                        | refusal                                           | operations                                                                                                                                                                                                                                                                                                                                                                                                                                     |
      | blank fallbackJsonPaths entry               | 'fallbackJsonPaths' entries must not be empty     | [{"method":"POST","path":"/chat","policies":[{"name":"aws-bedrock-guardrail","version":"v1","params":{"region":"us-east-1","guardrailID":"test-guardrail-id","guardrailVersion":"DRAFT","awsAuth":{"authenticationType":"iam-user-access-key","awsAccessKeyID":"AKIATESTPERMANENT001","awsSecretAccessKey":"testPermanentSecretAccessKey000000000001"},"request":{"jsonPath":"$.messages[-1].content","fallbackJsonPaths":[" "]}}}]}]          |
      | invalid fallbackJsonPaths entry             | invalid 'fallbackJsonPaths' entry                 | [{"method":"POST","path":"/chat","policies":[{"name":"aws-bedrock-guardrail","version":"v1","params":{"region":"us-east-1","guardrailID":"test-guardrail-id","guardrailVersion":"DRAFT","awsAuth":{"authenticationType":"iam-user-access-key","awsAccessKeyID":"AKIATESTPERMANENT001","awsSecretAccessKey":"testPermanentSecretAccessKey000000000001"},"request":{"jsonPath":"$.messages[-1].content","fallbackJsonPaths":["$.input[x]"]}}}]}] |
      | streamingJsonPath with a wildcard           | no wildcard, such as $.choices[0].delta.content   | [{"method":"POST","path":"/chat","policies":[{"name":"aws-bedrock-guardrail","version":"v1","params":{"region":"us-east-1","guardrailID":"test-guardrail-id","guardrailVersion":"DRAFT","awsAuth":{"authenticationType":"iam-user-access-key","awsAccessKeyID":"AKIATESTPERMANENT001","awsSecretAccessKey":"testPermanentSecretAccessKey000000000001"},"response":{"enabled":true,"streamingJsonPath":"$.choices[*].delta.content"}}}]}]       |
      | streamingJsonPath at the root               | it must select a member                           | [{"method":"POST","path":"/chat","policies":[{"name":"aws-bedrock-guardrail","version":"v1","params":{"region":"us-east-1","guardrailID":"test-guardrail-id","guardrailVersion":"DRAFT","awsAuth":{"authenticationType":"iam-user-access-key","awsAccessKeyID":"AKIATESTPERMANENT001","awsSecretAccessKey":"testPermanentSecretAccessKey000000000001"},"response":{"enabled":true,"streamingJsonPath":"$"}}}]}]                                |
      | blank streamingJsonPath                     | 'streamingJsonPath' must not be empty             | [{"method":"POST","path":"/chat","policies":[{"name":"aws-bedrock-guardrail","version":"v1","params":{"region":"us-east-1","guardrailID":"test-guardrail-id","guardrailVersion":"DRAFT","awsAuth":{"authenticationType":"iam-user-access-key","awsAccessKeyID":"AKIATESTPERMANENT001","awsSecretAccessKey":"testPermanentSecretAccessKey000000000001"},"response":{"enabled":true,"streamingJsonPath":" "}}}]}]                                |
      | applicableStatusCodes range that ends first | starts after it ends                              | [{"method":"POST","path":"/chat","policies":[{"name":"aws-bedrock-guardrail","version":"v1","params":{"region":"us-east-1","guardrailID":"test-guardrail-id","guardrailVersion":"DRAFT","awsAuth":{"authenticationType":"iam-user-access-key","awsAccessKeyID":"AKIATESTPERMANENT001","awsSecretAccessKey":"testPermanentSecretAccessKey000000000001"},"response":{"enabled":true,"applicableStatusCodes":"299-200"}}}]}]                      |
      | streaming setting on the request            | is only valid on the response flow                | [{"method":"POST","path":"/chat","policies":[{"name":"aws-bedrock-guardrail","version":"v1","params":{"region":"us-east-1","guardrailID":"test-guardrail-id","guardrailVersion":"DRAFT","awsAuth":{"authenticationType":"iam-user-access-key","awsAccessKeyID":"AKIATESTPERMANENT001","awsSecretAccessKey":"testPermanentSecretAccessKey000000000001"},"request":{"jsonPath":"$.messages[-1].content","streamingTextUnitChars":100}}}]}]       |
      | irsa without its environment variables      | normally injected by the EKS Pod Identity Webhook | [{"method":"POST","path":"/chat","policies":[{"name":"aws-bedrock-guardrail","version":"v1","params":{"region":"us-east-1","guardrailID":"test-guardrail-id","guardrailVersion":"DRAFT","awsAuth":{"authenticationType":"irsa","awsRoleARN":"arn:aws:iam::123456789012:role/bedrock-guardrail"},"request":{"jsonPath":"$.messages[-1].content"}}}]}]                                                                                           |
      | no guardrail ID                             | 'guardrailID' parameter is required               | [{"method":"POST","path":"/chat","policies":[{"name":"aws-bedrock-guardrail","version":"v1","params":{"region":"us-east-1","guardrailVersion":"DRAFT","awsAuth":{"authenticationType":"default-credential-chain"},"request":{"jsonPath":"$.messages[-1].content"}}}]}]                                                                                                                                                                         |
