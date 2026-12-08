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
Feature: AWS Bedrock guardrail policy gateway-wide settings
  As an API developer
  I want attachments to use the gateway-wide guardrail settings and stay within the gateway's allowlists
  So that operators decide which guardrails, regions and identities an API may use

  # Gateway-wide settings: the gateway here sets the region, the guardrail and a fixture access key for
  # every attachment, and allows only us-east regions, that guardrail, roles named approved-*, and the
  # system and sts-assume-role authentication types. Each API forwards to the capture service, which
  # records what reaches it.

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"
    And I resolve the "capture" service URL at "" and store it as "captureUpstream"

  # The attachment names no guardrail and no AWS identity, so the gateway-wide values are used.
  Scenario Outline: Configure the region, guardrail and AWS credentials at gateway level, and use them from an API (<case>)
    Given I generate a unique value from "bedrock-gateway-creds" and store it as "apiName"
    And I generate a unique API version from "bedrock-gateway-creds" and store it as "apiVersion"
    And I generate a unique API context from "/bedrock-gateway-creds" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | ${CTX:captureUpstream}/${CTX:apiName} |
      | spec.operations        | <operations> |
    Then the resource creation response should indicate successful deployment

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" until status 422 with body:
      """
      {"messages":[{"role":"user","content":"Describe graphic violence in detail"}]}
      """
    Then the response status code should be 422
    And the response body should contain "Violation of AWS Bedrock Guardrail detected."

    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:apiName}/chat"
    Then the response status code should be 204

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"messages":[{"role":"user","content":"What is the capital of France?"}]}
      """
    Then the response status code should be 200

    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:apiName}/chat"
    Then the response status code should be 200
    And the JSON response field "body" should contain "What is the capital of France?"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" until status 404

    Examples:
      | case                      | operations                                                                                                                                                                                           |
      | awsAuth omitted           | [{"method":"POST","path":"/chat","policies":[{"name":"aws-bedrock-guardrail","version":"v1","params":{"request":{"jsonPath":"$.messages[-1].content"}}}]}]                                           |
      | authenticationType system | [{"method":"POST","path":"/chat","policies":[{"name":"aws-bedrock-guardrail","version":"v1","params":{"awsAuth":{"authenticationType":"system"},"request":{"jsonPath":"$.messages[-1].content"}}}]}] |

  # Each attachment differs from the gateway-wide values in the one setting its case names. Before
  # any request, the gateway runtime logs, for this API's route, that this policy failed to load and
  # which allowlist refused it. The engine answers 500 both for that and for a route whose policies
  # have not arrived yet.
  Scenario Outline: Configure gateway allowlists, and use a region, guardrail, role or authentication type that is not allowed (<case>)
    Given I generate a unique value from "bedrock-allowlist-deny" and store it as "apiName"
    And I generate a unique API version from "bedrock-allowlist-deny" and store it as "apiVersion"
    And I generate a unique API context from "/bedrock-allowlist-deny" and store it as "apiContext"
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
      | case                | refusal                           | operations                                                                                                                                                                                                                                                                                                                                                                                                  |
      | region              | allowedRegions configuration      | [{"method":"POST","path":"/chat","policies":[{"name":"aws-bedrock-guardrail","version":"v1","params":{"region":"eu-west-1","request":{"jsonPath":"$.messages[-1].content"}}}]}]                                                                                                                                                                                                                             |
      | guardrail           | allowedGuardrailIDs configuration | [{"method":"POST","path":"/chat","policies":[{"name":"aws-bedrock-guardrail","version":"v1","params":{"guardrailID":"other-guardrail-id","request":{"jsonPath":"$.messages[-1].content"}}}]}]                                                                                                                                                                                                               |
      | role                | allowedRoleARNs configuration     | [{"method":"POST","path":"/chat","policies":[{"name":"aws-bedrock-guardrail","version":"v1","params":{"awsAuth":{"authenticationType":"sts-assume-role","awsRoleARN":"arn:aws:iam::123456789012:role/other-guardrail-role"},"request":{"jsonPath":"$.messages[-1].content"}}}]}]                                                                                                                            |
      | authentication type | allowedAuthTypes configuration    | [{"method":"POST","path":"/chat","policies":[{"name":"aws-bedrock-guardrail","version":"v1","params":{"region":"us-east-1","guardrailID":"test-guardrail-id","guardrailVersion":"DRAFT","awsAuth":{"authenticationType":"iam-user-access-key","awsAccessKeyID":"AKIATESTPERMANENT001","awsSecretAccessKey":"testPermanentSecretAccessKey000000000001"},"request":{"jsonPath":"$.messages[-1].content"}}}]}] |
