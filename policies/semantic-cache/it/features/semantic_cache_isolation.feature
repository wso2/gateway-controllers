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

@semantic-cache-isolation
Feature: Semantic cache caller isolation
  As an API developer
  I want cached responses isolated between authenticated callers
  So that one caller cannot receive another caller's response

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"

  Scenario: A different authenticated caller does not receive another caller's cached response
    Given I generate a unique value from "sc-isolation" and store it as "apiName"
    And I generate a unique API version from "sc-isolation" and store it as "apiVersion"
    And I generate a unique API context from "/sc-isolation" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName}                    |
      | spec.displayName       | ${CTX:apiName}                    |
      | spec.version           | ${CTX:apiVersion}                 |
      | spec.context           | ${CTX:apiContext}/$version        |
      | spec.upstream.main.url | http://testbench:3002              |
      | spec.operations        | [{"method":"POST","path":"/chat","policies":[{"name":"api-key-auth","version":"v1","params":{"key":"API-Key","in":"header"}},{"name":"semantic-cache","version":"v1","params":{"similarityThreshold":0.9}}]},{"method":"GET","path":"/health"}] |
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I send a "POST" request to the "gateway-controller" service at "/rest-apis/${CTX:apiName}/api-keys" with body:
      """
      {"name":"isolation-caller-a"}
      """
    Then the response status should be 201
    And I store the JSON response field "apiKey.apiKey" as "callerKey"
    And I set header "API-Key" to "${CTX:callerKey}"

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"prompt":"isolation test prompt about coral reefs"}
      """

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" until header "X-Cache-Status" is "HIT" with body:
      """
      {"prompt":"isolation test prompt about coral reefs"}
      """

    Given I authenticate using basic auth as "admin"
    When I send a "POST" request to the "gateway-controller" service at "/rest-apis/${CTX:apiName}/api-keys" with body:
      """
      {"name":"isolation-caller-b"}
      """
    Then the response status should be 201
    And I store the JSON response field "apiKey.apiKey" as "callerKey"
    And I set header "API-Key" to "${CTX:callerKey}"

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" until status 200 with body:
      """
      {"prompt":"isolation test prompt about coral reefs"}
      """
    Then the response header "X-Cache-Status" should not exist

    Given I authenticate using basic auth as "admin"
    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  # azure-authentication sends the gateway's own Entra token upstream, so it runs between the
  # callers' API keys and the cache; each caller must still get a partition of its own.
  Scenario: Callers behind azure-authentication do not receive each other's cached response
    Given I generate a unique value from "sc-iso-azure" and store it as "apiName"
    And I generate a unique API version from "sc-iso-azure" and store it as "apiVersion"
    And I generate a unique API context from "/sc-iso-azure" and store it as "apiContext"
    And I generate a unique resource name from "sc-iso-res" and store it as "resourcePartition"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName}                    |
      | spec.displayName       | ${CTX:apiName}                    |
      | spec.version           | ${CTX:apiVersion}                 |
      | spec.context           | ${CTX:apiContext}/$version        |
      | spec.upstream.main.url | http://testbench:3028/${CTX:resourcePartition}/foundry |
      | spec.operations        | [{"method":"POST","path":"/chat/completions","policies":[{"name":"api-key-auth","version":"v1","params":{"key":"API-Key","in":"header"}},{"name":"azure-authentication","version":"v0","params":{"authenticationType":"workload-identity"}},{"name":"semantic-cache","version":"v1","params":{"similarityThreshold":0.9}}]}] |
    Then the response should be successful

    When I send a "POST" request to the "gateway-controller" service at "/rest-apis/${CTX:apiName}/api-keys" with body:
      """
      {"name":"isolation-azure-caller-a"}
      """
    Then the response status should be 201
    And I store the JSON response field "apiKey.apiKey" as "callerKey"
    And I set header "API-Key" to "${CTX:callerKey}"

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat/completions" until status 200 with body:
      """
      {"prompt":"isolation test prompt about glacier caves"}
      """
    Then the response should contain echoed header "Authorization" containing "Bearer testbench-entra."

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat/completions" until header "X-Cache-Status" is "HIT" with body:
      """
      {"prompt":"isolation test prompt about glacier caves"}
      """

    Given I authenticate using basic auth as "admin"
    When I send a "POST" request to the "gateway-controller" service at "/rest-apis/${CTX:apiName}/api-keys" with body:
      """
      {"name":"isolation-azure-caller-b"}
      """
    Then the response status should be 201
    And I store the JSON response field "apiKey.apiKey" as "callerKey"
    And I set header "API-Key" to "${CTX:callerKey}"

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat/completions" until status 200 with body:
      """
      {"prompt":"isolation test prompt about glacier caves"}
      """
    Then the response header "X-Cache-Status" should not exist

    Given I authenticate using basic auth as "admin"
    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat/completions" until status 404

  # SC4: The key manager reads the application from client_id. Both tokens have the same subject, so
  # only the application tells the callers apart. The upstream echoes X-Caller, so a hit shows whose
  # entry was served.
  Scenario: Two applications each get their own cache entry for the same prompt
    Given I generate a unique value from "sc-two-apps" and store it as "apiName"
    And I generate a unique API version from "sc-two-apps" and store it as "apiVersion"
    And I generate a unique API context from "/sc-two-apps" and store it as "apiContext"
    And I get a JWT token from the mock JWKS server with issuer "http://testbench:3001/token" and claims "sub=alice,client_id=${CTX:apiName}-a" and store it as "tokenA"
    And I get a JWT token from the mock JWKS server with issuer "http://testbench:3001/token" and claims "sub=alice,client_id=${CTX:apiName}-b" and store it as "tokenB"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3002      |
      | spec.operations        | [{"method":"POST","path":"/chat","policies":[{"name":"jwt-auth","version":"v1","params":{"issuers":["mock-jwks-appid"]}},{"name":"semantic-cache","version":"v1","params":{"similarityThreshold":0.9}}]},{"method":"GET","path":"/health"}] |
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I set header "Authorization" to "Bearer ${CTX:tokenA}"
    And I set header "X-Caller" to "app-a"
    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"prompt":"What is the capital of France?"}
      """
    Then the response status code should be 200
    And the response header "X-Cache-Status" should not exist

    When I set header "Authorization" to "Bearer ${CTX:tokenB}"
    And I set header "X-Caller" to "app-b"
    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"prompt":"What is the capital of France?"}
      """
    Then the response status code should be 200
    And the response header "X-Cache-Status" should not exist
    And the JSON response field "headers.X-Caller" should be "app-b"

    When I set header "Authorization" to "Bearer ${CTX:tokenA}"
    And I set header "X-Caller" to "app-a-again"
    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"prompt":"What is the capital of France?"}
      """
    Then the response status code should be 200
    And the response header "X-Cache-Status" should be "HIT"
    And the JSON response field "headers.X-Caller" should be "app-a"

    When I set header "Authorization" to "Bearer ${CTX:tokenB}"
    And I set header "X-Caller" to "app-b-again"
    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"prompt":"What is the capital of France?"}
      """
    Then the response status code should be 200
    And the response header "X-Cache-Status" should be "HIT"
    And the JSON response field "headers.X-Caller" should be "app-b"

    When I clear all headers
    And I authenticate using basic auth as "admin"
    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  # SC5: The same value as an application ID, a JWT subject and a client ID names three different
  # callers. The first key manager reads the application from client_id, the second doesn't, so with
  # it a token without a subject is known by its client ID.
  Scenario: Equal values from different identity sources do not share cache entries
    Given I generate a unique value from "sc-sources" and store it as "apiName"
    And I generate a unique API version from "sc-sources" and store it as "apiVersion"
    And I generate a unique API context from "/sc-sources" and store it as "apiContext"
    And I get a JWT token from the mock JWKS server with issuer "http://testbench:3001/token" and claims "sub=${CTX:apiName},client_id=${CTX:apiName}" and store it as "appToken"
    And I get a JWT token from the mock JWKS server with issuer "http://testbench:3001/token" and claims "sub=${CTX:apiName}" and store it as "subjectToken"
    And I get a JWT token from the mock JWKS server with issuer "http://testbench:3001/token" and claims "sub=,client_id=${CTX:apiName}" and store it as "credentialToken"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3002      |
      | spec.operations        | [{"method":"POST","path":"/chat","policies":[{"name":"jwt-auth","version":"v1","params":{"issuers":["mock-jwks-appid"]}},{"name":"semantic-cache","version":"v1","params":{"similarityThreshold":0.9}}]},{"method":"POST","path":"/credential","policies":[{"name":"jwt-auth","version":"v1","params":{"issuers":["mock-jwks"]}},{"name":"semantic-cache","version":"v1","params":{"similarityThreshold":0.9}}]},{"method":"GET","path":"/health"}] |
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I set header "Authorization" to "Bearer ${CTX:appToken}"
    And I set header "X-Caller" to "application"
    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"prompt":"What is the capital of France?"}
      """
    Then the response status code should be 200
    And the response header "X-Cache-Status" should not exist

    When I set header "Authorization" to "Bearer ${CTX:subjectToken}"
    And I set header "X-Caller" to "subject"
    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"prompt":"What is the capital of France?"}
      """
    Then the response status code should be 200
    And the response header "X-Cache-Status" should not exist

    When I set header "Authorization" to "Bearer ${CTX:credentialToken}"
    And I set header "X-Caller" to "credential"
    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/credential" with body:
      """
      {"prompt":"What is the capital of France?"}
      """
    Then the response status code should be 200
    And the response header "X-Cache-Status" should not exist

    When I set header "Authorization" to "Bearer ${CTX:appToken}"
    And I set header "X-Caller" to "repeat"
    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"prompt":"What is the capital of France?"}
      """
    Then the response status code should be 200
    And the response header "X-Cache-Status" should be "HIT"
    And the JSON response field "headers.X-Caller" should be "application"

    When I set header "Authorization" to "Bearer ${CTX:subjectToken}"
    And I set header "X-Caller" to "repeat"
    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"prompt":"What is the capital of France?"}
      """
    Then the response status code should be 200
    And the response header "X-Cache-Status" should be "HIT"
    And the JSON response field "headers.X-Caller" should be "subject"

    When I set header "Authorization" to "Bearer ${CTX:credentialToken}"
    And I set header "X-Caller" to "repeat"
    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/credential" with body:
      """
      {"prompt":"What is the capital of France?"}
      """
    Then the response status code should be 200
    And the response header "X-Cache-Status" should be "HIT"
    And the JSON response field "headers.X-Caller" should be "credential"

    When I clear all headers
    And I authenticate using basic auth as "admin"
    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  # SC6: No policy identifies the caller and cacheUnauthenticated is off.
  Scenario: Without a caller identity nothing is stored or served from the cache
    Given I generate a unique value from "sc-no-identity" and store it as "apiName"
    And I generate a unique API version from "sc-no-identity" and store it as "apiVersion"
    And I generate a unique API context from "/sc-no-identity" and store it as "apiContext"
    And I resolve the "fault-injection" service URL at "/${CTX:apiName}" and store it as "upstreamURL"
    When I send a "PUT" request to the "fault-injection" service at "/test/scripts/${CTX:apiName}" with body:
      """
      {"forwardPort":3002,"steps":[]}
      """
    Then the response status code should be 200
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | ${CTX:upstreamURL}         |
      | spec.operations        | [{"method":"POST","path":"/chat","policies":[{"name":"semantic-cache","version":"v1","params":{"similarityThreshold":0.9}}]},{"method":"GET","path":"/health"}] |
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200
    When I send a "PUT" request to the "fault-injection" service at "/test/scripts/${CTX:apiName}" with body:
      """
      {"forwardPort":3002,"steps":[]}
      """
    Then the response status code should be 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"prompt":"What is the capital of France?"}
      """
    Then the response status code should be 200
    And the response header "X-Cache-Status" should not exist

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"prompt":"What is the capital of France?"}
      """
    Then the response status code should be 200
    And the response header "X-Cache-Status" should not exist
    When I send a "GET" request to the "fault-injection" service at "/test/scripts/${CTX:apiName}"
    Then the JSON response field "received" should be 2

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  # SC7: One API with a public and an authenticated operation, so both kinds of caller use the same
  # cache.
  Scenario: With cacheUnauthenticated anonymous clients share entries and an authenticated caller does not get them
    Given I generate a unique value from "sc-anonymous" and store it as "apiName"
    And I generate a unique API version from "sc-anonymous" and store it as "apiVersion"
    And I generate a unique API context from "/sc-anonymous" and store it as "apiContext"
    And I get a JWT token from the mock JWKS server with issuer "http://testbench:3001/token" and claims "sub=alice" and store it as "callerToken"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3002      |
      | spec.operations        | [{"method":"POST","path":"/public","policies":[{"name":"semantic-cache","version":"v1","params":{"similarityThreshold":0.9,"cacheUnauthenticated":true}}]},{"method":"POST","path":"/private","policies":[{"name":"jwt-auth","version":"v1","params":{"issuers":["mock-jwks"]}},{"name":"semantic-cache","version":"v1","params":{"similarityThreshold":0.9,"cacheUnauthenticated":true}}]},{"method":"GET","path":"/health"}] |
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200

    When I clear all headers
    And I set header "X-Caller" to "anonymous-one"
    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/public" with body:
      """
      {"prompt":"What is the capital of France?"}
      """
    Then the response status code should be 200
    And the response header "X-Cache-Status" should not exist

    When I set header "X-Caller" to "anonymous-two"
    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/public" with body:
      """
      {"prompt":"What is the capital of France?"}
      """
    Then the response status code should be 200
    And the response header "X-Cache-Status" should be "HIT"
    And the JSON response field "headers.X-Caller" should be "anonymous-one"

    When I set header "Authorization" to "Bearer ${CTX:callerToken}"
    And I set header "X-Caller" to "alice"
    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/private" with body:
      """
      {"prompt":"What is the capital of France?"}
      """
    Then the response status code should be 200
    And the response header "X-Cache-Status" should not exist
    And the JSON response field "headers.X-Caller" should be "alice"

    When I clear all headers
    And I authenticate using basic auth as "admin"
    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  # SC24: The same anonymous bucket and prompt, on two APIs.
  Scenario: An entry of one API is not served by another API
    Given I generate a unique value from "sc-two-apis" and store it as "apiName"
    And I generate a unique API version from "sc-two-apis" and store it as "apiVersion"
    And I generate a unique API context from "/sc-two-apis" and store it as "apiContext"
    And I generate a unique value from "sc-other-api" and store it as "otherName"
    And I generate a unique API version from "sc-other-api" and store it as "otherVersion"
    And I generate a unique API context from "/sc-other-api" and store it as "otherContext"
    And I generate a unique value from "sc-other-display" and store it as "otherDisplay"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3002      |
      | spec.operations        | [{"method":"POST","path":"/chat","policies":[{"name":"semantic-cache","version":"v1","params":{"similarityThreshold":0.9,"cacheUnauthenticated":true}}]},{"method":"GET","path":"/health"}] |
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}    |
      | name                   | ${CTX:otherName}             |
      | spec.displayName       | ${CTX:otherDisplay}          |
      | spec.version           | ${CTX:otherVersion}          |
      | spec.context           | ${CTX:otherContext}/$version |
      | spec.upstream.main.url | http://testbench:3002        |
      | spec.operations        | [{"method":"POST","path":"/chat","policies":[{"name":"semantic-cache","version":"v1","params":{"similarityThreshold":0.9,"cacheUnauthenticated":true}}]},{"method":"GET","path":"/health"}] |
    Then the response should be successful
    And I send a "GET" request to "${CTX:otherContext}/${CTX:otherVersion}/health" until status 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"prompt":"What is the capital of France?"}
      """
    Then the response status code should be 200
    And the response header "X-Cache-Status" should not exist

    When I send a "POST" request to "${CTX:otherContext}/${CTX:otherVersion}/chat" with body:
      """
      {"prompt":"What is the capital of France?"}
      """
    Then the response status code should be 200
    And the response header "X-Cache-Status" should not exist

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"prompt":"What is the capital of France?"}
      """
    Then the response status code should be 200
    And the response header "X-Cache-Status" should be "HIT"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

    When I delete the API "${CTX:otherName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:otherContext}/${CTX:otherVersion}/health" until status 404

  # SC24: Both versions share the display name and the context, and differ in the version only.
  Scenario: An entry of one API version is not served by another version
    Given I generate a unique value from "sc-two-versions" and store it as "apiName"
    And I generate a unique API version from "sc-two-versions" and store it as "apiVersion"
    And I generate a unique API context from "/sc-two-versions" and store it as "apiContext"
    And I generate a unique value from "sc-other-version" and store it as "otherName"
    And I generate a unique API version from "sc-other-version" and store it as "otherVersion"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3002      |
      | spec.operations        | [{"method":"POST","path":"/chat","policies":[{"name":"semantic-cache","version":"v1","params":{"similarityThreshold":0.9,"cacheUnauthenticated":true}}]},{"method":"GET","path":"/health"}] |
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 200
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:otherName}           |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:otherVersion}        |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3002      |
      | spec.operations        | [{"method":"POST","path":"/chat","policies":[{"name":"semantic-cache","version":"v1","params":{"similarityThreshold":0.9,"cacheUnauthenticated":true}}]},{"method":"GET","path":"/health"}] |
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:otherVersion}/health" until status 200

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"prompt":"What is the capital of France?"}
      """
    Then the response status code should be 200
    And the response header "X-Cache-Status" should not exist

    When I send a "POST" request to "${CTX:apiContext}/${CTX:otherVersion}/chat" with body:
      """
      {"prompt":"What is the capital of France?"}
      """
    Then the response status code should be 200
    And the response header "X-Cache-Status" should not exist

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/chat" with body:
      """
      {"prompt":"What is the capital of France?"}
      """
    Then the response status code should be 200
    And the response header "X-Cache-Status" should be "HIT"

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

    When I delete the API "${CTX:otherName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:otherVersion}/health" until status 404
