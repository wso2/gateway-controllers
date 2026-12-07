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

# The gateway signs with the policy-level key (RS256, no kid) on 1.2.0 and older, and with the
# gateway key (ES256, with a kid) on newer releases (overlays/policy-signing-key.toml). The
# scenarios verify the backend JWT against resources/keys/signing-keys.jwks.json, which holds both
# public keys. The testbench echo service reflects every request header it receives.

@backend-jwt
Feature: Backend jwt v2 policy claims
  As a backend service owner
  I want the JWT the gateway sends me to describe the caller as configured
  So that my service can rely on its claims whichever authentication the API uses

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"

  # The client's X-Jwt-Assertion is an unsigned JWT: {"alg":"none","typ":"JWT"} and
  # {"sub":"forged-admin"}, with an empty signature. /get has no policy, so it shows what the echo
  # service returns when the client's header is forwarded as it is.
  Scenario: Send a request whose client already supplies an x-jwt-assertion header holding a forged JWT to an operation using the default header
    Given I generate a unique value from "bjwt-v2-forged-header" and store it as "apiName"
    And I generate a unique API version from "bjwt-v2-forged-header" and store it as "apiVersion"
    And I generate a unique API context from "/bjwt-v2-forged-header" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3002 |
      | spec.operations        | [{"method":"GET","path":"/get"},{"method":"GET","path":"/anything","policies":[{"name":"jwt-auth","version":"v1","params":{"issuers":["mock-jwks"]}},{"name":"backend-jwt","version":"v2","params":{}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get" until status 200

    When I clear all headers
    And I set header "X-Jwt-Assertion" to "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiJmb3JnZWQtYWRtaW4ifQ."
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get"
    Then the response status code should be 200
    And the response should contain echoed header "X-Jwt-Assertion" with value "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiJmb3JnZWQtYWRtaW4ifQ."

    When I get a JWT token from the mock JWKS server with issuer "http://testbench:3001/token" and store it as "callerToken"
    And I set header "Authorization" to "Bearer ${CTX:callerToken}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/anything"
    Then the response status code should be 200
    And the response body should not contain "eyJzdWIiOiJmb3JnZWQtYWRtaW4ifQ"

    When I store the JSON response field "headers.X-Jwt-Assertion" as "backendJwt"
    And I load the JWK Set from "resources/keys/signing-keys.jwks.json" and store it as "signingKeys"
    Then the JWT "backendJwt" should verify against a key in the JWK Set "signingKeys"
    And the JWT "backendJwt" claim "sub" should be "test-user"

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get" until status 404

  # api-key-auth sets the auth type, but no subject, credential, scope or audience.
  Scenario: Invoke an API protected by api-key-auth followed by backend-jwt, and one protected by basic-auth followed by backend-jwt, and decode each backend JWT (Scenario Outline) (api-key-auth)
    Given I generate a unique value from "bjwt-v2-api-key" and store it as "apiName"
    And I generate a unique API version from "bjwt-v2-api-key" and store it as "apiVersion"
    And I generate a unique API context from "/bjwt-v2-api-key" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3002 |
      | spec.operations        | [{"method":"GET","path":"/get"},{"method":"GET","path":"/anything","policies":[{"name":"api-key-auth","version":"v1","params":{"key":"API-Key","in":"header"}},{"name":"backend-jwt","version":"v2","params":{}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get" until status 200

    When I send a "POST" request to the "gateway-controller" service at "/rest-apis/${CTX:apiName}/api-keys" with body:
      """
      {"name":"key-one"}
      """
    Then the response status should be 201

    When I store the JSON response field "apiKey.apiKey" as "apiKey"
    And I clear all headers
    And I set header "API-Key" to "${CTX:apiKey}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/anything" until status 200
    Then the response status code should be 200

    When I store the JSON response field "headers.X-Jwt-Assertion" as "backendJwt"
    And I load the JWK Set from "resources/keys/signing-keys.jwks.json" and store it as "signingKeys"
    Then the JWT "backendJwt" should verify against a key in the JWK Set "signingKeys"
    And the JWT "backendJwt" claim "auth_type" should be "apikey"
    And the JWT "backendJwt" claim "sub" should not exist
    And the JWT "backendJwt" claim "credential_id" should not exist
    And the JWT "backendJwt" claim "scope" should not exist
    And the JWT "backendJwt" claim "aud" should not exist
    And the JWT "backendJwt" claim "ApplicationName" should not exist
    And the JWT "backendJwt" claim "ApplicationID" should not exist

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get" until status 404

  # The Authorization header holds bjwt-user:bjwt-secret, base64-encoded. basic-auth sets the
  # username as the subject, and no credential, scope or audience.
  Scenario: Invoke an API protected by api-key-auth followed by backend-jwt, and one protected by basic-auth followed by backend-jwt, and decode each backend JWT (Scenario Outline) (basic-auth)
    Given I generate a unique value from "bjwt-v2-basic" and store it as "apiName"
    And I generate a unique API version from "bjwt-v2-basic" and store it as "apiVersion"
    And I generate a unique API context from "/bjwt-v2-basic" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3002 |
      | spec.operations        | [{"method":"GET","path":"/get"},{"method":"GET","path":"/anything","policies":[{"name":"basic-auth","version":"v1","params":{"username":"bjwt-user","password":"bjwt-secret"}},{"name":"backend-jwt","version":"v2","params":{}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get" until status 200

    When I set header "Authorization" to "Basic Ymp3dC11c2VyOmJqd3Qtc2VjcmV0"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/anything"
    Then the response status code should be 200

    When I store the JSON response field "headers.X-Jwt-Assertion" as "backendJwt"
    And I load the JWK Set from "resources/keys/signing-keys.jwks.json" and store it as "signingKeys"
    Then the JWT "backendJwt" should verify against a key in the JWK Set "signingKeys"
    And the JWT "backendJwt" claim "sub" should be "bjwt-user"
    And the JWT "backendJwt" claim "auth_type" should be "basic"
    And the JWT "backendJwt" claim "scope" should not exist
    And the JWT "backendJwt" claim "aud" should not exist
    And the JWT "backendJwt" claim "credential_id" should not exist

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get" until status 404

  # /anonymous has no authentication policy, so the caller reference in customClaims has no
  # subject to resolve there.
  Scenario: Attach backend-jwt to two operations of one API where only one also has jwt-auth, and invoke both
    Given I generate a unique value from "bjwt-v2-two-ops" and store it as "apiName"
    And I generate a unique API version from "bjwt-v2-two-ops" and store it as "apiVersion"
    And I generate a unique API context from "/bjwt-v2-two-ops" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3002 |
      | spec.operations        | [{"method":"GET","path":"/authenticated","policies":[{"name":"jwt-auth","version":"v1","params":{"issuers":["mock-jwks"]}},{"name":"backend-jwt","version":"v2","params":{"customClaims":{"channel":"public-web","caller":"$ctx:auth.subject"}}}]},{"method":"GET","path":"/anonymous","policies":[{"name":"backend-jwt","version":"v2","params":{"customClaims":{"channel":"public-web","caller":"$ctx:auth.subject"}}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/anonymous" until status 200

    When I get a JWT token from the mock JWKS server with issuer "http://testbench:3001/token" and store it as "callerToken"
    And I set header "Authorization" to "Bearer ${CTX:callerToken}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/authenticated"
    Then the response status code should be 200

    When I store the JSON response field "headers.X-Jwt-Assertion" as "authenticatedJwt"
    And I load the JWK Set from "resources/keys/signing-keys.jwks.json" and store it as "signingKeys"
    Then the JWT "authenticatedJwt" should verify against a key in the JWK Set "signingKeys"
    And the JWT "authenticatedJwt" claim "sub" should be "test-user"
    And the JWT "authenticatedJwt" claim "aud" should contain "test-audience"
    And the JWT "authenticatedJwt" claim "auth_type" should be "jwt"
    And the JWT "authenticatedJwt" claim "scope" should be "default"
    And the JWT "authenticatedJwt" claim "channel" should be "public-web"
    And the JWT "authenticatedJwt" claim "caller" should be "test-user"

    When I clear all headers
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/anonymous"
    Then the response status code should be 200

    When I store the JSON response field "headers.X-Jwt-Assertion" as "anonymousJwt"
    Then the JWT "anonymousJwt" should verify against a key in the JWK Set "signingKeys"
    And the JWT "anonymousJwt" claim "iss" should be "https://it-gateway.wso2.test"
    And the JWT "anonymousJwt" should have been issued within the last 60 seconds
    And the JWT "anonymousJwt" should expire 900 seconds after it was issued
    And the JWT "anonymousJwt" claim "channel" should be "public-web"
    And the JWT "anonymousJwt" claim "sub" should not exist
    And the JWT "anonymousJwt" claim "aud" should not exist
    And the JWT "anonymousJwt" claim "auth_type" should not exist
    And the JWT "anonymousJwt" claim "scope" should not exist
    And the JWT "anonymousJwt" claim "credential_id" should not exist
    And the JWT "anonymousJwt" claim "caller" should not exist

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/anonymous" until status 404

  # Every claimMappings and customClaims entry targets a reserved claim, so the gateway skips each
  # one and logs a warning.
  Scenario: Configure customClaims and claimMappings that target the reserved claims iss, sub, aud, exp, iat, nbf and jti, and invoke the API
    Given I generate a unique value from "bjwt-v2-reserved" and store it as "apiName"
    And I generate a unique API version from "bjwt-v2-reserved" and store it as "apiVersion"
    And I generate a unique API context from "/bjwt-v2-reserved" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3002 |
      | spec.operations        | [{"method":"GET","path":"/get"},{"method":"GET","path":"/anything","policies":[{"name":"jwt-auth","version":"v1","params":{"issuers":["mock-jwks"]}},{"name":"backend-jwt","version":"v2","params":{"claimMappings":{"iss":"department","sub":"department","aud":"department","exp":"department","iat":"department","nbf":"department","jti":"department"},"customClaims":{"iss":"custom-issuer","sub":"custom-subject","aud":"custom-audience","exp":1,"iat":1,"nbf":1,"jti":"custom-token-id"}}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get" until status 200

    When I get a JWT token from the mock JWKS server with issuer "http://testbench:3001/token" and claims "department=engineering" and store it as "callerToken"
    And I set header "Authorization" to "Bearer ${CTX:callerToken}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/anything"
    Then the response status code should be 200

    When I store the JSON response field "headers.X-Jwt-Assertion" as "backendJwt"
    And I load the JWK Set from "resources/keys/signing-keys.jwks.json" and store it as "signingKeys"
    Then the JWT "backendJwt" should verify against a key in the JWK Set "signingKeys"
    And the JWT "backendJwt" claim "iss" should be "https://it-gateway.wso2.test"
    And the JWT "backendJwt" claim "sub" should be "test-user"
    And the JWT "backendJwt" claim "aud" should contain "test-audience"
    And the JWT "backendJwt" should expire 900 seconds after it was issued
    And the JWT "backendJwt" should have been issued within the last 60 seconds
    And the JWT "backendJwt" claim "nbf" should not exist
    And the JWT "backendJwt" claim "jti" should not exist
    And the JWT "backendJwt" claim "department" should be "engineering"
    And the "gateway-runtime" service logs should contain "Backend JWT: customClaim targets a reserved claim; skipping"
    And the "gateway-runtime" service logs should contain "Backend JWT: claimMapping targets a reserved claim; skipping"

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get" until status 404

  Scenario: Configure customClaims that set scope, auth_type and credential_id to arbitrary values, and invoke an API protected by jwt-auth (no dialect)
    Given I generate a unique value from "bjwt-v2-custom-identity" and store it as "apiName"
    And I generate a unique API version from "bjwt-v2-custom-identity" and store it as "apiVersion"
    And I generate a unique API context from "/bjwt-v2-custom-identity" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3002 |
      | spec.operations        | [{"method":"GET","path":"/get"},{"method":"GET","path":"/anything","policies":[{"name":"jwt-auth","version":"v1","params":{"issuers":["mock-jwks"]}},{"name":"backend-jwt","version":"v2","params":{"customClaims":{"scope":"custom-scope","auth_type":"custom-auth","credential_id":"custom-credential"}}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get" until status 200

    When I get a JWT token from the mock JWKS server with issuer "http://testbench:3001/token" and claims "client_id=caller-client" and store it as "callerToken"
    And I set header "Authorization" to "Bearer ${CTX:callerToken}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/anything"
    Then the response status code should be 200

    When I store the JSON response field "headers.X-Jwt-Assertion" as "backendJwt"
    And I load the JWK Set from "resources/keys/signing-keys.jwks.json" and store it as "signingKeys"
    Then the JWT "backendJwt" should verify against a key in the JWK Set "signingKeys"
    And the JWT "backendJwt" claim "scope" should be "custom-scope"
    And the JWT "backendJwt" claim "auth_type" should be "custom-auth"
    And the JWT "backendJwt" claim "credential_id" should be "custom-credential"
    And the JWT "backendJwt" claim "sub" should be "test-user"

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get" until status 404

  # Without the custom claims, scope is default, auth_type jwt and credential_id the caller token's
  # client_id.
  Scenario: Configure customClaims that set scope, auth_type and credential_id to arbitrary values, and invoke an API protected by jwt-auth (with a dialect)
    Given I generate a unique value from "bjwt-v2-custom-identity-dialect" and store it as "apiName"
    And I generate a unique API version from "bjwt-v2-custom-identity-dialect" and store it as "apiVersion"
    And I generate a unique API context from "/bjwt-v2-custom-identity-dialect" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3002 |
      | spec.operations        | [{"method":"GET","path":"/get"},{"method":"GET","path":"/anything","policies":[{"name":"jwt-auth","version":"v1","params":{"issuers":["mock-jwks"]}},{"name":"backend-jwt","version":"v2","params":{"dialect":"http://wso2.org/claims/","customClaims":{"scope":"custom-scope","auth_type":"custom-auth","credential_id":"custom-credential"}}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get" until status 200

    When I get a JWT token from the mock JWKS server with issuer "http://testbench:3001/token" and claims "client_id=caller-client" and store it as "callerToken"
    And I set header "Authorization" to "Bearer ${CTX:callerToken}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/anything"
    Then the response status code should be 200

    When I store the JSON response field "headers.X-Jwt-Assertion" as "backendJwt"
    And I load the JWK Set from "resources/keys/signing-keys.jwks.json" and store it as "signingKeys"
    Then the JWT "backendJwt" should verify against a key in the JWK Set "signingKeys"
    And the JWT "backendJwt" claim "http://wso2.org/claims/scope" should be "custom-scope"
    And the JWT "backendJwt" claim "http://wso2.org/claims/auth_type" should be "custom-auth"
    And the JWT "backendJwt" claim "http://wso2.org/claims/credential_id" should be "custom-credential"
    And the JWT "backendJwt" claim "scope" should be "default"
    And the JWT "backendJwt" claim "auth_type" should be "jwt"
    And the JWT "backendJwt" claim "credential_id" should be "caller-client"

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get" until status 404

  Scenario: Deploy an API whose backend-jwt tokenExpiry is 0s (accepted, and the JWT expires as it is issued)
    Given I generate a unique value from "bjwt-v2-zero-expiry" and store it as "apiName"
    And I generate a unique API version from "bjwt-v2-zero-expiry" and store it as "apiVersion"
    And I generate a unique API context from "/bjwt-v2-zero-expiry" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3002 |
      | spec.operations        | [{"method":"GET","path":"/get"},{"method":"GET","path":"/anything","policies":[{"name":"jwt-auth","version":"v1","params":{"issuers":["mock-jwks"]}},{"name":"backend-jwt","version":"v2","params":{"tokenExpiry":"0s"}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get" until status 200

    When I get a JWT token from the mock JWKS server with issuer "http://testbench:3001/token" and store it as "callerToken"
    And I set header "Authorization" to "Bearer ${CTX:callerToken}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/anything"
    Then the response status code should be 200

    When I store the JSON response field "headers.X-Jwt-Assertion" as "backendJwt"
    And I load the JWK Set from "resources/keys/signing-keys.jwks.json" and store it as "signingKeys"
    Then the JWT "backendJwt" should verify against a key in the JWK Set "signingKeys"
    And the JWT "backendJwt" should expire 0 seconds after it was issued

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/get" until status 404

  # The API context claim includes the version, as the API's context does.
  Scenario: customClaims resolve the request, API and caller $ctx variables, and the caller variables resolve to nothing without authentication
    Given I generate a unique value from "bjwt-v2-ctx-vars" and store it as "apiName"
    And I generate a unique API version from "bjwt-v2-ctx-vars" and store it as "apiVersion"
    And I generate a unique API context from "/bjwt-v2-ctx-vars" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3002 |
      | spec.operations        | [{"method":"GET","path":"/authenticated","policies":[{"name":"jwt-auth","version":"v1","params":{"issuers":["mock-jwks"]}},{"name":"backend-jwt","version":"v2","params":{"customClaims":{"req_method":"$ctx:request.method","req_scheme":"$ctx:request.scheme","api_version":"$ctx:api.version","api_context":"$ctx:api.context","caller_auth_type":"$ctx:auth.type","caller_credential":"$ctx:auth.credential_id","caller_department":"$ctx:auth.property.department"}}}]},{"method":"GET","path":"/anonymous","policies":[{"name":"backend-jwt","version":"v2","params":{"customClaims":{"req_method":"$ctx:request.method","req_scheme":"$ctx:request.scheme","api_version":"$ctx:api.version","api_context":"$ctx:api.context","caller_auth_type":"$ctx:auth.type","caller_credential":"$ctx:auth.credential_id","caller_department":"$ctx:auth.property.department"}}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/anonymous" until status 200

    When I get a JWT token from the mock JWKS server with issuer "http://testbench:3001/token" and claims "client_id=caller-client,department=engineering" and store it as "callerToken"
    And I set header "Authorization" to "Bearer ${CTX:callerToken}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/authenticated"
    Then the response status code should be 200

    When I store the JSON response field "headers.X-Jwt-Assertion" as "authenticatedJwt"
    And I load the JWK Set from "resources/keys/signing-keys.jwks.json" and store it as "signingKeys"
    Then the JWT "authenticatedJwt" should verify against a key in the JWK Set "signingKeys"
    And the JWT "authenticatedJwt" claim "req_method" should be "GET"
    And the JWT "authenticatedJwt" claim "req_scheme" should be "http"
    And the JWT "authenticatedJwt" claim "api_version" should be "${CTX:apiVersion}"
    And the JWT "authenticatedJwt" claim "api_context" should be "${CTX:apiContext}/${CTX:apiVersion}"
    And the JWT "authenticatedJwt" claim "caller_auth_type" should be "jwt"
    And the JWT "authenticatedJwt" claim "caller_credential" should be "caller-client"
    And the JWT "authenticatedJwt" claim "caller_department" should be "engineering"

    When I clear all headers
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/anonymous"
    Then the response status code should be 200

    When I store the JSON response field "headers.X-Jwt-Assertion" as "anonymousJwt"
    Then the JWT "anonymousJwt" should verify against a key in the JWK Set "signingKeys"
    And the JWT "anonymousJwt" claim "req_method" should be "GET"
    And the JWT "anonymousJwt" claim "api_version" should be "${CTX:apiVersion}"
    And the JWT "anonymousJwt" claim "caller_auth_type" should not exist
    And the JWT "anonymousJwt" claim "caller_credential" should not exist
    And the JWT "anonymousJwt" claim "caller_department" should not exist

    When I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/anonymous" until status 404
