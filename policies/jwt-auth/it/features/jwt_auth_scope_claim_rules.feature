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

@jwt-auth-scope-claim-rules
Feature: JWT scope and claim authorization rules
  As an API developer
  I want to secure APIs with combined scope and claim authorization rules
  So that scope and claim combinations are enforced consistently by supported gateways
  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"

  Scenario: scopes allOf requires every listed scope
    Given I generate a unique value from "jwt-auth-scopes-allof" and store it as "apiName"
    And I generate a unique API version from "jwt-auth-scopes-allof" and store it as "apiVersion"
    And I generate a unique API context from "/jwt-auth-scopes-allof" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName}                    |
      | spec.displayName       | ${CTX:apiName}                    |
      | spec.version           | ${CTX:apiVersion}                 |
      | spec.context           | ${CTX:apiContext}/$version        |
      | spec.upstream.main.url | http://testbench:3002              |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"GET","path":"/protected","policies":[{"name":"jwt-auth","version":"v1","params":{"issuers":["mock-jwks"],"scopes":{"allOf":["api:read","api:deploy"]}}}]}] |
    Then the response should be successful

    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected" until status 401
    And I wait until the router can forward "${CTX:apiContext}/${CTX:apiVersion}/protected" to its upstream

    # Token has both required scopes -> authorized
    When I get a JWT token from the mock JWKS server with issuer "http://testbench:3001/token" and scope "api:read api:deploy api:write" and store it as "token"
    And I set header "Authorization" to "Bearer ${CTX:token}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected"
    Then the response status code should be 200

    # Token missing one of the allOf scopes -> rejected
    When I get a JWT token from the mock JWKS server with issuer "http://testbench:3001/token" and scope "api:read" and store it as "token"
    And I set header "Authorization" to "Bearer ${CTX:token}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected"
    Then the response status code should be 403
    And the response body should contain "Authentication failed"

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  Scenario: scopes allOf and anyOf are combined
    Given I generate a unique value from "jwt-auth-scopes-combined" and store it as "apiName"
    And I generate a unique API version from "jwt-auth-scopes-combined" and store it as "apiVersion"
    And I generate a unique API context from "/jwt-auth-scopes-combined" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName}                    |
      | spec.displayName       | ${CTX:apiName}                    |
      | spec.version           | ${CTX:apiVersion}                 |
      | spec.context           | ${CTX:apiContext}/$version        |
      | spec.upstream.main.url | http://testbench:3002              |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"GET","path":"/protected","policies":[{"name":"jwt-auth","version":"v1","params":{"issuers":["mock-jwks"],"scopes":{"allOf":["api:read","api:deploy"],"anyOf":["api:write","api:update"]}}}]}] |
    Then the response should be successful

    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected" until status 401
    And I wait until the router can forward "${CTX:apiContext}/${CTX:apiVersion}/protected" to its upstream

    # allOf satisfied AND one anyOf scope present -> authorized
    When I get a JWT token from the mock JWKS server with issuer "http://testbench:3001/token" and scope "api:read api:deploy api:update" and store it as "token"
    And I set header "Authorization" to "Bearer ${CTX:token}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected"
    Then the response status code should be 200

    # allOf satisfied but no anyOf scope present -> rejected
    When I get a JWT token from the mock JWKS server with issuer "http://testbench:3001/token" and scope "api:read api:deploy" and store it as "token"
    And I set header "Authorization" to "Bearer ${CTX:token}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected"
    Then the response status code should be 403

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  Scenario: scopes takes precedence over deprecated requiredScopes
    Given I generate a unique value from "jwt-auth-scopes-prec" and store it as "apiName"
    And I generate a unique API version from "jwt-auth-scopes-prec" and store it as "apiVersion"
    And I generate a unique API context from "/jwt-auth-scopes-prec" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName}                    |
      | spec.displayName       | ${CTX:apiName}                    |
      | spec.version           | ${CTX:apiVersion}                 |
      | spec.context           | ${CTX:apiContext}/$version        |
      | spec.upstream.main.url | http://testbench:3002              |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"GET","path":"/protected","policies":[{"name":"jwt-auth","version":"v1","params":{"issuers":["mock-jwks"],"requiredScopes":["api:read"],"scopes":{"allOf":["api:deploy"]}}}]}] |
    Then the response should be successful

    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected" until status 401

    # Token satisfies the deprecated requiredScopes ("api:read") but not the new scopes
    # (allOf "api:deploy"). The new param wins -> rejected.
    When I get a JWT token from the mock JWKS server with issuer "http://testbench:3001/token" and scope "api:read" and store it as "token"
    And I set header "Authorization" to "Bearer ${CTX:token}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected"
    Then the response status code should be 403

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  Scenario: claims allOf and anyOf are combined
    Given I generate a unique value from "jwt-auth-claims" and store it as "apiName"
    And I generate a unique API version from "jwt-auth-claims" and store it as "apiVersion"
    And I generate a unique API context from "/jwt-auth-claims" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName}                    |
      | spec.displayName       | ${CTX:apiName}                    |
      | spec.version           | ${CTX:apiVersion}                 |
      | spec.context           | ${CTX:apiContext}/$version        |
      | spec.upstream.main.url | http://testbench:3002              |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"GET","path":"/protected","policies":[{"name":"jwt-auth","version":"v1","params":{"issuers":["mock-jwks"],"claims":{"anyOf":[{"claim":"department","values":["platform","engineering"]}],"allOf":[{"claim":"status","values":["suspended"]},{"claim":"role","values":["internal"]}]}}}]}] |
    Then the response should be successful

    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected" until status 401
    And I wait until the router can forward "${CTX:apiContext}/${CTX:apiVersion}/protected" to its upstream

    # department in {platform, engineering} AND status=suspended AND role=internal -> authorized
    When I get a JWT token from the mock JWKS server with issuer "http://testbench:3001/token" and claims "department=platform,status=suspended,role=internal" and store it as "token"
    And I set header "Authorization" to "Bearer ${CTX:token}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected"
    Then the response status code should be 200

    # role=external fails the allOf matcher -> rejected
    When I get a JWT token from the mock JWKS server with issuer "http://testbench:3001/token" and claims "department=platform,status=suspended,role=external" and store it as "token"
    And I set header "Authorization" to "Bearer ${CTX:token}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected"
    Then the response status code should be 403
    And the response body should contain "Authentication failed"

    # department not in the anyOf set -> rejected
    When I get a JWT token from the mock JWKS server with issuer "http://testbench:3001/token" and claims "department=sales,status=suspended,role=internal" and store it as "token"
    And I set header "Authorization" to "Bearer ${CTX:token}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected"
    Then the response status code should be 403

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  Scenario: claims takes precedence over deprecated requiredClaims
    Given I generate a unique value from "jwt-auth-claims-prec" and store it as "apiName"
    And I generate a unique API version from "jwt-auth-claims-prec" and store it as "apiVersion"
    And I generate a unique API context from "/jwt-auth-claims-prec" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName}                    |
      | spec.displayName       | ${CTX:apiName}                    |
      | spec.version           | ${CTX:apiVersion}                 |
      | spec.context           | ${CTX:apiContext}/$version        |
      | spec.upstream.main.url | http://testbench:3002              |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"GET","path":"/protected","policies":[{"name":"jwt-auth","version":"v1","params":{"issuers":["mock-jwks"],"requiredClaims":{"role":"admin"},"claims":{"allOf":[{"claim":"role","values":["superadmin"]}]}}}]}] |
    Then the response should be successful

    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected" until status 401

    # Token satisfies the deprecated requiredClaims (role=admin) but not the new claims
    # (role must be superadmin). The new param wins -> rejected.
    When I get a JWT token from the mock JWKS server with issuer "http://testbench:3001/token" and claims "role=admin" and store it as "token"
    And I set header "Authorization" to "Bearer ${CTX:token}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected"
    Then the response status code should be 403

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  Scenario: scopes and claims (both new params, allOf and anyOf) are enforced together
    Given I generate a unique value from "jwt-auth-scopes-claims" and store it as "apiName"
    And I generate a unique API version from "jwt-auth-scopes-claims" and store it as "apiVersion"
    And I generate a unique API context from "/jwt-auth-scopes-claims" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName}                    |
      | spec.displayName       | ${CTX:apiName}                    |
      | spec.version           | ${CTX:apiVersion}                 |
      | spec.context           | ${CTX:apiContext}/$version        |
      | spec.upstream.main.url | http://testbench:3002              |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"GET","path":"/protected","policies":[{"name":"jwt-auth","version":"v1","params":{"issuers":["mock-jwks"],"scopes":{"allOf":["api:read","api:deploy"],"anyOf":["api:write","api:update"]},"claims":{"allOf":[{"claim":"status","values":["active"]}],"anyOf":[{"claim":"department","values":["platform","engineering"]}]}}}]}] |
    Then the response should be successful

    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected" until status 401
    And I wait until the router can forward "${CTX:apiContext}/${CTX:apiVersion}/protected" to its upstream

    # All satisfied: scope allOf+anyOf and claim allOf+anyOf -> authorized
    When I get a JWT token from the mock JWKS server with issuer "http://testbench:3001/token", scope "api:read api:deploy api:write" and claims "status=active,department=platform" and store it as "token"
    And I set header "Authorization" to "Bearer ${CTX:token}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected"
    Then the response status code should be 200

    # Scope allOf satisfied but anyOf (write/update) absent -> rejected
    When I get a JWT token from the mock JWKS server with issuer "http://testbench:3001/token", scope "api:read api:deploy" and claims "status=active,department=engineering" and store it as "token"
    And I set header "Authorization" to "Bearer ${CTX:token}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected"
    Then the response status code should be 403

    # Scope anyOf satisfied but allOf incomplete (api:deploy missing) -> rejected
    When I get a JWT token from the mock JWKS server with issuer "http://testbench:3001/token", scope "api:read api:write" and claims "status=active,department=platform" and store it as "token"
    And I set header "Authorization" to "Bearer ${CTX:token}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected"
    Then the response status code should be 403

    # Scopes fully satisfied but claim anyOf (department) not in set -> rejected
    When I get a JWT token from the mock JWKS server with issuer "http://testbench:3001/token", scope "api:read api:deploy api:update" and claims "status=active,department=sales" and store it as "token"
    And I set header "Authorization" to "Bearer ${CTX:token}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected"
    Then the response status code should be 403

    # Scopes fully satisfied and claim anyOf ok but claim allOf (status) fails -> rejected
    When I get a JWT token from the mock JWKS server with issuer "http://testbench:3001/token", scope "api:read api:deploy api:write" and claims "status=inactive,department=platform" and store it as "token"
    And I set header "Authorization" to "Bearer ${CTX:token}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected"
    Then the response status code should be 403

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  Scenario: Mixed old and new params across two operations on one API
    Given I generate a unique value from "jwt-auth-mixed-ops" and store it as "apiName"
    And I generate a unique API version from "jwt-auth-mixed-ops" and store it as "apiVersion"
    And I generate a unique API context from "/jwt-auth-mixed-ops" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName}                    |
      | spec.displayName       | ${CTX:apiName}                    |
      | spec.version           | ${CTX:apiVersion}                 |
      | spec.context           | ${CTX:apiContext}/$version        |
      | spec.upstream.main.url | http://testbench:3002              |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"GET","path":"/op1","policies":[{"name":"jwt-auth","version":"v1","params":{"issuers":["mock-jwks"],"scopes":{"allOf":["api:read"],"anyOf":["api:write","api:update"]},"requiredClaims":{"role":"admin"}}}]},{"method":"GET","path":"/op2","policies":[{"name":"jwt-auth","version":"v1","params":{"issuers":["mock-jwks"],"requiredScopes":["api:read"],"claims":{"allOf":[{"claim":"status","values":["active"]}],"anyOf":[{"claim":"department","values":["platform","engineering"]}]}}}]}] |
    Then the response should be successful

    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/op1" until status 401
    And I wait until the router can forward "${CTX:apiContext}/${CTX:apiVersion}/op1" to its upstream
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/op2" until status 401

    # Token A: scope "api:read api:write", role=admin, status=inactive, department=sales.
    # op1: scope allOf(api:read) + anyOf(api:write) + requiredClaims role=admin -> authorized.
    When I get a JWT token from the mock JWKS server with issuer "http://testbench:3001/token", scope "api:read api:write" and claims "role=admin,status=inactive,department=sales" and store it as "token"
    And I set header "Authorization" to "Bearer ${CTX:token}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/op1"
    Then the response status code should be 200

    # Same Token A on op2: old requiredScopes ok, but new claim allOf status=inactive fails -> rejected.
    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/op2"
    Then the response status code should be 403

    # Token B: scope "api:read" (no anyOf scope), role=user, status=active, department=engineering.
    # op2: old requiredScopes ok, new claim allOf(status=active) + anyOf(department) -> authorized.
    When I get a JWT token from the mock JWKS server with issuer "http://testbench:3001/token", scope "api:read" and claims "role=user,status=active,department=engineering" and store it as "token"
    And I set header "Authorization" to "Bearer ${CTX:token}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/op2"
    Then the response status code should be 200

    # Same Token B on op1: scope allOf(api:read) ok but anyOf(write/update) absent -> rejected.
    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/op1"
    Then the response status code should be 403

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  Scenario: New params win over deprecated formats on one operation
    Given I generate a unique value from "jwt-auth-both-formats" and store it as "apiName"
    And I generate a unique API version from "jwt-auth-both-formats" and store it as "apiVersion"
    And I generate a unique API context from "/jwt-auth-both-formats" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName}                    |
      | spec.displayName       | ${CTX:apiName}                    |
      | spec.version           | ${CTX:apiVersion}                 |
      | spec.context           | ${CTX:apiContext}/$version        |
      | spec.upstream.main.url | http://testbench:3002              |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"GET","path":"/protected","policies":[{"name":"jwt-auth","version":"v1","params":{"issuers":["mock-jwks"],"requiredScopes":["api:legacy"],"requiredClaims":{"role":"legacy"},"scopes":{"allOf":["api:read"],"anyOf":["api:write","api:update"]},"claims":{"allOf":[{"claim":"status","values":["active"]}],"anyOf":[{"claim":"department","values":["platform","engineering"]}]}}}]}] |
    Then the response should be successful

    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected" until status 401
    And I wait until the router can forward "${CTX:apiContext}/${CTX:apiVersion}/protected" to its upstream

    # Satisfies the NEW params (scope allOf+anyOf, claim allOf+anyOf); fails the deprecated ones,
    # which are ignored -> authorized.
    When I get a JWT token from the mock JWKS server with issuer "http://testbench:3001/token", scope "api:read api:update" and claims "status=active,department=engineering" and store it as "token"
    And I set header "Authorization" to "Bearer ${CTX:token}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected"
    Then the response status code should be 200

    # Satisfies only the deprecated params (scope api:legacy, role=legacy); fails the new ones,
    # which take precedence -> rejected.
    When I get a JWT token from the mock JWKS server with issuer "http://testbench:3001/token", scope "api:legacy" and claims "role=legacy" and store it as "token"
    And I set header "Authorization" to "Bearer ${CTX:token}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected"
    Then the response status code should be 403

    # New scope allOf ok but anyOf (write/update) absent -> rejected (proves anyOf enforced here too).
    When I get a JWT token from the mock JWKS server with issuer "http://testbench:3001/token", scope "api:read" and claims "status=active,department=platform" and store it as "token"
    And I set header "Authorization" to "Bearer ${CTX:token}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected"
    Then the response status code should be 403

    # New scopes fully satisfied but claim anyOf (department) not in set -> rejected.
    When I get a JWT token from the mock JWKS server with issuer "http://testbench:3001/token", scope "api:read api:write" and claims "status=active,department=sales" and store it as "token"
    And I set header "Authorization" to "Bearer ${CTX:token}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected"
    Then the response status code should be 403

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  # Token verdict cache: a token's signature verdict is shared by every API with the same key
  # manager and issuer configuration, since scope requirements are not part of the cache key.
  # Each API must still enforce its own scope requirement on every request.
  Scenario: The shared verdict cache still enforces each API's own scope requirement
    Given I generate a unique value from "jwt-auth-cache-noscope" and store it as "apiNameA"
    And I generate a unique API version from "jwt-auth-cache-noscope" and store it as "apiVersionA"
    And I generate a unique API context from "/jwt-auth-cache-noscope" and store it as "apiContextA"
    And I generate a unique value from "jwt-auth-cache-scope" and store it as "apiNameB"
    And I generate a unique API version from "jwt-auth-cache-scope" and store it as "apiVersionB"
    And I generate a unique API context from "/jwt-auth-cache-scope" and store it as "apiContextB"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiNameA}                   |
      | spec.displayName       | ${CTX:apiNameA}                   |
      | spec.version           | ${CTX:apiVersionA}                |
      | spec.context           | ${CTX:apiContextA}/$version       |
      | spec.upstream.main.url | http://testbench:3002              |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"GET","path":"/protected","policies":[{"name":"jwt-auth","version":"v1","params":{"issuers":["mock-jwks"]}}]}] |
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContextA}/${CTX:apiVersionA}/protected" until status 401

    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiNameB}                   |
      | spec.displayName       | ${CTX:apiNameB}                   |
      | spec.version           | ${CTX:apiVersionB}                |
      | spec.context           | ${CTX:apiContextB}/$version       |
      | spec.upstream.main.url | http://testbench:3002              |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"GET","path":"/protected","policies":[{"name":"jwt-auth","version":"v1","params":{"issuers":["mock-jwks"],"scopes":{"allOf":["api:admin"]}}}]}] |
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContextB}/${CTX:apiVersionB}/protected" until status 401
    And I wait until the router can forward "${CTX:apiContextA}/${CTX:apiVersionA}/protected" to its upstream

    # The first API has no scope requirement, so it accepts the token and caches the verdict.
    When I get a JWT token from the mock JWKS server with issuer "http://testbench:3001/token" and scope "api:read" and store it as "token"
    And I set header "Authorization" to "Bearer ${CTX:token}"
    And I send a "GET" request to "${CTX:apiContextA}/${CTX:apiVersionA}/protected"
    Then the response status code should be 200

    # The second API reuses the cached verdict but must still reject a token without "api:admin".
    When I send a "GET" request to "${CTX:apiContextB}/${CTX:apiVersionB}/protected"
    Then the response status code should be 403
    And the response body should contain "Authentication failed"

    # The second API's rejection must not affect the first API.
    When I send a "GET" request to "${CTX:apiContextA}/${CTX:apiVersionA}/protected"
    Then the response status code should be 200

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiNameA}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContextA}/${CTX:apiVersionA}/health" until status 404
    When I delete the API "${CTX:apiNameB}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContextB}/${CTX:apiVersionB}/health" until status 404

  Scenario: Updating an API's scope requirement applies to a token it already accepted
    Given I generate a unique value from "jwt-auth-update-scope" and store it as "apiName"
    And I generate a unique API version from "jwt-auth-update-scope" and store it as "apiVersion"
    And I generate a unique API context from "/jwt-auth-update-scope" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName}                    |
      | spec.displayName       | ${CTX:apiName}                    |
      | spec.version           | ${CTX:apiVersion}                 |
      | spec.context           | ${CTX:apiContext}/$version        |
      | spec.upstream.main.url | http://testbench:3002              |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"GET","path":"/protected","policies":[{"name":"jwt-auth","version":"v1","params":{"issuers":["mock-jwks"]}}]}] |
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected" until status 401
    And I wait until the router can forward "${CTX:apiContext}/${CTX:apiVersion}/protected" to its upstream

    # No scope requirement yet: the token is accepted and its verdict cached.
    When I get a JWT token from the mock JWKS server with issuer "http://testbench:3001/token" and scope "api:read" and store it as "token"
    And I set header "Authorization" to "Bearer ${CTX:token}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected"
    Then the response status code should be 200

    # Require a scope the token does not carry. The verdict cached before the update must not keep
    # authorizing the same token.
    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I update API "${CTX:apiName}" from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName}                    |
      | spec.displayName       | ${CTX:apiName}                    |
      | spec.version           | ${CTX:apiVersion}                 |
      | spec.context           | ${CTX:apiContext}/$version        |
      | spec.upstream.main.url | http://testbench:3002              |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"GET","path":"/protected","policies":[{"name":"jwt-auth","version":"v1","params":{"issuers":["mock-jwks"],"scopes":{"allOf":["api:admin"]}}}]}] |
    Then the response should be successful
    When I set header "Authorization" to "Bearer ${CTX:token}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected" until status 403
    Then the response body should contain "Authentication failed"

    # Require the scope the token carries. The same token is accepted again.
    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I update API "${CTX:apiName}" from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName}                    |
      | spec.displayName       | ${CTX:apiName}                    |
      | spec.version           | ${CTX:apiVersion}                 |
      | spec.context           | ${CTX:apiContext}/$version        |
      | spec.upstream.main.url | http://testbench:3002              |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"GET","path":"/protected","policies":[{"name":"jwt-auth","version":"v1","params":{"issuers":["mock-jwks"],"scopes":{"allOf":["api:read"]}}}]}] |
    Then the response should be successful
    When I set header "Authorization" to "Bearer ${CTX:token}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected" until status 200

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  # JA24: Without scopes and claims, the deprecated requiredScopes and requiredClaims are still
  # enforced, and the gateway logs that each is deprecated when it loads the route.
  Scenario: Deprecated requiredScopes and requiredClaims alone are enforced and logged as deprecated
    Given I generate a unique value from "jwt-auth-deprecated-alone" and store it as "apiName"
    And I generate a unique API version from "jwt-auth-deprecated-alone" and store it as "apiVersion"
    And I generate a unique API context from "/jwt-auth-deprecated-alone" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName}                    |
      | spec.displayName       | ${CTX:apiName}                    |
      | spec.version           | ${CTX:apiVersion}                 |
      | spec.context           | ${CTX:apiContext}/$version        |
      | spec.upstream.main.url | http://testbench:3002              |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"GET","path":"/protected","policies":[{"name":"jwt-auth","version":"v1","params":{"issuers":["mock-jwks"],"requiredScopes":["api:read"],"requiredClaims":{"role":"admin"}}}]}] |
    Then the response should be successful
    And the "gateway-runtime" log since the latest request should contain "'requiredScopes' is deprecated; migrate to 'scopes'"
    And the "gateway-runtime" log since the latest request should contain "'requiredClaims' is deprecated; migrate to 'claims'"

    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected" until status 401
    And I wait until the router can forward "${CTX:apiContext}/${CTX:apiVersion}/protected" to its upstream

    # The token has the scope and the claim -> authorized.
    When I get a JWT token from the mock JWKS server with issuer "http://testbench:3001/token", scope "api:read" and claims "role=admin" and store it as "token"
    And I set header "Authorization" to "Bearer ${CTX:token}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected"
    Then the response status code should be 200

    # The scope is there but the claim does not match -> rejected.
    When I get a JWT token from the mock JWKS server with issuer "http://testbench:3001/token", scope "api:read" and claims "role=user" and store it as "token"
    And I set header "Authorization" to "Bearer ${CTX:token}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected"
    Then the response status code should be 403

    # The claim matches but the scope is missing -> rejected.
    When I get a JWT token from the mock JWKS server with issuer "http://testbench:3001/token", scope "api:write" and claims "role=admin" and store it as "token"
    And I set header "Authorization" to "Bearer ${CTX:token}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected"
    Then the response status code should be 403

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  # JA26: scopes.anyOf alone is satisfied by any one of the listed scopes.
  Scenario: scopes anyOf is satisfied by one listed scope
    Given I generate a unique value from "jwt-auth-scopes-anyof" and store it as "apiName"
    And I generate a unique API version from "jwt-auth-scopes-anyof" and store it as "apiVersion"
    And I generate a unique API context from "/jwt-auth-scopes-anyof" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName}                    |
      | spec.displayName       | ${CTX:apiName}                    |
      | spec.version           | ${CTX:apiVersion}                 |
      | spec.context           | ${CTX:apiContext}/$version        |
      | spec.upstream.main.url | http://testbench:3002              |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"GET","path":"/protected","policies":[{"name":"jwt-auth","version":"v1","params":{"issuers":["mock-jwks"],"scopes":{"anyOf":["api:write","api:admin"]}}}]}] |
    Then the response should be successful

    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected" until status 401
    And I wait until the router can forward "${CTX:apiContext}/${CTX:apiVersion}/protected" to its upstream

    When I get a JWT token from the mock JWKS server with issuer "http://testbench:3001/token" and scope "api:read api:write" and store it as "token"
    And I set header "Authorization" to "Bearer ${CTX:token}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected"
    Then the response status code should be 200

    When I get a JWT token from the mock JWKS server with issuer "http://testbench:3001/token" and scope "api:read" and store it as "token"
    And I set header "Authorization" to "Bearer ${CTX:token}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected"
    Then the response status code should be 403

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404

  # JA29: The mock-jwks-permissions key manager reads scopes from the "permissions" claim and
  # splits it on commas. The value is stored first because the claims step itself splits on commas.
  Scenario: Scopes are read from a key manager's custom scope claim and separator
    Given I generate a unique value from "jwt-auth-scope-claim" and store it as "apiName"
    And I generate a unique API version from "jwt-auth-scope-claim" and store it as "apiVersion"
    And I generate a unique API context from "/jwt-auth-scope-claim" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName}                    |
      | spec.displayName       | ${CTX:apiName}                    |
      | spec.version           | ${CTX:apiVersion}                 |
      | spec.context           | ${CTX:apiContext}/$version        |
      | spec.upstream.main.url | http://testbench:3002              |
      | spec.operations        | [{"method":"GET","path":"/health"},{"method":"GET","path":"/protected","policies":[{"name":"jwt-auth","version":"v1","params":{"issuers":["mock-jwks-permissions"],"scopes":{"allOf":["api:read","api:write"]}}}]}] |
    Then the response should be successful

    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected" until status 401
    And I wait until the router can forward "${CTX:apiContext}/${CTX:apiVersion}/protected" to its upstream

    When I store the value "api:read,api:write" as "permissions"
    And I get a JWT token from the mock JWKS server with issuer "http://testbench:3001/token" and claims "permissions=${CTX:permissions}" and store it as "token"
    And I set header "Authorization" to "Bearer ${CTX:token}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected"
    Then the response status code should be 200

    # The same scopes in the standard scope claim are not read for this key manager.
    When I get a JWT token from the mock JWKS server with issuer "http://testbench:3001/token" and scope "api:read api:write" and store it as "token"
    And I set header "Authorization" to "Bearer ${CTX:token}"
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/protected"
    Then the response status code should be 403

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/health" until status 404
