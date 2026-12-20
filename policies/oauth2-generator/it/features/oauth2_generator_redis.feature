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
Feature: OAuth2 generator shared token cache in Redis
  As an API developer running several gateway replicas
  I want policies with the same token settings to share one token through Redis
  So that the token endpoint is called once for all of them, not once per policy

  # With cacheStrategy "redis", the policy keeps its token in Redis as well as in its own memory.
  # The Redis entry's key is derived from the settings that shape a token request (grant type,
  # token endpoint, client ID and secret, client authentication method, user name and password,
  # tokenRequestParams and tokenRequestHeaders), so two policies with the same settings share
  # one entry. Each operation has its own policy and its own memory, so a second operation with
  # the same settings can only get the first one's token from Redis, as a second gateway
  # replica would. In this block's gateway a Redis failure fails the request (failure_mode
  # "closed"), so a request that gets a token shows Redis answered.
  #
  # The token endpoint is the testbench oauth2 service. It lists every token request it answered
  # in /debug/stats, and numbers the tokens it issues: mock-token-1-issued-<time>, then
  # mock-token-2-..., so the number in the token the backend at port 3000 echoes back tells
  # which fetch it came from. The Background clears the list and restarts the numbering. The
  # tokens live an hour (ttl=3600), so only a missing or dropped entry makes the policy fetch
  # again. Redis keeps its entries between scenarios, so each scenario adds its own value to the
  # token endpoint's query (og=...); the URL is part of the key and the token endpoint ignores
  # the value, so each scenario gets entries of its own.
  #
  # Each API also has an /open operation without the policy; a scenario polls /open until it
  # answers 200, so the wait makes no token request. A failed write to Redis is only logged, so
  # where a scenario expects /second to fetch a new token, /third shows that the entry was in
  # Redis.

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"
    And I resolve the "oauth2" service URL at "/oauth2/token" and store it as "oauthTokenEndpoint"
    And I send a "POST" request to the "oauth2" service at "/debug/reset" with body:
      """
      {}
      """

  # OG41, OG42, OG43: /first and /second have the same settings. /first fetches token 1 and
  # keeps it: a second call carries token 1 again without a token request. With Redis, /second's
  # first call finds token 1 there and makes no token request. With the memory cache, /second
  # has nothing to read and fetches token 2: the memory cache is not shared.
  Scenario Outline: Share a token between policies with the same settings only through Redis (<case>)
    Given I generate a unique resource name from "og-redis-<key>" and store it as "apiName"
    And I generate a unique API version from "og-redis-<key>" and store it as "apiVersion"
    And I generate a unique API context from "/og-redis-<key>" and store it as "apiContext"
    And I generate a unique value from "og-redis-<key>" and store it as "entryTag"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000      |
      | spec.operations        | [{"method":"GET","path":"/open"},{"method":"GET","path":"/first","policies":[{"name":"oauth2-generator","version":"v0","params":{"tokenEndpoint":"${CTX:oauthTokenEndpoint}?ttl=3600&og=${CTX:entryTag}","clientId":"test-client","clientSecret":"test-secret","cacheStrategy":"<strategy>"}}]},{"method":"GET","path":"/second","policies":[{"name":"oauth2-generator","version":"v0","params":{"tokenEndpoint":"${CTX:oauthTokenEndpoint}?ttl=3600&og=${CTX:entryTag}","clientId":"test-client","clientSecret":"test-secret","cacheStrategy":"<strategy>"}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/open" until status 200

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/first"
    Then the response status code should be 200
    And the response should contain echoed header "Authorization" containing "Bearer mock-token-1-issued-"
    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/first"
    Then the response status code should be 200
    And the response should contain echoed header "Authorization" containing "Bearer mock-token-1-issued-"
    When I send a "GET" request to the "oauth2" service at "/debug/stats"
    Then the JSON response field "tokenRequestCount" should be 1

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/second"
    Then the response status code should be 200
    And the response should contain echoed header "Authorization" containing "Bearer mock-token-<second>-issued-"
    When I send a "GET" request to the "oauth2" service at "/debug/stats"
    Then the JSON response field "tokenRequestCount" should be <second>

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/open" until status 404

    Examples:
      | case                      | key    | strategy | second |
      | Redis                     | shared | redis    | 1      |
      | memory, the default cache | memory | memory   | 2      |

  # OG44: the token endpoint leaves out expires_in (omitExpiresIn=true), so the policy gives the
  # token the life set by defaultTokenTTL before it saves it to Redis. /first and /second have
  # the same settings, and /second can only get /first's token from Redis. With 1h, /second
  # reuses token 1: the entry was saved and is still valid. With 1m, shorter than the 5-minute
  # expiry buffer, /second must not trust the entry and fetches token 2: the entry carries the
  # 1-minute life. An entry saved with no expiry would count as never expiring, and /second
  # would take token 1 in both examples. Only the 1h example can show that the entry reached
  # Redis, because no operation trusts a 1-minute entry.
  Scenario Outline: Save a token without expires_in to Redis with the life set by defaultTokenTTL (<case>)
    Given I generate a unique resource name from "og-redis-ttl-<key>" and store it as "apiName"
    And I generate a unique API version from "og-redis-ttl-<key>" and store it as "apiVersion"
    And I generate a unique API context from "/og-redis-ttl-<key>" and store it as "apiContext"
    And I generate a unique value from "og-redis-ttl-<key>" and store it as "entryTag"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000      |
      | spec.operations        | [{"method":"GET","path":"/open"},{"method":"GET","path":"/first","policies":[{"name":"oauth2-generator","version":"v0","params":{"tokenEndpoint":"${CTX:oauthTokenEndpoint}?omitExpiresIn=true&og=${CTX:entryTag}","clientId":"test-client","clientSecret":"test-secret","cacheStrategy":"redis","defaultTokenTTL":"<ttl>"}}]},{"method":"GET","path":"/second","policies":[{"name":"oauth2-generator","version":"v0","params":{"tokenEndpoint":"${CTX:oauthTokenEndpoint}?omitExpiresIn=true&og=${CTX:entryTag}","clientId":"test-client","clientSecret":"test-secret","cacheStrategy":"redis","defaultTokenTTL":"<ttl>"}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/open" until status 200

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/first"
    Then the response status code should be 200
    And the response should contain echoed header "Authorization" containing "Bearer mock-token-1-issued-"

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/second"
    Then the response status code should be 200
    And the response should contain echoed header "Authorization" containing "Bearer mock-token-<second>-issued-"
    When I send a "GET" request to the "oauth2" service at "/debug/stats"
    Then the JSON response field "tokenRequestCount" should be <second>

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/open" until status 404

    Examples:
      | case                         | key   | ttl | second |
      | life longer than the buffer  | long  | 1h  | 1      |
      | life shorter than the buffer | short | 1m  | 2      |

  # OG47, OG48: /first and /third have the base settings; /second differs from them by <change>
  # or, in the last row, by ttl=3601 in the token endpoint's query. Settings that make the same
  # token request share one Redis entry: an empty tokenRequestParams or tokenRequestHeaders asks
  # for the same token as none, so /second gets token 1 from Redis. Any change to the token
  # request needs its own entry, so /second fetches token 2. /third is called last and gets
  # token 1 from Redis with no new token request: /first's entry was stored, and /second did not
  # replace it.
  Scenario Outline: Share a Redis entry only when the token request is the same (<case>)
    Given I generate a unique resource name from "og-redis-key-<key>" and store it as "apiName"
    And I generate a unique API version from "og-redis-key-<key>" and store it as "apiVersion"
    And I generate a unique API context from "/og-redis-key-<key>" and store it as "apiContext"
    And I generate a unique value from "og-redis-key-<key>" and store it as "entryTag"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000      |
      | spec.operations        | [{"method":"GET","path":"/open"},{"method":"GET","path":"/first","policies":[{"name":"oauth2-generator","version":"v0","params":{"tokenEndpoint":"${CTX:oauthTokenEndpoint}?ttl=3600&og=${CTX:entryTag}","clientId":"test-client","clientSecret":"test-secret","cacheStrategy":"redis"}}]},{"method":"GET","path":"/second","policies":[{"name":"oauth2-generator","version":"v0","params":{"tokenEndpoint":"${CTX:oauthTokenEndpoint}?ttl=<ttl>&og=${CTX:entryTag}","clientId":"test-client","clientSecret":"test-secret","cacheStrategy":"redis"<change>}}]},{"method":"GET","path":"/third","policies":[{"name":"oauth2-generator","version":"v0","params":{"tokenEndpoint":"${CTX:oauthTokenEndpoint}?ttl=3600&og=${CTX:entryTag}","clientId":"test-client","clientSecret":"test-secret","cacheStrategy":"redis"}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/open" until status 200

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/first"
    Then the response status code should be 200
    And the response should contain echoed header "Authorization" containing "Bearer mock-token-1-issued-"

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/second"
    Then the response status code should be 200
    And the response should contain echoed header "Authorization" containing "Bearer mock-token-<second>-issued-"

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/third"
    Then the response status code should be 200
    And the response should contain echoed header "Authorization" containing "Bearer mock-token-1-issued-"
    When I send a "GET" request to the "oauth2" service at "/debug/stats"
    Then the JSON response field "tokenRequestCount" should be <second>

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/open" until status 404

    Examples: shared
      | case                      | key           | ttl  | change                    | second |
      | empty tokenRequestParams  | empty-params  | 3600 | ,"tokenRequestParams":{}  | 1      |
      | empty tokenRequestHeaders | empty-headers | 3600 | ,"tokenRequestHeaders":{} | 1      |

    Examples: separate
      | case                       | key         | ttl  | change                                     | second |
      | a scope                    | scope       | 3600 | ,"tokenRequestParams":{"scope":"og-read"}  | 2      |
      | a token request header     | header      | 3600 | ,"tokenRequestHeaders":{"X-Og-Tenant":"a"} | 2      |
      | client_secret_post         | auth-method | 3600 | ,"clientAuthMethod":"client_secret_post"   | 2      |
      | the token endpoint's query | endpoint    | 3601 |                                            | 2      |

  # OG61: The three operations have the same settings, with 403 added to tokenPurgeStatusCodes.
  # /first fetches token 1; /third then gets token 1 from Redis with no new token request, which
  # shows the entry is there. The backend answers /first's next request with 403
  # (?statusCode=403), carrying token 1, so the policy drops the token from its memory and from
  # Redis. /second has made no request yet; with the entry still in Redis it would get token 1,
  # as /third did. It fetches token 2 instead.
  Scenario: Drop the Redis entry when the backend answers an added purge status
    Given I generate a unique resource name from "og-redis-purge" and store it as "apiName"
    And I generate a unique API version from "og-redis-purge" and store it as "apiVersion"
    And I generate a unique API context from "/og-redis-purge" and store it as "apiContext"
    And I generate a unique value from "og-redis-purge" and store it as "entryTag"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}  |
      | name                   | ${CTX:apiName}             |
      | spec.displayName       | ${CTX:apiName}             |
      | spec.version           | ${CTX:apiVersion}          |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | http://testbench:3000      |
      | spec.operations        | [{"method":"GET","path":"/open"},{"method":"GET","path":"/first","policies":[{"name":"oauth2-generator","version":"v0","params":{"tokenEndpoint":"${CTX:oauthTokenEndpoint}?ttl=3600&og=${CTX:entryTag}","clientId":"test-client","clientSecret":"test-secret","cacheStrategy":"redis","tokenPurgeStatusCodes":[401,403]}}]},{"method":"GET","path":"/second","policies":[{"name":"oauth2-generator","version":"v0","params":{"tokenEndpoint":"${CTX:oauthTokenEndpoint}?ttl=3600&og=${CTX:entryTag}","clientId":"test-client","clientSecret":"test-secret","cacheStrategy":"redis","tokenPurgeStatusCodes":[401,403]}}]},{"method":"GET","path":"/third","policies":[{"name":"oauth2-generator","version":"v0","params":{"tokenEndpoint":"${CTX:oauthTokenEndpoint}?ttl=3600&og=${CTX:entryTag}","clientId":"test-client","clientSecret":"test-secret","cacheStrategy":"redis","tokenPurgeStatusCodes":[401,403]}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/open" until status 200

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/first"
    Then the response status code should be 200
    And the response should contain echoed header "Authorization" containing "Bearer mock-token-1-issued-"
    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/third"
    Then the response status code should be 200
    And the response should contain echoed header "Authorization" containing "Bearer mock-token-1-issued-"
    When I send a "GET" request to the "oauth2" service at "/debug/stats"
    Then the JSON response field "tokenRequestCount" should be 1

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/first?statusCode=403"
    Then the response status code should be 403
    And the response should contain echoed header "Authorization" containing "Bearer mock-token-1-issued-"

    When I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/second"
    Then the response status code should be 200
    And the response should contain echoed header "Authorization" containing "Bearer mock-token-2-issued-"
    When I send a "GET" request to the "oauth2" service at "/debug/stats"
    Then the JSON response field "tokenRequestCount" should be 2

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/open" until status 404
