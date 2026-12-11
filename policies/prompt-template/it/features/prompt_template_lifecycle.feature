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

@prompt-template
Feature: Prompt template lifecycle and load
  As an API developer
  I want to add, change and remove prompt templates on a running API, and serve many clients at once
  So that I can adjust templates without redeploying the API and every client gets its own prompt

  # The backend is the testbench echo service (http://testbench:3002), which replies with the
  # request it received: "data" holds the body exactly as text, and "json" holds it parsed.
  #
  # An update replaces the whole API, so every update lists all of its values. The gateway applies
  # an update a little after accepting it, and the status is 200 before and after, so each change
  # is followed by a poll for something only the new configuration can produce.

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"

  # PT57: The API is deployed without the policy, then updated four times: add the policy with one
  # template, change that template's text, add a second template, and remove the policy. After
  # each change the backend must receive exactly what the new configuration produces. Before the
  # policy is added, and again after it is removed, the reference must reach the backend as it was
  # sent.
  Scenario: Add a template policy, change and add templates, and remove it on a live API
    Given I generate a unique value from "pt-lifecycle" and store it as "apiName"
    And I generate a unique API version from "pt-lifecycle" and store it as "apiVersion"
    And I generate a unique API context from "/pt-lifecycle" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}              |
      | name                   | ${CTX:apiName}                         |
      | spec.displayName       | ${CTX:apiName}                         |
      | spec.version           | ${CTX:apiVersion}                      |
      | spec.context           | ${CTX:apiContext}/$version             |
      | spec.upstream.main.url | http://testbench:3002                  |
      | spec.operations        | [{"method":"POST","path":"/complete"}] |
    Then the resource creation response should indicate successful deployment

    # No policy yet: the reference reaches the backend as it was sent.
    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/complete" until status 200 with body:
      """
      {"prompt":"template://greet?name=Ann"}
      """
    Then the JSON response field "data" should be:
      """
      {"prompt":"template://greet?name=Ann"}
      """

    # Add the policy with one template.
    When I update API "${CTX:apiName}" from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}                                                                                                                                            |
      | name                   | ${CTX:apiName}                                                                                                                                                       |
      | spec.displayName       | ${CTX:apiName}                                                                                                                                                       |
      | spec.version           | ${CTX:apiVersion}                                                                                                                                                    |
      | spec.context           | ${CTX:apiContext}/$version                                                                                                                                           |
      | spec.upstream.main.url | http://testbench:3002                                                                                                                                                |
      | spec.operations        | [{"method":"POST","path":"/complete","policies":[{"name":"prompt-template","version":"v1","params":{"templates":[{"name":"greet","template":"Hello [[name]]."}]}}]}] |
    Then the API update response should indicate successful deployment
    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/complete" until the response body contains "Hello Ann." with body:
      """
      {"prompt":"template://greet?name=Ann"}
      """
    Then the JSON response field "data" should be:
      """
      {"prompt":"Hello Ann."}
      """

    # Change the template's text.
    When I update API "${CTX:apiName}" from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}                                                                                                                                         |
      | name                   | ${CTX:apiName}                                                                                                                                                    |
      | spec.displayName       | ${CTX:apiName}                                                                                                                                                    |
      | spec.version           | ${CTX:apiVersion}                                                                                                                                                 |
      | spec.context           | ${CTX:apiContext}/$version                                                                                                                                        |
      | spec.upstream.main.url | http://testbench:3002                                                                                                                                             |
      | spec.operations        | [{"method":"POST","path":"/complete","policies":[{"name":"prompt-template","version":"v1","params":{"templates":[{"name":"greet","template":"Hi [[name]]!"}]}}]}] |
    Then the API update response should indicate successful deployment
    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/complete" until the response body contains "Hi Ann!" with body:
      """
      {"prompt":"template://greet?name=Ann"}
      """
    Then the JSON response field "data" should be:
      """
      {"prompt":"Hi Ann!"}
      """

    # Add a second template. Until the update applies, a reference to it is an unknown template
    # and fails; afterwards it is resolved, and the first template keeps its changed text.
    When I update API "${CTX:apiName}" from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}                                                                                                                                                                                       |
      | name                   | ${CTX:apiName}                                                                                                                                                                                                  |
      | spec.displayName       | ${CTX:apiName}                                                                                                                                                                                                  |
      | spec.version           | ${CTX:apiVersion}                                                                                                                                                                                               |
      | spec.context           | ${CTX:apiContext}/$version                                                                                                                                                                                      |
      | spec.upstream.main.url | http://testbench:3002                                                                                                                                                                                           |
      | spec.operations        | [{"method":"POST","path":"/complete","policies":[{"name":"prompt-template","version":"v1","params":{"templates":[{"name":"greet","template":"Hi [[name]]!"},{"name":"bye","template":"Goodbye [[name]]."}]}}]}] |
    Then the API update response should indicate successful deployment
    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/complete" until the response body contains "Goodbye Ann." with body:
      """
      {"prompt":"template://bye?name=Ann"}
      """
    Then the JSON response field "data" should be:
      """
      {"prompt":"Goodbye Ann."}
      """
    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/complete" with body:
      """
      {"prompt":"template://greet?name=Ann"}
      """
    Then the response status code should be 200
    And the JSON response field "data" should be:
      """
      {"prompt":"Hi Ann!"}
      """

    # Remove the policy. Wait for the raw reference, which only an unprocessed body holds.
    When I update API "${CTX:apiName}" from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}              |
      | name                   | ${CTX:apiName}                         |
      | spec.displayName       | ${CTX:apiName}                         |
      | spec.version           | ${CTX:apiVersion}                      |
      | spec.context           | ${CTX:apiContext}/$version             |
      | spec.upstream.main.url | http://testbench:3002                  |
      | spec.operations        | [{"method":"POST","path":"/complete"}] |
    Then the API update response should indicate successful deployment
    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/complete" until the response body contains "template://greet?name=Ann" with body:
      """
      {"prompt":"template://greet?name=Ann"}
      """
    Then the JSON response field "data" should be:
      """
      {"prompt":"template://greet?name=Ann"}
      """

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/complete" until status 404

  # PT54: 50 requests are sent concurrently, alternating between two templates, each with its own
  # value ("User<i>" or the number <i>). Each reply must show its own reference resolved with its
  # own value. The expected text ends with the period, so request 1's text cannot match request
  # 11's reply, and an unresolved reference matches neither. It starts with "prompt":", which only
  # the parsed "json" field holds, because the echo service writes it as compact JSON.
  Scenario: Resolve each of many concurrent requests with its own template and values
    Given I generate a unique value from "pt-concurrent" and store it as "apiName"
    And I generate a unique API version from "pt-concurrent" and store it as "apiVersion"
    And I generate a unique API context from "/pt-concurrent" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}                                                                                                                                                                                          |
      | name                   | ${CTX:apiName}                                                                                                                                                                                                     |
      | spec.displayName       | ${CTX:apiName}                                                                                                                                                                                                     |
      | spec.version           | ${CTX:apiVersion}                                                                                                                                                                                                  |
      | spec.context           | ${CTX:apiContext}/$version                                                                                                                                                                                         |
      | spec.upstream.main.url | http://testbench:3002                                                                                                                                                                                              |
      | spec.operations        | [{"method":"POST","path":"/complete","policies":[{"name":"prompt-template","version":"v1","params":{"templates":[{"name":"greet","template":"Hello [[name]]."},{"name":"count","template":"Count to [[n]]."}]}}]}] |
    Then the resource creation response should indicate successful deployment
    # Wait until the policy chain on /complete is ready; until then the gateway answers 500.
    And I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/complete" until the response body contains "Hello User0." with body:
      """
      {"prompt":"template://greet?name=User0"}
      """

    When I send 50 concurrent "POST" requests to "${CTX:apiContext}/${CTX:apiVersion}/complete" cycling through:
      | body                                       | status | contains                  |
      | {"prompt":"template://greet?name=User{i}"} | 200    | "prompt":"Hello User{i}." |
      | {"prompt":"template://count?n={i}"}        | 200    | "prompt":"Count to {i}."  |

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/complete" until status 404

  # PT53: One body holds 50 references to the same template, v=1 to v=50, and each must be
  # resolved with its own value.
  # Known issue: https://github.com/wso2/api-platform/issues/4577 (today: a reference that starts
  # with an earlier one is broken by it, so v=10 arrives as "Value 1.0", and v=10 to v=50 all
  # arrive wrong)
  @known-issue
  Scenario: Resolve 50 references in one body, each with its own value
    Given I generate a unique value from "pt-fifty-refs" and store it as "apiName"
    And I generate a unique API version from "pt-fifty-refs" and store it as "apiVersion"
    And I generate a unique API context from "/pt-fifty-refs" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion}                                                                                                                                     |
      | name                   | ${CTX:apiName}                                                                                                                                                |
      | spec.displayName       | ${CTX:apiName}                                                                                                                                                |
      | spec.version           | ${CTX:apiVersion}                                                                                                                                             |
      | spec.context           | ${CTX:apiContext}/$version                                                                                                                                    |
      | spec.upstream.main.url | http://testbench:3002                                                                                                                                         |
      | spec.operations        | [{"method":"POST","path":"/complete","policies":[{"name":"prompt-template","version":"v1","params":{"templates":[{"name":"n","template":"Value [[v]]."}]}}]}] |
    Then the resource creation response should indicate successful deployment

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/complete" until status 200 with body:
      """
      {"prompt":"template://n?v=1 template://n?v=2 template://n?v=3 template://n?v=4 template://n?v=5 template://n?v=6 template://n?v=7 template://n?v=8 template://n?v=9 template://n?v=10 template://n?v=11 template://n?v=12 template://n?v=13 template://n?v=14 template://n?v=15 template://n?v=16 template://n?v=17 template://n?v=18 template://n?v=19 template://n?v=20 template://n?v=21 template://n?v=22 template://n?v=23 template://n?v=24 template://n?v=25 template://n?v=26 template://n?v=27 template://n?v=28 template://n?v=29 template://n?v=30 template://n?v=31 template://n?v=32 template://n?v=33 template://n?v=34 template://n?v=35 template://n?v=36 template://n?v=37 template://n?v=38 template://n?v=39 template://n?v=40 template://n?v=41 template://n?v=42 template://n?v=43 template://n?v=44 template://n?v=45 template://n?v=46 template://n?v=47 template://n?v=48 template://n?v=49 template://n?v=50"}
      """
    Then the JSON response field "data" should be:
      """
      {"prompt":"Value 1. Value 2. Value 3. Value 4. Value 5. Value 6. Value 7. Value 8. Value 9. Value 10. Value 11. Value 12. Value 13. Value 14. Value 15. Value 16. Value 17. Value 18. Value 19. Value 20. Value 21. Value 22. Value 23. Value 24. Value 25. Value 26. Value 27. Value 28. Value 29. Value 30. Value 31. Value 32. Value 33. Value 34. Value 35. Value 36. Value 37. Value 38. Value 39. Value 40. Value 41. Value 42. Value 43. Value 44. Value 45. Value 46. Value 47. Value 48. Value 49. Value 50."}
      """

    When I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/complete" until status 404
