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

@soap-to-rest
Feature: SOAP to REST policy
  As an API developer
  I want to expose a SOAP operation as a REST resource
  So that REST clients can call a SOAP backend through the gateway

  # Each API's upstream is the capture service, and backendPath is "/<apiName>", so the capture
  # service records every SOAP request under /<apiName> and a scenario scripts the SOAP response
  # the backend answers there. A lookup answers 204 when nothing reached the backend.

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"
    And I resolve the "capture" service URL at "" and store it as "captureUpstream"

  Scenario: A JSON POST becomes a SOAP 1.1 request and the SOAP response becomes JSON
    Given I generate a unique value from "s2r-soap11" and store it as "apiName"
    And I generate a unique API version from "s2r-soap11" and store it as "apiVersion"
    And I generate a unique API context from "/s2r-soap11" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | ${CTX:captureUpstream} |
      | spec.operations        | [{"method":"GET","path":"/ready"},{"method":"POST","path":"/verify","policies":[{"name":"soap-to-rest","version":"v1","params":{"backendPath":"/${CTX:apiName}","soapAction":"http://ws.cdyne.com/PhoneVerify/query/CheckPhoneNumber","operation":{"name":"CheckPhoneNumber","namespace":"http://ws.cdyne.com/PhoneVerify/query"}}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/ready" until status 200

    When I send a "PUT" request to the "capture" service at "/test/responses?path=/${CTX:apiName}" with body:
      """
      {"status":200,"contentType":"text/xml; charset=utf-8","body":"<soap:Envelope xmlns:soap=\"http://schemas.xmlsoap.org/soap/envelope/\"><soap:Body><CheckPhoneNumberResponse xmlns=\"http://ws.cdyne.com/PhoneVerify/query\"><CheckPhoneNumberResult><Valid>true</Valid><OriginalNumber>0123456789</OriginalNumber><Company>ACME</Company></CheckPhoneNumberResult></CheckPhoneNumberResponse></soap:Body></soap:Envelope>"}
      """
    Then the response status code should be 200

    When I set header "Content-Type" to "application/json"
    And I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/verify" with body:
      """
      {"PhoneNumber":"0123456789","LicenseKey":"0"}
      """
    Then the response status code should be 200
    And the response header "Content-Type" should be "application/json"
    And the response body should be:
      """
      {"CheckPhoneNumberResult":{"Valid":"true","OriginalNumber":"0123456789","Company":"ACME"}}
      """

    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:apiName}" until status 200
    Then the JSON response field "method" should be "POST"
    And the JSON response field "path" should be "/${CTX:apiName}"
    And the JSON response field "headers.Content-Type" should contain "text/xml"
    And the JSON response field "headers.Soapaction" should contain "http://ws.cdyne.com/PhoneVerify/query/CheckPhoneNumber"
    And the JSON response field "body" should be:
      """
      <?xml version="1.0" encoding="UTF-8"?><soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/"><soapenv:Body><tns:CheckPhoneNumber xmlns:tns="http://ws.cdyne.com/PhoneVerify/query"><tns:PhoneNumber>0123456789</tns:PhoneNumber><tns:LicenseKey>0</tns:LicenseKey></tns:CheckPhoneNumber></soapenv:Body></soapenv:Envelope>
      """

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/ready" until status 404

  # Every value comes from the path and query string; the client sends {} as the body.
  Scenario: Path and query parameters become a SOAP 1.2 request
    Given I generate a unique value from "s2r-soap12-get" and store it as "apiName"
    And I generate a unique API version from "s2r-soap12-get" and store it as "apiVersion"
    And I generate a unique API context from "/s2r-soap12-get" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | ${CTX:captureUpstream} |
      | spec.operations        | [{"method":"GET","path":"/ready"},{"method":"POST","path":"/phones/{number}","policies":[{"name":"soap-to-rest","version":"v1","params":{"backendPath":"/${CTX:apiName}","soapVersion":"1.2","soapAction":"urn:CheckPhoneNumber","operation":{"name":"CheckPhoneNumber","namespace":"urn:phone"},"request":{"parameters":[{"element":"PhoneNumber","from":"path","name":"number","required":true},{"element":"LicenseKey","from":"query","name":"key"}]}}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/ready" until status 200

    When I send a "PUT" request to the "capture" service at "/test/responses?path=/${CTX:apiName}" with body:
      """
      {"status":200,"contentType":"application/soap+xml","body":"<env:Envelope xmlns:env=\"http://www.w3.org/2003/05/soap-envelope\"><env:Body><p:CheckPhoneNumberResponse xmlns:p=\"urn:phone\"><p:Valid>true</p:Valid></p:CheckPhoneNumberResponse></env:Body></env:Envelope>"}
      """
    Then the response status code should be 200

    When I set header "Content-Type" to "application/json"
    And I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/phones/0771234567?key=a%26b" with body:
      """
      {}
      """
    Then the response status code should be 200
    And the response body should be:
      """
      {"Valid":"true"}
      """

    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:apiName}" until status 200
    Then the JSON response field "method" should be "POST"
    And the JSON response field "headers.Content-Type" should contain "application/soap+xml"
    And the JSON response field "headers.Content-Type" should contain "action="
    And the JSON response field "headers.Content-Type" should contain "urn:CheckPhoneNumber"
    And the JSON response field "headers.Soapaction" should not exist
    And the JSON response field "body" should be:
      """
      <?xml version="1.0" encoding="UTF-8"?><soapenv:Envelope xmlns:soapenv="http://www.w3.org/2003/05/soap-envelope"><soapenv:Body><tns:CheckPhoneNumber xmlns:tns="urn:phone"><tns:PhoneNumber>0771234567</tns:PhoneNumber><tns:LicenseKey>a&amp;b</tns:LicenseKey></tns:CheckPhoneNumber></soapenv:Body></soapenv:Envelope>
      """

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/ready" until status 404

  # Template mode: a fixed body and header template, with values XML-escaped where they land.
  Scenario: A template builds the SOAP body and header from the request
    Given I generate a unique value from "s2r-template" and store it as "apiName"
    And I generate a unique API version from "s2r-template" and store it as "apiVersion"
    And I generate a unique API context from "/s2r-template" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | ${CTX:captureUpstream} |
      | spec.operations        | [{"method":"GET","path":"/ready"},{"method":"POST","path":"/quotes/{symbol}","policies":[{"name":"soap-to-rest","version":"v1","params":{"backendPath":"/${CTX:apiName}","soapAction":"urn:getQuote","request":{"mode":"template","template":"<q:GetQuote xmlns:q='urn:quotes'><q:Symbol>[[path.symbol]]</q:Symbol><q:Note>[[body.note]]</q:Note><q:Region>[[query.region]]</q:Region></q:GetQuote>","headerTemplate":"<h:Client xmlns:h='urn:h'>[[body.client.id]]</h:Client>"}}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/ready" until status 200

    When I send a "PUT" request to the "capture" service at "/test/responses?path=/${CTX:apiName}" with body:
      """
      {"status":200,"contentType":"text/xml","body":"<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\"><s:Body><q:GetQuoteResponse xmlns:q=\"urn:quotes\"><q:Price>12.50</q:Price></q:GetQuoteResponse></s:Body></s:Envelope>"}
      """
    Then the response status code should be 200

    When I set header "Content-Type" to "application/json"
    And I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/quotes/WSO2?region=eu" with body:
      """
      {"note":"</q:Note><q:Injected/>","client":{"id":"c-1"}}
      """
    Then the response status code should be 200
    And the response body should be:
      """
      {"Price":"12.50"}
      """

    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:apiName}" until status 200
    Then the JSON response field "headers.Soapaction" should contain "urn:getQuote"
    And the JSON response field "body" should be:
      """
      <?xml version="1.0" encoding="UTF-8"?><soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/"><soapenv:Header><h:Client xmlns:h='urn:h'>c-1</h:Client></soapenv:Header><soapenv:Body><q:GetQuote xmlns:q='urn:quotes'><q:Symbol>WSO2</q:Symbol><q:Note>&lt;/q:Note&gt;&lt;q:Injected/&gt;</q:Note><q:Region>eu</q:Region></q:GetQuote></soapenv:Body></soapenv:Envelope>
      """

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/ready" until status 404

  # A Client fault blames the caller (400); any other fault is the backend's (502). The fault
  # string names an internal host, which must not reach the client unless details are exposed.
  Scenario: SOAP faults become JSON errors with the configured status
    Given I generate a unique value from "s2r-fault" and store it as "apiName"
    And I generate a unique API version from "s2r-fault" and store it as "apiVersion"
    And I generate a unique API context from "/s2r-fault" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | ${CTX:captureUpstream} |
      | spec.operations        | [{"method":"GET","path":"/ready"},{"method":"POST","path":"/verify","policies":[{"name":"soap-to-rest","version":"v1","params":{"backendPath":"/${CTX:apiName}","operation":{"name":"Verify","namespace":"urn:v"}}}]},{"method":"POST","path":"/verify-detailed","policies":[{"name":"soap-to-rest","version":"v1","params":{"backendPath":"/${CTX:apiName}","operation":{"name":"Verify","namespace":"urn:v"},"faults":{"exposeFaultDetails":true,"clientFaultStatus":422}}}]},{"method":"POST","path":"/verify12","policies":[{"name":"soap-to-rest","version":"v1","params":{"backendPath":"/${CTX:apiName}","soapVersion":"1.2","operation":{"name":"Verify","namespace":"urn:v"}}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/ready" until status 200

    When I send a "PUT" request to the "capture" service at "/test/responses?path=/${CTX:apiName}" with body:
      """
      {"status":500,"contentType":"text/xml","body":"<soap:Envelope xmlns:soap=\"http://schemas.xmlsoap.org/soap/envelope/\"><soap:Body><soap:Fault><faultcode>soap:Server</faultcode><faultstring>Database db01.internal unavailable</faultstring></soap:Fault></soap:Body></soap:Envelope>"}
      """
    Then the response status code should be 200
    When I set header "Content-Type" to "application/json"
    And I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/verify" with body:
      """
      {"Id":"1"}
      """
    Then the response status code should be 502
    And the response body should be:
      """
      {"error":"SOAP Fault","message":"The backend service returned a fault."}
      """

    When I send a "PUT" request to the "capture" service at "/test/responses?path=/${CTX:apiName}" with body:
      """
      {"status":500,"contentType":"text/xml","body":"<soap:Envelope xmlns:soap=\"http://schemas.xmlsoap.org/soap/envelope/\"><soap:Body><soap:Fault><faultcode>soap:Client</faultcode><faultstring>Invalid Id</faultstring><detail><e:Error xmlns:e=\"urn:e\"><e:Field>Id</e:Field></e:Error></detail></soap:Fault></soap:Body></soap:Envelope>"}
      """
    Then the response status code should be 200
    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/verify" with body:
      """
      {"Id":"x"}
      """
    Then the response status code should be 400
    And the response body should not contain "Invalid Id"

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/verify-detailed" with body:
      """
      {"Id":"x"}
      """
    Then the response status code should be 422
    And the response body should be:
      """
      {"error":"SOAP Fault","message":"The backend service returned a fault.","faultCode":"soap:Client","faultString":"Invalid Id","detail":{"Error":{"Field":"Id"}}}
      """

    # SOAP 1.2 names the blame Sender and Receiver, in Code/Value.
    When I send a "PUT" request to the "capture" service at "/test/responses?path=/${CTX:apiName}" with body:
      """
      {"status":400,"contentType":"application/soap+xml","body":"<env:Envelope xmlns:env=\"http://www.w3.org/2003/05/soap-envelope\" xmlns:xsi=\"http://www.w3.org/2001/XMLSchema-instance\"><env:Body><env:Fault><env:Code><env:Value>env:Sender</env:Value></env:Code><env:Reason><env:Text xml:lang=\"en\">Rejected by db01.internal</env:Text></env:Reason></env:Fault></env:Body></env:Envelope>"}
      """
    Then the response status code should be 200
    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/verify12" with body:
      """
      {"Id":"x"}
      """
    Then the response status code should be 400
    And the response body should be:
      """
      {"error":"SOAP Fault","message":"The backend service returned a fault."}
      """

    When I send a "PUT" request to the "capture" service at "/test/responses?path=/${CTX:apiName}" with body:
      """
      {"status":500,"contentType":"application/soap+xml","body":"<env:Envelope xmlns:env=\"http://www.w3.org/2003/05/soap-envelope\" xmlns:xsi=\"http://www.w3.org/2001/XMLSchema-instance\"><env:Body><env:Fault><env:Code><env:Value>env:Receiver</env:Value></env:Code><env:Reason><env:Text xml:lang=\"en\">Rejected by db01.internal</env:Text></env:Reason></env:Fault></env:Body></env:Envelope>"}
      """
    Then the response status code should be 200
    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/verify12" with body:
      """
      {"Id":"1"}
      """
    Then the response status code should be 502
    And the response body should be:
      """
      {"error":"SOAP Fault","message":"The backend service returned a fault."}
      """

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/ready" until status 404

  # A request the policy cannot map is rejected before it reaches the backend; the valid request
  # at the end is the positive control that the same operation does reach it.
  Scenario: Requests the policy cannot map are rejected without calling the backend
    Given I generate a unique value from "s2r-reject" and store it as "apiName"
    And I generate a unique API version from "s2r-reject" and store it as "apiVersion"
    And I generate a unique API context from "/s2r-reject" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | ${CTX:captureUpstream} |
      | spec.operations        | [{"method":"GET","path":"/ready"},{"method":"POST","path":"/verify","policies":[{"name":"soap-to-rest","version":"v1","params":{"backendPath":"/${CTX:apiName}","operation":{"name":"Verify","namespace":"urn:v"},"request":{"parameters":[{"element":"Key","from":"query","name":"key","required":true}]}}}]},{"method":"GET","path":"/verify","policies":[{"name":"soap-to-rest","version":"v1","params":{"backendPath":"/${CTX:apiName}","operation":{"name":"Verify","namespace":"urn:v"}}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/ready" until status 200

    When I set header "Content-Type" to "text/plain"
    And I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/verify?key=k" with body:
      """
      not json
      """
    Then the response status code should be 415
    And the response body should be:
      """
      {"error":"Unsupported Media Type","message":"Content-Type must be application/json"}
      """

    When I set header "Content-Type" to "application/json"
    And I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/verify" with body:
      """
      {"Id":"1"}
      """
    Then the response status code should be 400
    And the response body should be:
      """
      {"error":"Bad Request","message":"required query parameter \"key\" is missing"}
      """

    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/verify?key=k" with body:
      """
      {"bad name":"1"}
      """
    Then the response status code should be 400
    And the response body should be:
      """
      {"error":"Bad Request","message":"request body field \"bad name\" is not a valid XML element name"}
      """

    # The gateway cannot attach a body to a request that arrived without one, so a bodyless
    # request is refused rather than sent to the backend with a Content-Length and no body.
    When I clear all headers
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/verify?key=k"
    Then the response status code should be 400
    And the response body should be:
      """
      {"error":"Bad Request","message":"a JSON request body is required; send {} when every value comes from the path or query string"}
      """

    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:apiName}" until status 204

    When I set header "Content-Type" to "application/json"
    And I send a "PUT" request to the "capture" service at "/test/responses?path=/${CTX:apiName}" with body:
      """
      {"status":200,"contentType":"text/xml","body":"<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\"><s:Body><VerifyResponse><Ok>yes</Ok></VerifyResponse></s:Body></s:Envelope>"}
      """
    Then the response status code should be 200
    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/verify?key=k" with body:
      """
      {"Id":"1"}
      """
    Then the response status code should be 200
    And the response body should be:
      """
      {"Ok":"yes"}
      """

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/ready" until status 404

  # A response with a DOCTYPE is refused outright (XXE). A non-XML error from the backend is the
  # backend's own failure and passes through untouched.
  Scenario: Unsafe or non-SOAP backend responses are handled without conversion
    Given I generate a unique value from "s2r-unsafe" and store it as "apiName"
    And I generate a unique API version from "s2r-unsafe" and store it as "apiVersion"
    And I generate a unique API context from "/s2r-unsafe" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | ${CTX:captureUpstream} |
      | spec.operations        | [{"method":"GET","path":"/ready"},{"method":"POST","path":"/verify","policies":[{"name":"soap-to-rest","version":"v1","params":{"backendPath":"/${CTX:apiName}","operation":{"name":"Verify"}}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/ready" until status 200

    When I send a "PUT" request to the "capture" service at "/test/responses?path=/${CTX:apiName}" with body:
      """
      {"status":200,"contentType":"text/xml","body":"<!DOCTYPE r [<!ENTITY x SYSTEM \"file:///etc/passwd\">]><s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\"><s:Body><VerifyResponse><Ok>&x;</Ok></VerifyResponse></s:Body></s:Envelope>"}
      """
    Then the response status code should be 200
    When I set header "Content-Type" to "application/json"
    And I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/verify" with body:
      """
      {"Id":"1"}
      """
    Then the response status code should be 502
    And the response body should be:
      """
      {"error":"Bad Gateway","message":"The backend service returned a response that could not be converted."}
      """

    When I send a "PUT" request to the "capture" service at "/test/responses?path=/${CTX:apiName}" with body:
      """
      {"status":503,"contentType":"text/html","body":"<html>maintenance</html>"}
      """
    Then the response status code should be 200
    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/verify" with body:
      """
      {"Id":"1"}
      """
    Then the response status code should be 503
    And the response body should be:
      """
      <html>maintenance</html>
      """

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/ready" until status 404

  # Nested objects become nested elements, arrays repeat the element, null is omitted, and the
  # wrapped form {"<Operation>": {...}} is unwrapped. The children are unqualified here.
  Scenario: Structured JSON becomes nested SOAP elements with a header from the template
    Given I generate a unique value from "s2r-structured" and store it as "apiName"
    And I generate a unique API version from "s2r-structured" and store it as "apiVersion"
    And I generate a unique API context from "/s2r-structured" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | ${CTX:captureUpstream} |
      | spec.operations        | [{"method":"GET","path":"/ready"},{"method":"POST","path":"/orders","policies":[{"name":"soap-to-rest","version":"v1","params":{"backendPath":"/${CTX:apiName}","operation":{"name":"PlaceOrder","namespace":"urn:orders","qualifyChildElements":false},"request":{"headerTemplate":"<h:Trace xmlns:h='urn:h'>[[query.trace]]</h:Trace>"}}}]},{"method":"POST","path":"/ping","policies":[{"name":"soap-to-rest","version":"v1","params":{"backendPath":"/${CTX:apiName}","operation":{"name":"Ping"}}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/ready" until status 200

    When I send a "PUT" request to the "capture" service at "/test/responses?path=/${CTX:apiName}" with body:
      """
      {"status":200,"contentType":"text/xml","body":"<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\"><s:Body><PlaceOrderResponse><OrderId>A-1</OrderId></PlaceOrderResponse></s:Body></s:Envelope>"}
      """
    Then the response status code should be 200

    When I set header "Content-Type" to "application/json"
    And I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/orders?trace=t-1" with body:
      """
      {"PlaceOrder":{"customer":{"id":7,"vip":true,"tags":["a","b"]},"item":[{"sku":"a"},{"sku":"b"}],"note":"x<y","skip":null,"price":1.5}}
      """
    Then the response status code should be 200
    And the response body should be:
      """
      {"OrderId":"A-1"}
      """

    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:apiName}" until status 200
    Then the JSON response field "body" should be:
      """
      <?xml version="1.0" encoding="UTF-8"?><soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/"><soapenv:Header><h:Trace xmlns:h='urn:h'>t-1</h:Trace></soapenv:Header><soapenv:Body><tns:PlaceOrder xmlns:tns="urn:orders"><customer><id>7</id><vip>true</vip><tags>a</tags><tags>b</tags></customer><item><sku>a</sku></item><item><sku>b</sku></item><note>x&lt;y</note><price>1.5</price></tns:PlaceOrder></soapenv:Body></soapenv:Envelope>
      """

    # An operation without a namespace is written without a prefix.
    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/ping" with body:
      """
      {"a":"1"}
      """
    Then the response status code should be 200
    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:apiName}" until status 200
    Then the JSON response field "body" should contain "<soapenv:Body><Ping><a>1</a></Ping></soapenv:Body>"

    # Bodies with no XML representation are rejected.
    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/orders" with body:
      """
      {"a":
      """
    Then the response status code should be 400
    And the response body should be:
      """
      {"error":"Bad Request","message":"request body is not valid JSON"}
      """
    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/orders" with body:
      """
      {"a":1} {"b":2}
      """
    Then the response status code should be 400
    And the response body should be:
      """
      {"error":"Bad Request","message":"request body is not valid JSON"}
      """
    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/orders" with body:
      """
      [1,2]
      """
    Then the response status code should be 400
    And the response body should be:
      """
      {"error":"Bad Request","message":"request body must be a JSON object"}
      """
    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/orders" with body:
      """
      {"a":[[1]]}
      """
    Then the response status code should be 400
    And the response body should be:
      """
      {"error":"Bad Request","message":"request body field \"a\" contains a nested array, which has no XML representation"}
      """

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/ready" until status 404

  # inferTypes renders canonical numbers and booleans as JSON values but keeps "007" a string;
  # arrayElements keeps Item an array with one entry; unwrapResponseElement off keeps the
  # wrapper. Responses the policy cannot convert all become the same generic 502.
  Scenario: Response options shape the JSON, and unconvertible responses become a 502
    Given I generate a unique value from "s2r-response" and store it as "apiName"
    And I generate a unique API version from "s2r-response" and store it as "apiVersion"
    And I generate a unique API context from "/s2r-response" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | ${CTX:captureUpstream} |
      | spec.operations        | [{"method":"GET","path":"/ready"},{"method":"POST","path":"/quote","policies":[{"name":"soap-to-rest","version":"v1","params":{"backendPath":"/${CTX:apiName}","soapVersion":"1.2","operation":{"name":"GetQuote","namespace":"urn:q"},"response":{"unwrapResponseElement":false,"inferTypes":true,"arrayElements":["Item"]}}}]},{"method":"POST","path":"/quote-small","policies":[{"name":"soap-to-rest","version":"v1","params":{"backendPath":"/${CTX:apiName}","soapVersion":"1.2","operation":{"name":"GetQuote","namespace":"urn:q"},"response":{"maxBodyBytes":100}}}]}] |
    Then the resource creation response should indicate successful deployment
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/ready" until status 200

    When I send a "PUT" request to the "capture" service at "/test/responses?path=/${CTX:apiName}" with body:
      """
      {"status":200,"contentType":"application/soap+xml","body":"<env:Envelope xmlns:env=\"http://www.w3.org/2003/05/soap-envelope\" xmlns:xsi=\"http://www.w3.org/2001/XMLSchema-instance\"><env:Body><r:GetQuoteResponse xmlns:r=\"urn:q\"><r:Item code=\"A\">1.50</r:Item><r:Ok>false</r:Ok><r:Id>007</r:Id><r:Note xsi:nil=\"true\"/><r:Mixed>t<r:B>x</r:B></r:Mixed></r:GetQuoteResponse></env:Body></env:Envelope>"}
      """
    Then the response status code should be 200

    When I set header "Content-Type" to "application/json"
    And I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/quote" with body:
      """
      {}
      """
    Then the response status code should be 200
    And the response body should be:
      """
      {"GetQuoteResponse":{"Item":[{"@code":"A","#text":1.50}],"Ok":false,"Id":"007","Note":null,"Mixed":{"B":"x","#text":"t"}}}
      """

    # The same response is above the 100-byte limit of the second operation.
    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/quote-small" with body:
      """
      {}
      """
    Then the response status code should be 502
    And the response body should be:
      """
      {"error":"Bad Gateway","message":"The backend service returned a response that could not be converted."}
      """

    When I send a "PUT" request to the "capture" service at "/test/responses?path=/${CTX:apiName}" with body:
      """
      {"status":200,"contentType":"application/soap+xml","body":"<env:Envelope xmlns:env=\"http://www.w3.org/2003/05/soap-envelope\" xmlns:xsi=\"http://www.w3.org/2001/XMLSchema-instance\"><env:Body/></env:Envelope>"}
      """
    Then the response status code should be 200
    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/quote" with body:
      """
      {}
      """
    Then the response status code should be 200
    And the response body should be:
      """
      {}
      """

    When I send a "PUT" request to the "capture" service at "/test/responses?path=/${CTX:apiName}" with body:
      """
      {"status":200,"contentType":"application/json","body":"{\"not\":\"soap\"}"}
      """
    Then the response status code should be 200
    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/quote" with body:
      """
      {}
      """
    Then the response status code should be 502
    And the response body should be:
      """
      {"error":"Bad Gateway","message":"The backend service returned a response that could not be converted."}
      """

    When I send a "PUT" request to the "capture" service at "/test/responses?path=/${CTX:apiName}" with body:
      """
      {"status":200,"contentType":"application/soap+xml","body":"<env:Envelope xmlns:env=\"http://www.w3.org/2003/05/soap-envelope\" xmlns:xsi=\"http://www.w3.org/2001/XMLSchema-instance\"><env:Body><r:Open xmlns:r=\"urn:q\"></env:Body></env:Envelope>"}
      """
    Then the response status code should be 200
    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/quote" with body:
      """
      {}
      """
    Then the response status code should be 502
    And the response body should be:
      """
      {"error":"Bad Gateway","message":"The backend service returned a response that could not be converted."}
      """

    When I send a "PUT" request to the "capture" service at "/test/responses?path=/${CTX:apiName}" with body:
      """
      {"status":200,"contentType":"application/soap+xml","body":"<Quote><Price>1</Price></Quote>"}
      """
    Then the response status code should be 200
    When I send a "POST" request to "${CTX:apiContext}/${CTX:apiVersion}/quote" with body:
      """
      {}
      """
    Then the response status code should be 502
    And the response body should be:
      """
      {"error":"Bad Gateway","message":"The backend service returned a response that could not be converted."}
      """

    When I clear all headers
    And I authenticate using basic auth as "admin"
    And I delete the API "${CTX:apiName}"
    Then the response should be successful
    And I send a "GET" request to "${CTX:apiContext}/${CTX:apiVersion}/ready" until status 404

  # The parameter schema rejects these when the API is created, so the API never deploys.
  Scenario Outline: An invalid configuration is rejected when the API is created (<case>)
    Given I generate a unique value from "s2r-bad-config" and store it as "apiName"
    And I generate a unique API version from "s2r-bad-config" and store it as "apiVersion"
    And I generate a unique API context from "/s2r-bad-config" and store it as "apiContext"
    When I create API from "resources/templates/rest-api.yaml" with values:
      | apiVersion             | ${CTX:gatewaySpecVersion} |
      | name                   | ${CTX:apiName} |
      | spec.displayName       | ${CTX:apiName} |
      | spec.version           | ${CTX:apiVersion} |
      | spec.context           | ${CTX:apiContext}/$version |
      | spec.upstream.main.url | ${CTX:captureUpstream} |
      | spec.operations        | [{"method":"POST","path":"/verify","policies":[{"name":"soap-to-rest","version":"v1","params":<params>}]}] |
    Then the response status code should be 400
    And the response body should contain "Configuration validation failed"

    Examples:
      | case                             | params                                                                                   |
      | backend path missing             | {"operation":{"name":"Verify"}}                                                          |
      | backend path relative            | {"backendPath":"svc","operation":{"name":"Verify"}}                                      |
      | operation name missing           | {"backendPath":"/svc"}                                                                   |
      | template missing                 | {"backendPath":"/svc","request":{"mode":"template"}}                                     |
      | unsupported SOAP version         | {"backendPath":"/svc","soapVersion":"1.3","operation":{"name":"Verify"}}                 |
      | fault status not an error status | {"backendPath":"/svc","operation":{"name":"Verify"},"faults":{"serverFaultStatus":200}} |
