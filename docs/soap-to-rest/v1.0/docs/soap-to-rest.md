---
title: "Overview"
---
# SOAP to REST

## Overview

The SOAP to REST policy exposes an operation of a SOAP backend as a REST resource. REST clients
send JSON, path parameters and query parameters; the policy builds the SOAP envelope the
backend expects, sends it as a `POST` with the right SOAP action, and turns the SOAP response back
into JSON. A SOAP fault becomes a JSON error with an HTTP error status and is reported to the
gateway as a fault.

Attach one instance of the policy to each REST operation, configured for the SOAP operation that
operation maps to. The policy is configured per operation and never reads a WSDL at runtime: take
the operation name, namespace and SOAP action from the WSDL when you write the configuration.

## Features

- **SOAP 1.1 and 1.2**: the matching envelope namespace and headers (`text/xml` with a
  `SOAPAction` header, or `application/soap+xml` with an `action` parameter)
- **Auto mode**: the JSON body becomes the children of the operation element, in the order the
  client sent them, after any mapped path and query parameters
- **Template mode**: a fixed XML template for the body (and optionally the SOAP header), with
  `[[body.x]]`, `[[path.x]]` and `[[query.x]]` placeholders
- **Any REST method**: the request always reaches the backend as a `POST` to `backendPath`
- **Response conversion**: the SOAP body becomes JSON, with the operation's `...Response` wrapper
  removed, repeated elements as arrays and `xsi:nil` as `null`
- **Fault mapping**: `Client`/`Sender` faults map to `400`, other faults to `502` (both
  configurable), with fault details hidden from the client unless enabled
- **Safe by construction**: every inserted value is XML-escaped, response documents with a
  `DOCTYPE` are refused, and response size, nesting depth and element count are bounded

## Configuration

All parameters are configured on the operation in the API definition.

### User Parameters (API Definition)

| Parameter | Type | Required | Default | Description |
|-----------|------|----------|---------|-------------|
| `soapVersion` | string | No | `"1.1"` | `"1.1"` or `"1.2"`. |
| `soapAction` | string | No | `""` | SOAP action of the operation, from the WSDL binding. |
| `backendPath` | string | Yes | | Path of the SOAP endpoint, appended to the upstream URL's path. With upstream `http://ws.cdyne.com`, `/phoneverify/phoneverify.asmx` reaches `http://ws.cdyne.com/phoneverify/phoneverify.asmx`. The REST path and query string are not forwarded. `"/"` adds a trailing slash to the upstream URL, which most SOAP endpoints do not answer, so point the upstream URL at the server and put the endpoint path here. |
| `operation.name` | string | In auto mode | | Local name of the operation's request element, for example `CheckPhoneNumber`. |
| `operation.namespace` | string | No | | Target namespace of the request element. |
| `operation.qualifyChildElements` | boolean | No | `true` | Put the child elements in the operation namespace (`elementFormDefault="qualified"`). Set `false` for schemas with unqualified local elements. |
| `request.mode` | string | No | `"auto"` | `"auto"` or `"template"`. |
| `request.parameters` | array | No | | Auto mode. Path or query parameters to write as child elements, in order, before the body's fields. Each entry has `element`, `from` (`"path"` or `"query"`), `name` and optional `required`. |
| `request.template` | string | In template mode | | XML placed inside `soap:Body`. |
| `request.headerTemplate` | string | No | | XML placed inside `soap:Header`, in either mode. |
| `response.unwrapResponseElement` | boolean | No | `true` | Return the children of the `<Name>Response` element as the top-level object. |
| `response.arrayElements` | array | No | | Element names always rendered as JSON arrays. |
| `response.inferTypes` | boolean | No | `false` | Render `true`/`false` and canonical numbers as JSON booleans and numbers. Off by default so values such as phone numbers keep their leading zeros. |
| `response.maxBodyBytes` | integer | No | `10485760` | Largest SOAP response the policy converts. |
| `faults.clientFaultStatus` | integer | No | `400` | Status for a `Client` (1.1) or `Sender` (1.2) fault. |
| `faults.serverFaultStatus` | integer | No | `502` | Status for every other fault. |
| `faults.exposeFaultDetails` | boolean | No | `false` | Include the fault code, string and detail in the client response. |

Inside the `gateway/build.yaml`, ensure the policy module is added under `policies:`:

```yaml
- name: soap-to-rest
  gomodule: github.com/wso2/gateway-controllers/policies/soap-to-rest@v1
```

## Reference Scenarios

### Example 1: JSON POST to a SOAP 1.1 operation (auto mode)

```yaml
apiVersion: gateway.api-platform.wso2.com/v1
kind: RestApi
metadata:
  name: phone-verify-v1.0
spec:
  displayName: Phone Verify
  version: v1.0
  context: /phoneverify/$version
  upstream:
    main:
      url: http://ws.cdyne.com
  operations:
    - method: POST
      path: /verify
      policies:
        - name: soap-to-rest
          version: v1
          params:
            soapAction: http://ws.cdyne.com/PhoneVerify/query/CheckPhoneNumber
            backendPath: /phoneverify/phoneverify.asmx
            operation:
              name: CheckPhoneNumber
              namespace: http://ws.cdyne.com/PhoneVerify/query
```

The client sends:

```http
POST /phoneverify/v1.0/verify
Content-Type: application/json

{"PhoneNumber": "0123456789", "LicenseKey": "0"}
```

The backend receives a `POST` to `/phoneverify/phoneverify.asmx` with
`Content-Type: text/xml; charset=utf-8` and
`SOAPAction: "http://ws.cdyne.com/PhoneVerify/query/CheckPhoneNumber"`:

```xml
<?xml version="1.0" encoding="UTF-8"?>
<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/">
  <soapenv:Body>
    <tns:CheckPhoneNumber xmlns:tns="http://ws.cdyne.com/PhoneVerify/query">
      <tns:PhoneNumber>0123456789</tns:PhoneNumber>
      <tns:LicenseKey>0</tns:LicenseKey>
    </tns:CheckPhoneNumber>
  </soapenv:Body>
</soapenv:Envelope>
```

(Shown indented; the policy sends it without whitespace.) When the backend answers with a
`CheckPhoneNumberResponse` element, the client receives its children:

```json
{"CheckPhoneNumberResult": {"Valid": "true", "OriginalNumber": "0123456789"}}
```

The body may also wrap the fields in the operation name, `{"CheckPhoneNumber": {...}}`, the shape
WSO2 API Manager 3.x's generated REST resources accepted.

### Example 2: Path and query parameters to a SOAP 1.2 operation

```yaml
  operations:
    - method: POST
      path: /phones/{number}
      policies:
        - name: soap-to-rest
          version: v1
          params:
            soapVersion: "1.2"
            soapAction: urn:CheckPhoneNumber
            backendPath: /phone/service
            operation:
              name: CheckPhoneNumber
              namespace: urn:phone
            request:
              parameters:
                - { element: PhoneNumber, from: path, name: number, required: true }
                - { element: LicenseKey, from: query, name: key }
```

`POST /phones/0771234567?key=abc` with the body `{}` reaches the backend as a `POST` with
`Content-Type: application/soap+xml; charset=utf-8; action="urn:CheckPhoneNumber"` and the
operation element `<tns:CheckPhoneNumber><tns:PhoneNumber>0771234567</tns:PhoneNumber><tns:LicenseKey>abc</tns:LicenseKey></tns:CheckPhoneNumber>`.
A missing `number` is rejected with `400`; a missing `key` omits the element.

### Example 3: Template mode

Use a template when the backend needs element order, attributes, namespaces or a SOAP header that
auto mode cannot express:

```yaml
          params:
            soapAction: urn:getQuote
            backendPath: /quotes/service
            request:
              mode: template
              template: |
                <q:GetQuote xmlns:q="urn:quotes" currency="[[query.currency]]">
                  <q:Symbol>[[path.symbol]]</q:Symbol>
                  <q:FirstLeg>[[body.legs.0.id]]</q:FirstLeg>
                </q:GetQuote>
              headerTemplate: |
                <h:Client xmlns:h="urn:headers">[[body.client.id]]</h:Client>
```

A placeholder inserts one value, XML-escaped, so a value can never add markup. Placeholders use
`[[ ]]` because the gateway controller treats `{{ }}` in policy parameters as its own template
syntax. A placeholder may appear only in element text or a quoted attribute value, never in an
element or attribute name, a comment or a CDATA section. A body placeholder uses a dotted path,
with numeric segments for array items; it must point at a string, number or boolean. A missing
value renders as an empty string. The template is checked when the gateway loads the policy
configuration: it must be well-formed XML without a `DOCTYPE` or processing instruction, place
every placeholder as above, and use only the three placeholder sources.

## How it Works

* **Request**: the policy reads the JSON body, the path parameters (matched against the
  operation's path template) and the query parameters, builds the envelope, and replaces the
  request body, `Content-Type` (and `SOAPAction` for SOAP 1.1), method (`POST`) and path
  (`backendPath`).
* **Auto mode**: mapped parameters come first, in the configured order, then the body's fields in
  the order the client sent them. The body must be a JSON object (`{}` when it has no fields).
  Nested objects become nested elements, arrays repeat the element, and `null` omits it. A field name that is not a valid XML element name is rejected
  rather than renamed.
* **Response**: a SOAP response (`text/xml`, `application/soap+xml` or `application/xml`) is
  parsed and the first element of `soap:Body` is converted to JSON. Attributes become `@name`
  members, text beside child elements becomes `#text`, and namespace prefixes are dropped. A leaf
  element's text is kept exactly, including leading and trailing spaces. Text beside child
  elements is trimmed as indentation, unless `xml:space="preserve"` applies to the element. `xsi:nil="true"` (or `"1"`) becomes `null`.
  Values are strings unless `inferTypes` is on. An empty body returns `{}`.
* **Faults**: a `soap:Fault` becomes `{"error":"SOAP Fault","message":"The backend service returned a fault."}`
  with the configured status; with `exposeFaultDetails` the body adds `faultCode`, `faultString`
  and `detail`.
* **Non-SOAP responses**: a non-XML error response from the backend (for example a proxy's `503`
  page) is passed through unchanged. A non-XML success response is a conversion failure.

## Limitations

1. **A request body is required.** The gateway cannot yet attach a body to a request that arrived
   without one, so a `GET`, `DELETE` or empty `POST` is rejected with `400`. Send `{}` when every
   value comes from the path or query string.
2. **WS-Security** is not supported. `headerTemplate` can carry static or request-derived header
   elements, but not signatures or encryption.
3. **MTOM/SwA attachments** and multipart messages are not supported.
4. **One operation per policy instance**: the SOAP operation is chosen by configuration, not by the
   request.
5. **No WSDL import**: generating the REST operations and this configuration from a WSDL is a
   tooling step outside the gateway.
6. **Streaming**: requests and responses are buffered in memory.
7. **Types**: auto mode writes JSON values as element text; it does not emit `xsi:type` or
   validate against the WSDL schema.

## Notes

* **Configuration checks**: creating the API fails when `backendPath` is missing or not an
  absolute path, when auto mode has no `operation.name`, when template mode has no `template`, or
  when a value is outside its allowed set (for example `soapVersion` or a fault status outside
  400-599).
* **Request limits**: a body nested deeper than 128 levels or with more than 100,000 values is
  rejected with `400`. The same bounds, and `maxBodyBytes`, apply to responses.
* **DOCTYPE**: a backend response containing a `DOCTYPE` declaration is never parsed; the client
  receives `502`.
* **Fault strings stay internal**: backend fault strings often name hosts or internal errors, so
  they reach the client only with `exposeFaultDetails`. They are always in the gateway fault's
  description.

## Related Policies

- **JSON/XML Mediator**: generic JSON↔XML conversion for backends that take plain XML, not SOAP
- **Request Rewrite**: further path, query or method changes
- **Log Message**: log the converted request or the fault through a fault policy

## Fault reporting

Every rejection is reported to the gateway as a fault, with the status and body below.

| When | Status | Code | Type |
|------|--------|------|------|
| Request: the body is present and `Content-Type` is not JSON | `415` | `960004` | `validation` |
| Request: the body is missing or empty, not valid JSON, not an object, has a field name that is not a valid element name, a nested array, or exceeds the limits | `400` | `960001` | `validation` |
| Request: a required parameter is missing, or the path or query string is malformed | `400` | `960005` | `validation` |
| Response: the backend returned a SOAP fault | `faults.clientFaultStatus` / `faults.serverFaultStatus` | `960000` | `mediation` |
| Response: the backend response is not XML (success status), too large, has a `DOCTYPE`, is malformed or is not a SOAP envelope | `502` | `960000` | `mediation` |

The fault's `Description` carries the internal reason: the fault code and string for a SOAP
fault, or why a response could not be converted. The client body never includes it, except fault
details when `exposeFaultDetails` is on.
