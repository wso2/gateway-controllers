/*
 *  Copyright (c) 2026, WSO2 LLC. (http://www.wso2.org) All Rights Reserved.
 *
 *  Licensed under the Apache License, Version 2.0 (the "License");
 *  you may not use this file except in compliance with the License.
 *  You may obtain a copy of the License at
 *
 *  http://www.apache.org/licenses/LICENSE-2.0
 *
 *  Unless required by applicable law or agreed to in writing, software
 *  distributed under the License is distributed on an "AS IS" BASIS,
 *  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 *  See the License for the specific language governing permissions and
 *  limitations under the License.
 *
 */

package soaptorest

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	policy "github.com/wso2/api-platform/sdk/core/policy/v1alpha2"
)

// ─── helpers ────────────────────────────────────────────────────────────────

const (
	phoneNS     = "http://ws.cdyne.com/PhoneVerify/query"
	phoneAction = "http://ws.cdyne.com/PhoneVerify/query/CheckPhoneNumber"
)

func phoneParams() map[string]interface{} {
	return map[string]interface{}{
		"soapAction":  phoneAction,
		"backendPath": "/phoneverify.asmx",
		"operation":   map[string]interface{}{"name": "CheckPhoneNumber", "namespace": phoneNS},
	}
}

func newPolicy(t *testing.T, params map[string]interface{}) *SOAPToRESTPolicy {
	t.Helper()
	p, err := GetPolicy(policy.PolicyMetadata{}, params)
	if err != nil {
		t.Fatalf("GetPolicy: %v", err)
	}
	return p.(*SOAPToRESTPolicy)
}

func requestCtx(method, path, operationPath, contentType, body string) *policy.RequestContext {
	headers := map[string][]string{}
	if contentType != "" {
		headers["content-type"] = []string{contentType}
	}
	ctx := &policy.RequestContext{
		SharedContext: &policy.SharedContext{APIContext: "/phone/v1", OperationPath: operationPath},
		Headers:       policy.NewHeaders(headers),
		Path:          path,
		Method:        method,
	}
	if body != "" {
		ctx.Body = &policy.Body{Content: []byte(body), Present: true, EndOfStream: true}
	}
	return ctx
}

func runRequest(t *testing.T, p *SOAPToRESTPolicy, ctx *policy.RequestContext) policy.UpstreamRequestModifications {
	t.Helper()
	action := p.OnRequestBody(context.Background(), ctx, nil)
	mods, ok := action.(policy.UpstreamRequestModifications)
	if !ok {
		t.Fatalf("expected UpstreamRequestModifications, got %T: %+v", action, action)
	}
	return mods
}

func runRejectedRequest(t *testing.T, p *SOAPToRESTPolicy, ctx *policy.RequestContext) policy.ImmediateResponse {
	t.Helper()
	action := p.OnRequestBody(context.Background(), ctx, nil)
	resp, ok := action.(policy.ImmediateResponse)
	if !ok {
		t.Fatalf("expected ImmediateResponse, got %T: %+v", action, action)
	}
	if !resp.IsFault || resp.Fault == nil {
		t.Fatalf("rejection must declare a fault: %+v", resp)
	}
	if resp.Fault.Direction != policy.DirectionRequest || resp.Fault.Policy != "" {
		t.Fatalf("unexpected fault direction/policy: %+v", resp.Fault)
	}
	return resp
}

func responseCtx(status int, contentType, body string) *policy.ResponseContext {
	headers := policy.NewHeaders(map[string][]string{"content-type": {contentType}})
	ctx := &policy.ResponseContext{
		SharedContext:   &policy.SharedContext{},
		ResponseHeaders: headers,
		ResponseStatus:  status,
		Upstream: &policy.UpstreamResponseContext{
			Response: &policy.UpstreamResponse{Headers: headers, StatusCode: status},
		},
	}
	if body != "" {
		ctx.ResponseBody = &policy.Body{Content: []byte(body), Present: true, EndOfStream: true}
	}
	return ctx
}

func runResponse(t *testing.T, p *SOAPToRESTPolicy, ctx *policy.ResponseContext) policy.DownstreamResponseModifications {
	t.Helper()
	action := p.OnResponseBody(context.Background(), ctx, nil)
	mods, ok := action.(policy.DownstreamResponseModifications)
	if !ok {
		t.Fatalf("expected DownstreamResponseModifications, got %T", action)
	}
	return mods
}

func envelope11(body string) string {
	return `<?xml version="1.0"?><soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body>` + body + `</soap:Body></soap:Envelope>`
}

func envelope12(body string) string {
	return `<env:Envelope xmlns:env="http://www.w3.org/2003/05/soap-envelope"><env:Body>` + body + `</env:Body></env:Envelope>`
}

func assertJSON(t *testing.T, got []byte, want string) {
	t.Helper()
	if string(got) != want {
		t.Fatalf("JSON mismatch\n got: %s\nwant: %s", got, want)
	}
	if !json.Valid(got) {
		t.Fatalf("output is not valid JSON: %s", got)
	}
}

// ─── configuration ──────────────────────────────────────────────────────────

func TestMode(t *testing.T) {
	p := newPolicy(t, phoneParams())
	want := policy.ProcessingMode{
		RequestHeaderMode:  policy.HeaderModeSkip,
		RequestBodyMode:    policy.BodyModeBuffer,
		ResponseHeaderMode: policy.HeaderModeSkip,
		ResponseBodyMode:   policy.BodyModeBuffer,
	}
	if p.Mode() != want {
		t.Fatalf("unexpected mode %+v", p.Mode())
	}
}

func TestConfigDefaults(t *testing.T) {
	cfg := newPolicy(t, phoneParams()).cfg
	if cfg.soapVersion != "1.1" || cfg.mode != modeAuto || cfg.backendPath != "/phoneverify.asmx" ||
		!cfg.qualifyChildElements || !cfg.unwrapResponseElement || cfg.inferTypes ||
		cfg.clientFaultStatus != 400 || cfg.serverFaultStatus != 502 || cfg.exposeFaultDetails ||
		cfg.maxResponseBodyBytes != defaultMaxResponseBodyBytes {
		t.Fatalf("unexpected defaults: %+v", cfg)
	}
}

func TestConfigAcceptsNumericForms(t *testing.T) {
	params := phoneParams()
	params["faults"] = map[string]interface{}{"clientFaultStatus": float64(422), "serverFaultStatus": json.Number("503")}
	params["response"] = map[string]interface{}{"maxBodyBytes": int64(2048), "arrayElements": []interface{}{"Item"}}
	cfg := newPolicy(t, params).cfg
	if cfg.clientFaultStatus != 422 || cfg.serverFaultStatus != 503 || cfg.maxResponseBodyBytes != 2048 || !cfg.arrayElements["Item"] {
		t.Fatalf("unexpected config: %+v", cfg)
	}
}

func TestConfigRejectsInvalid(t *testing.T) {
	cases := map[string]func(map[string]interface{}){
		"bad version":           func(m map[string]interface{}) { m["soapVersion"] = "1.3" },
		"version not string":    func(m map[string]interface{}) { m["soapVersion"] = 1.1 },
		"quote in action":       func(m map[string]interface{}) { m["soapAction"] = `a"b` },
		"newline in action":     func(m map[string]interface{}) { m["soapAction"] = "a\r\nX-Injected: 1" },
		"no backend path":       func(m map[string]interface{}) { delete(m, "backendPath") },
		"relative backend path": func(m map[string]interface{}) { m["backendPath"] = "svc" },
		"backend path query":    func(m map[string]interface{}) { m["backendPath"] = "/svc?x=1" },
		"backend path dotdot":   func(m map[string]interface{}) { m["backendPath"] = "/a/../b" },
		"no operation name":     func(m map[string]interface{}) { delete(m, "operation") },
		"bad operation name":    func(m map[string]interface{}) { m["operation"] = map[string]interface{}{"name": "1bad"} },
		"operation not object":  func(m map[string]interface{}) { m["operation"] = "x" },
		"bad qualify flag": func(m map[string]interface{}) {
			m["operation"] = map[string]interface{}{"name": "Op", "qualifyChildElements": "yes"}
		},
		"control in namespace": func(m map[string]interface{}) {
			m["operation"] = map[string]interface{}{"name": "Op", "namespace": "urn:\x00"}
		},
		"bad mode": func(m map[string]interface{}) {
			m["request"] = map[string]interface{}{"mode": "xslt"}
		},
		"template without template": func(m map[string]interface{}) {
			m["request"] = map[string]interface{}{"mode": "template"}
		},
		"template in auto mode": func(m map[string]interface{}) {
			m["request"] = map[string]interface{}{"template": "<a/>"}
		},
		"parameters in template mode": func(m map[string]interface{}) {
			m["request"] = map[string]interface{}{"mode": "template", "template": "<a/>",
				"parameters": []interface{}{map[string]interface{}{"element": "A", "from": "path", "name": "a"}}}
		},
		"parameter not object": func(m map[string]interface{}) {
			m["request"] = map[string]interface{}{"parameters": []interface{}{"x"}}
		},
		"parameter bad element": func(m map[string]interface{}) {
			m["request"] = map[string]interface{}{"parameters": []interface{}{map[string]interface{}{"element": "a b", "from": "path", "name": "a"}}}
		},
		"parameter bad source": func(m map[string]interface{}) {
			m["request"] = map[string]interface{}{"parameters": []interface{}{map[string]interface{}{"element": "A", "from": "header", "name": "a"}}}
		},
		"parameter no name": func(m map[string]interface{}) {
			m["request"] = map[string]interface{}{"parameters": []interface{}{map[string]interface{}{"element": "A", "from": "query"}}}
		},
		"parameter duplicate": func(m map[string]interface{}) {
			p := map[string]interface{}{"element": "A", "from": "query", "name": "a"}
			m["request"] = map[string]interface{}{"parameters": []interface{}{p, p}}
		},
		"parameter bad required": func(m map[string]interface{}) {
			m["request"] = map[string]interface{}{"parameters": []interface{}{map[string]interface{}{"element": "A", "from": "query", "name": "a", "required": "y"}}}
		},
		"parameters not array": func(m map[string]interface{}) {
			m["request"] = map[string]interface{}{"parameters": "x"}
		},
		"bad header template": func(m map[string]interface{}) {
			m["request"] = map[string]interface{}{"headerTemplate": "<a>"}
		},
		"bad array element": func(m map[string]interface{}) {
			m["response"] = map[string]interface{}{"arrayElements": []interface{}{1}}
		},
		"zero max bytes": func(m map[string]interface{}) {
			m["response"] = map[string]interface{}{"maxBodyBytes": 0}
		},
		"fractional max bytes": func(m map[string]interface{}) {
			m["response"] = map[string]interface{}{"maxBodyBytes": 1.5}
		},
		"string max bytes": func(m map[string]interface{}) {
			m["response"] = map[string]interface{}{"maxBodyBytes": "10"}
		},
		"bad infer flag": func(m map[string]interface{}) {
			m["response"] = map[string]interface{}{"inferTypes": 1}
		},
		"success fault status": func(m map[string]interface{}) {
			m["faults"] = map[string]interface{}{"serverFaultStatus": 200}
		},
		"bad expose flag": func(m map[string]interface{}) {
			m["faults"] = map[string]interface{}{"exposeFaultDetails": "true"}
		},
		"faults not object": func(m map[string]interface{}) { m["faults"] = []interface{}{} },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			params := phoneParams()
			mutate(params)
			if _, err := GetPolicy(policy.PolicyMetadata{}, params); err == nil {
				t.Fatalf("expected a configuration error")
			}
		})
	}
}

func TestTemplateAllowsTextAndAttributeValues(t *testing.T) {
	for _, src := range []string{
		`<Op a="[[query.a]]">[[body.x]]</Op>`,
		`<Op><![CDATA[literal]]>[[body.x]]</Op>`,
		`<Op><!-- note --><A>[[path.id]]</A></Op>`,
		`<Op><!-- <![CDATA[ in a comment --><Value>[[body.x]]</Value></Op>`,
		`<Op><![CDATA[ a --> b ]]><Value>[[body.x]]</Value></Op>`,
	} {
		if _, err := compileTemplate(src); err != nil {
			t.Errorf("expected %q to compile, got %v", src, err)
		}
	}
}

func TestTemplateCompileErrors(t *testing.T) {
	cases := map[string]string{
		"unknown source":       "<a>[[header.x]]</a>",
		"function call":        `<a>[[printf "x"]]</a>`,
		"dotted path param":    "<a>[[path.a.b]]</a>",
		"unterminated":         "<a>[[body.x</a>",
		"multi-line":           "<a>[[body.\nx]]</a>",
		"not well-formed":      "<a><b></a>",
		"doctype":              `<!DOCTYPE a [<!ENTITY x "y">]><a/>`,
		"processing directive": `<?xml-stylesheet href="x"?><a/>`,
		"element name":         `<Op><[[body.field]]/></Op>`,
		"element prefix":       `<[[body.p]]:Op xmlns:x="urn:x"/>`,
		"attribute name":       `<Op [[body.name]]="v"/>`,
		"comment":              `<Op><!-- [[body.x]] --></Op>`,
		"CDATA":                `<Op><![CDATA[ [[body.x]] ]]></Op>`,
		"CDATA after comment":  `<Op><!-- c --><![CDATA[ [[body.x]] ]]></Op>`,
	}
	for name, src := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := compileTemplate(src); err == nil {
				t.Fatalf("expected %q to be rejected", src)
			}
		})
	}
}

// ─── request: auto mode ─────────────────────────────────────────────────────

func TestAutoRequestSOAP11FromJSONBody(t *testing.T) {
	p := newPolicy(t, phoneParams())
	mods := runRequest(t, p, requestCtx("POST", "/phone/v1/verify", "/verify", "application/json",
		`{"PhoneNumber":"0123456789","LicenseKey":"k","Extra":null}`))

	want := `<?xml version="1.0" encoding="UTF-8"?><soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/">` +
		`<soapenv:Body><tns:CheckPhoneNumber xmlns:tns="` + phoneNS + `">` +
		`<tns:PhoneNumber>0123456789</tns:PhoneNumber><tns:LicenseKey>k</tns:LicenseKey>` +
		`</tns:CheckPhoneNumber></soapenv:Body></soapenv:Envelope>`
	if string(mods.Body) != want {
		t.Fatalf("envelope mismatch\n got: %s\nwant: %s", mods.Body, want)
	}
	if mods.HeadersToSet["content-type"] != "text/xml; charset=utf-8" ||
		mods.HeadersToSet["soapaction"] != `"`+phoneAction+`"` {
		t.Fatalf("unexpected SOAP 1.1 headers: %v", mods.HeadersToSet)
	}
	if mods.Method == nil || *mods.Method != "POST" || mods.Path == nil || *mods.Path != "/phone/v1/phoneverify.asmx" {
		t.Fatalf("unexpected method/path rewrite: %v %v", mods.Method, mods.Path)
	}
}

func TestAutoRequestSOAP12Headers(t *testing.T) {
	params := phoneParams()
	params["soapVersion"] = "1.2"
	mods := runRequest(t, newPolicy(t, params), requestCtx("POST", "/phone/v1/verify", "/verify", "application/json", `{"PhoneNumber":"1"}`))
	if !strings.Contains(string(mods.Body), `xmlns:soapenv="http://www.w3.org/2003/05/soap-envelope"`) {
		t.Fatalf("expected the SOAP 1.2 namespace: %s", mods.Body)
	}
	if got := mods.HeadersToSet["content-type"]; got != `application/soap+xml; charset=utf-8; action="`+phoneAction+`"` {
		t.Fatalf("unexpected content type %q", got)
	}
	if _, ok := mods.HeadersToSet["soapaction"]; ok {
		t.Fatalf("SOAP 1.2 must not send a SOAPAction header")
	}

	params["soapAction"] = ""
	mods = runRequest(t, newPolicy(t, params), requestCtx("POST", "/phone/v1/verify", "/verify", "application/json", "{}"))
	if got := mods.HeadersToSet["content-type"]; got != "application/soap+xml; charset=utf-8" {
		t.Fatalf("unexpected content type without action %q", got)
	}
}

func TestAutoRequestFromPathAndQuery(t *testing.T) {
	params := phoneParams()
	params["request"] = map[string]interface{}{"parameters": []interface{}{
		map[string]interface{}{"element": "PhoneNumber", "from": "path", "name": "number", "required": true},
		map[string]interface{}{"element": "LicenseKey", "from": "query", "name": "key"},
		map[string]interface{}{"element": "Locale", "from": "query", "name": "locale"},
	}}
	mods := runRequest(t, newPolicy(t, params), requestCtx("GET", "/phone/v1/phones/%2B94%20771?key=a%26b", "/phones/{number}", "application/json", "{}"))

	body := string(mods.Body)
	if !strings.Contains(body, `<tns:PhoneNumber>+94 771</tns:PhoneNumber><tns:LicenseKey>a&amp;b</tns:LicenseKey></tns:CheckPhoneNumber>`) {
		t.Fatalf("parameters not mapped in order or not escaped: %s", body)
	}
	if strings.Contains(body, "Locale") {
		t.Fatalf("absent optional parameter must be omitted: %s", body)
	}
	if *mods.Method != "POST" || *mods.Path != "/phone/v1/phoneverify.asmx" {
		t.Fatalf("unexpected rewrite %s %s", *mods.Method, *mods.Path)
	}
}

func TestAutoRequestNestedArraysWrappedAndUnqualified(t *testing.T) {
	params := map[string]interface{}{
		"backendPath": "/orders",
		"operation":   map[string]interface{}{"name": "PlaceOrder", "namespace": "urn:orders", "qualifyChildElements": false},
	}
	body := `{"PlaceOrder":{"customer":{"id":7,"vip":true},"item":[{"sku":"a"},{"sku":"b"}],"note":"x<y & \"z\""}}`
	mods := runRequest(t, newPolicy(t, params), requestCtx("POST", "/orders", "", "application/vnd.api+json", body))
	want := `<tns:PlaceOrder xmlns:tns="urn:orders"><customer><id>7</id><vip>true</vip></customer>` +
		`<item><sku>a</sku></item><item><sku>b</sku></item><note>x&lt;y &amp; &#34;z&#34;</note></tns:PlaceOrder>`
	if !strings.Contains(string(mods.Body), want) {
		t.Fatalf("unexpected content\n got: %s\nwant: %s", mods.Body, want)
	}
}

func TestAutoRequestWithoutNamespace(t *testing.T) {
	params := map[string]interface{}{"backendPath": "/svc", "operation": map[string]interface{}{"name": "Ping"}}
	mods := runRequest(t, newPolicy(t, params), requestCtx("POST", "/svc/ping", "", "application/json", `{"a":"1"}`))
	if !strings.Contains(string(mods.Body), `<soapenv:Body><Ping><a>1</a></Ping></soapenv:Body>`) {
		t.Fatalf("unexpected content: %s", mods.Body)
	}
	if *mods.Path != "/svc" {
		t.Fatalf("expected the backend path alone when no API context matches, got %s", *mods.Path)
	}
}

func TestAutoRequestRejections(t *testing.T) {
	required := phoneParams()
	required["request"] = map[string]interface{}{"parameters": []interface{}{
		map[string]interface{}{"element": "LicenseKey", "from": "query", "name": "key", "required": true},
	}}
	cases := []struct {
		name     string
		params   map[string]interface{}
		ctx      *policy.RequestContext
		status   int
		code     string
		faultTyp string
	}{
		{"wrong content type", phoneParams(), requestCtx("POST", "/p", "", "text/plain", `{"a":1}`), 415, policy.FaultCodeInvalidRequestHeader, policy.FaultTypeValidation},
		{"no body", phoneParams(), requestCtx("GET", "/p", "", "", ""), 400, policy.FaultCodeInvalidRequestBody, policy.FaultTypeValidation},
		{"empty body", phoneParams(), requestCtx("POST", "/p", "", "application/json", "  "), 400, policy.FaultCodeInvalidRequestBody, policy.FaultTypeValidation},
		{"invalid JSON", phoneParams(), requestCtx("POST", "/p", "", "application/json", `{"a":`), 400, policy.FaultCodeInvalidRequestBody, policy.FaultTypeValidation},
		{"trailing data", phoneParams(), requestCtx("POST", "/p", "", "application/json", `{"a":1} {"b":2}`), 400, policy.FaultCodeInvalidRequestBody, policy.FaultTypeValidation},
		{"null body", phoneParams(), requestCtx("POST", "/p", "", "application/json", `null`), 400, policy.FaultCodeInvalidRequestBody, policy.FaultTypeValidation},
		{"array body", phoneParams(), requestCtx("POST", "/p", "", "application/json", `[1,2]`), 400, policy.FaultCodeInvalidRequestBody, policy.FaultTypeValidation},
		{"invalid key", phoneParams(), requestCtx("POST", "/p", "", "application/json", `{"bad key":1}`), 400, policy.FaultCodeInvalidRequestBody, policy.FaultTypeValidation},
		{"markup key", phoneParams(), requestCtx("POST", "/p", "", "application/json", `{"a><script":1}`), 400, policy.FaultCodeInvalidRequestBody, policy.FaultTypeValidation},
		{"nested array", phoneParams(), requestCtx("POST", "/p", "", "application/json", `{"a":[[1]]}`), 400, policy.FaultCodeInvalidRequestBody, policy.FaultTypeValidation},
		{"too deep", phoneParams(), requestCtx("POST", "/p", "", "application/json", strings.Repeat(`{"a":`, 200)+"1"+strings.Repeat("}", 200)), 400, policy.FaultCodeInvalidRequestBody, policy.FaultTypeValidation},
		{"missing required", required, requestCtx("GET", "/p", "", "application/json", "{}"), 400, policy.FaultCodeInvalidRequestURI, policy.FaultTypeValidation},
		{"bad query", phoneParams(), requestCtx("GET", "/p?a=%zz", "", "application/json", "{}"), 400, policy.FaultCodeInvalidRequestURI, policy.FaultTypeValidation},
		{"bad path escape", phoneParams(), requestCtx("GET", "/phones/%zz", "/phones/{n}", "application/json", "{}"), 400, policy.FaultCodeInvalidRequestURI, policy.FaultTypeValidation},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resp := runRejectedRequest(t, newPolicy(t, tc.params), tc.ctx)
			if resp.StatusCode != tc.status || resp.Fault.Code != tc.code || resp.Fault.Type != tc.faultTyp {
				t.Fatalf("got status %d fault %+v", resp.StatusCode, resp.Fault)
			}
			var body map[string]string
			if err := json.Unmarshal(resp.Body, &body); err != nil || body["message"] == "" {
				t.Fatalf("expected a JSON error body, got %s", resp.Body)
			}
		})
	}
}

// ─── request: template mode ─────────────────────────────────────────────────

func TestTemplateRequest(t *testing.T) {
	params := map[string]interface{}{
		"soapAction":  "urn:getQuote",
		"backendPath": "/quotes",
		"request": map[string]interface{}{
			"mode": "template",
			"template": `<q:GetQuote xmlns:q="urn:quotes" region="[[query.region]]">` +
				`<q:Symbol>[[ path.symbol ]]</q:Symbol><q:First>[[body.items.0.name]]</q:First>` +
				`<q:Qty>[[body.qty]]</q:Qty><q:Flag>[[body.flag]]</q:Flag><q:Missing>[[body.nope.deeper]]</q:Missing>` +
				`<q:OutOfRange>[[body.items.9.name]]</q:OutOfRange></q:GetQuote>`,
			"headerTemplate": `<h:Auth xmlns:h="urn:h">[[query.token]]</h:Auth>`,
		},
	}
	ctx := requestCtx("POST", "/quotes/v1/quotes/WSO2?region=%22eu%22&token=t%3Cx", "/quotes/{symbol}", "application/json",
		`{"items":[{"name":"<a>&"}],"qty":3,"flag":false}`)
	mods := runRequest(t, newPolicy(t, params), ctx)
	body := string(mods.Body)

	for _, want := range []string{
		`<soapenv:Header><h:Auth xmlns:h="urn:h">t&lt;x</h:Auth></soapenv:Header>`,
		`region="&#34;eu&#34;"`,
		`<q:Symbol>WSO2</q:Symbol><q:First>&lt;a&gt;&amp;</q:First><q:Qty>3</q:Qty><q:Flag>false</q:Flag>`,
		`<q:Missing></q:Missing><q:OutOfRange></q:OutOfRange>`,
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("expected %q in\n%s", want, body)
		}
	}
}

func TestTemplateRequestWithEmptyObjectAndNonScalar(t *testing.T) {
	params := map[string]interface{}{
		"backendPath": "/items",
		"request":     map[string]interface{}{"mode": "template", "template": `<Get>[[path.id]]</Get>`},
	}
	mods := runRequest(t, newPolicy(t, params), requestCtx("GET", "/items/42", "/items/{id}", "application/json", "{}"))
	if !strings.Contains(string(mods.Body), "<Get>42</Get>") {
		t.Fatalf("unexpected body %s", mods.Body)
	}

	params["request"] = map[string]interface{}{"mode": "template", "template": `<Get>[[body.obj]]</Get>`}
	resp := runRejectedRequest(t, newPolicy(t, params), requestCtx("POST", "/items", "", "application/json", `{"obj":{"a":1}}`))
	if resp.StatusCode != 400 || resp.Fault.Code != policy.FaultCodeInvalidRequestBody {
		t.Fatalf("expected a body rejection, got %d %+v", resp.StatusCode, resp.Fault)
	}
}

// ─── response ───────────────────────────────────────────────────────────────

func TestResponseUnwrapsAndConverts(t *testing.T) {
	p := newPolicy(t, phoneParams())
	xmlBody := envelope11(`<CheckPhoneNumberResponse xmlns="` + phoneNS + `" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">` +
		`<CheckPhoneNumberResult><Valid>true</Valid><Number>0123</Number><Carrier xsi:nil="true"/>` +
		`<Tag kind="a">x</Tag><Tag>y</Tag><Empty/></CheckPhoneNumberResult></CheckPhoneNumberResponse>`)
	mods := runResponse(t, p, responseCtx(200, "text/xml; charset=utf-8", xmlBody))
	assertJSON(t, mods.Body, `{"CheckPhoneNumberResult":{"Valid":"true","Number":"0123","Carrier":null,"Tag":[{"@kind":"a","#text":"x"},"y"],"Empty":""}}`)
	if mods.StatusCode != nil || mods.IsFault || mods.HeadersToSet["content-type"] != "application/json" {
		t.Fatalf("unexpected success response: %+v", mods)
	}
}

func TestResponseNilForms(t *testing.T) {
	p := newPolicy(t, phoneParams())
	xmlBody := envelope11(`<R xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">` +
		`<A xsi:nil="true"/><B xsi:nil=" 1 "/><C xsi:nil="false"/><D xsi:nil="0">v</D></R>`)
	mods := runResponse(t, p, responseCtx(200, "text/xml", xmlBody))
	assertJSON(t, mods.Body, `{"R":{"A":null,"B":null,"C":"","D":"v"}}`)
}

func TestResponseKeepsLeafWhitespace(t *testing.T) {
	p := newPolicy(t, phoneParams())
	xmlBody := envelope11("<GetResponse>\n  <Name> A </Name>\n  <Tag kind=\"k\"> B </Tag>\n  <Blank>  </Blank>\n  <Box>\n    <In>1</In>\n  </Box>\n</GetResponse>")
	mods := runResponse(t, p, responseCtx(200, "text/xml", xmlBody))
	assertJSON(t, mods.Body, `{"Name":" A ","Tag":{"@kind":"k","#text":" B "},"Blank":"  ","Box":{"In":"1"}}`)
}

func TestResponsePreservesMixedTextWithXMLSpace(t *testing.T) {
	p := newPolicy(t, phoneParams())
	xmlBody := envelope11(`<R><Value xml:space="preserve"> A <Child/> B </Value>` +
		`<Plain> A <Child/> B </Plain>` +
		`<Outer xml:space="preserve"><Inner> C <X/></Inner><Reset xml:space="default"> D <X/></Reset></Outer></R>`)
	mods := runResponse(t, p, responseCtx(200, "text/xml", xmlBody))
	assertJSON(t, mods.Body, `{"R":{"Value":{"Child":"","#text":" A  B "},"Plain":{"Child":"","#text":"A  B"},`+
		`"Outer":{"Inner":{"X":"","#text":" C "},"Reset":{"X":"","#text":"D"}}}}`)
}

func TestResponseOptions(t *testing.T) {
	params := phoneParams()
	params["soapVersion"] = "1.2"
	params["response"] = map[string]interface{}{"unwrapResponseElement": false, "inferTypes": true, "arrayElements": []interface{}{"Item"}}
	p := newPolicy(t, params)
	xmlBody := envelope12(`<r:QuoteResponse xmlns:r="urn:q"><r:Item>1.50</r:Item><r:Ok>false</r:Ok><r:Id>007</r:Id><r:N>-12</r:N></r:QuoteResponse>`)
	mods := runResponse(t, p, responseCtx(200, "application/soap+xml", xmlBody))
	assertJSON(t, mods.Body, `{"QuoteResponse":{"Item":[1.50],"Ok":false,"Id":"007","N":-12}}`)
}

func TestResponseEmptyBodies(t *testing.T) {
	p := newPolicy(t, phoneParams())
	assertJSON(t, runResponse(t, p, responseCtx(200, "text/xml", envelope11(""))).Body, `{}`)
	assertJSON(t, runResponse(t, p, responseCtx(202, "text/xml", "")).Body, `{}`)
	if mods := runResponse(t, p, responseCtx(503, "text/xml", "")); mods.Body != nil || mods.IsFault {
		t.Fatalf("an empty error response must pass through: %+v", mods)
	}
	// A non-Response element is wrapped under its own name even with unwrapping on.
	assertJSON(t, runResponse(t, p, responseCtx(200, "text/xml", envelope11(`<Ack>ok</Ack>`))).Body, `{"Ack":"ok"}`)
}

func TestResponseNonXMLErrorPassesThrough(t *testing.T) {
	p := newPolicy(t, phoneParams())
	mods := runResponse(t, p, responseCtx(503, "text/html", "<html>busy</html>"))
	if mods.Body != nil || mods.StatusCode != nil || mods.IsFault {
		t.Fatalf("a non-SOAP backend error must pass through untouched: %+v", mods)
	}
}

func TestResponseConversionFailures(t *testing.T) {
	params := phoneParams()
	params["response"] = map[string]interface{}{"maxBodyBytes": 4096}
	p := newPolicy(t, params)
	cases := map[string]*policy.ResponseContext{
		"non-XML success": responseCtx(200, "application/json", `{"a":1}`),
		"oversized":       responseCtx(200, "text/xml", envelope11("<A>"+strings.Repeat("x", 5000)+"</A>")),
		"doctype": responseCtx(200, "text/xml", `<!DOCTYPE r [<!ENTITY e SYSTEM "file:///etc/passwd">]>`+
			envelope11("<A>&e;</A>")),
		"lowercase doctype": responseCtx(200, "text/xml", `<!doctype r>`+envelope11("<A/>")),
		"malformed":         responseCtx(200, "text/xml", envelope11("<A>")),
		"not an envelope":   responseCtx(200, "text/xml", `<A/>`),
		"wrong envelope ns": responseCtx(200, "text/xml", `<s:Envelope xmlns:s="urn:x"><s:Body/></s:Envelope>`),
		"no body":           responseCtx(200, "text/xml", `<s:Envelope xmlns:s="`+soap11EnvelopeNS+`"><s:Header/></s:Envelope>`),
		"too deep":          responseCtx(200, "text/xml", envelope11(strings.Repeat("<a>", 200)+strings.Repeat("</a>", 200))),
		"text only":         responseCtx(200, "text/xml", `<?xml version="1.0"?>`),
	}
	for name, ctx := range cases {
		t.Run(name, func(t *testing.T) {
			mods := runResponse(t, p, ctx)
			if mods.StatusCode == nil || *mods.StatusCode != 502 || !mods.IsFault || mods.Fault == nil ||
				mods.Fault.Code != policy.FaultCodeMediationFailed || mods.Fault.Type != policy.FaultTypeMediation ||
				mods.Fault.Direction != policy.DirectionResponse {
				t.Fatalf("expected a declared 502 mediation fault, got %+v", mods)
			}
			if strings.Contains(string(mods.Body), "passwd") || strings.Contains(string(mods.Body), "bytes") {
				t.Fatalf("client body must stay generic: %s", mods.Body)
			}
		})
	}
}

func TestResponseFaults(t *testing.T) {
	soap11Fault := func(code string) string {
		return envelope11(`<soap:Fault><faultcode>soap:` + code + `</faultcode><faultstring>Invalid licence key at db01.internal</faultstring>` +
			`<detail><e:Err xmlns:e="urn:e"><e:Id>42</e:Id></e:Err></detail></soap:Fault>`)
	}
	soap12Fault := func(code string) string {
		return envelope12(`<env:Fault><env:Code><env:Value>env:` + code + `</env:Value></env:Code>` +
			`<env:Reason><env:Text xml:lang="en">Boom</env:Text></env:Reason></env:Fault>`)
	}
	cases := []struct {
		name   string
		body   string
		status int
		code   string
	}{
		{"1.1 client", soap11Fault("Client"), 400, "soap:Client"},
		{"1.1 client subcode", soap11Fault("Client.Authentication"), 400, "soap:Client.Authentication"},
		{"1.1 server", soap11Fault("Server"), 502, "soap:Server"},
		{"1.2 sender", soap12Fault("Sender"), 400, "env:Sender"},
		{"1.2 receiver", soap12Fault("Receiver"), 502, "env:Receiver"},
	}
	p := newPolicy(t, phoneParams())
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			mods := runResponse(t, p, responseCtx(500, "text/xml", tc.body))
			if mods.StatusCode == nil || *mods.StatusCode != tc.status {
				t.Fatalf("expected status %d, got %v", tc.status, mods.StatusCode)
			}
			if !mods.IsFault || mods.Fault.Code != policy.FaultCodeMediationFailed || mods.Fault.Type != policy.FaultTypeMediation ||
				mods.Fault.Direction != policy.DirectionResponse || mods.Fault.Policy != "" {
				t.Fatalf("unexpected fault %+v", mods.Fault)
			}
			if !strings.Contains(mods.Fault.Description, tc.code) {
				t.Fatalf("description should carry the fault code: %q", mods.Fault.Description)
			}
			assertJSON(t, mods.Body, `{"error":"SOAP Fault","message":"The backend service returned a fault."}`)
		})
	}
}

func TestResponseFaultDetailsExposedWhenEnabled(t *testing.T) {
	params := phoneParams()
	params["faults"] = map[string]interface{}{"exposeFaultDetails": true, "serverFaultStatus": 500}
	p := newPolicy(t, params)
	body := envelope11(`<soap:Fault><faultcode>soap:Server</faultcode><faultstring>Boom</faultstring>` +
		`<detail><e:Err xmlns:e="urn:e"><e:Id>42</e:Id></e:Err></detail></soap:Fault>`)
	mods := runResponse(t, p, responseCtx(500, "text/xml", body))
	if *mods.StatusCode != 500 {
		t.Fatalf("expected the configured status, got %d", *mods.StatusCode)
	}
	assertJSON(t, mods.Body, `{"error":"SOAP Fault","message":"The backend service returned a fault.","faultCode":"soap:Server","faultString":"Boom","detail":{"Err":{"Id":"42"}}}`)
}

func TestFaultDescriptionIsBounded(t *testing.T) {
	f := soapFault{code: "soap:Server", reason: strings.Repeat("x", 2000)}
	if len(f.description()) > maxFaultDescription {
		t.Fatalf("description not truncated: %d", len(f.description()))
	}
}

// ─── helpers under test ─────────────────────────────────────────────────────

func TestExtractPathParams(t *testing.T) {
	got, err := extractPathParams("/orders/{id}/items/{item}", "/shop/v1/orders/7/items/a%2Fb")
	if err != nil || got["id"] != "7" || got["item"] != "a/b" {
		t.Fatalf("unexpected params %v %v", got, err)
	}
	if got, _ := extractPathParams("/orders/{id}", "/x"); len(got) != 0 {
		t.Fatalf("a shorter path must not match: %v", got)
	}
	if got, _ := extractPathParams("/orders", "/orders"); len(got) != 0 {
		t.Fatalf("a template without parameters yields none: %v", got)
	}
}

func TestBackendRequestPath(t *testing.T) {
	cases := []struct{ ctx, path, backend, want string }{
		{"/phone/v1", "/phone/v1/verify", "/", "/phone/v1/"},
		{"/phone/v1/", "/phone/v1/verify", "/svc.asmx", "/phone/v1/svc.asmx"},
		{"phone", "/phone/verify", "/svc", "/phone/svc"},
		{"", "/verify", "/svc", "/svc"},
		{"/other", "/phone/verify", "/svc", "/svc"},
	}
	for _, c := range cases {
		if got := backendRequestPath(c.ctx, c.path, c.backend); got != c.want {
			t.Errorf("backendRequestPath(%q,%q,%q) = %q, want %q", c.ctx, c.path, c.backend, got, c.want)
		}
	}
}

func TestContentTypeHelpers(t *testing.T) {
	if !isJSONContentType("application/json; charset=utf-8") || !isJSONContentType("application/problem+json") || isJSONContentType("text/plain") {
		t.Fatal("isJSONContentType")
	}
	if !isXMLContentType("text/xml;charset=UTF-8") || !isXMLContentType("application/soap+xml") || isXMLContentType("text/html") {
		t.Fatal("isXMLContentType")
	}
	if firstHeader(nil, "x") != "" {
		t.Fatal("firstHeader(nil)")
	}
}

func TestIsJSONNumber(t *testing.T) {
	for s, want := range map[string]bool{"0": true, "12": true, "-3.5": true, "0.5": true, "1e3": true, "007": false, "-01": false, "abc": false, "": false, "NaN": false} {
		if isJSONNumber(s) != want {
			t.Errorf("isJSONNumber(%q) != %v", s, want)
		}
	}
}
