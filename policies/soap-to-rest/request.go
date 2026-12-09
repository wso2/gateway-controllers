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
	"bytes"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/url"
	"strings"
)

const (
	// maxConversionDepth and maxConversionElements bound the work one request
	// or response can cause, independent of its byte size: a deeply nested or
	// very wide document costs far more to convert than it does to transmit.
	maxConversionDepth    = 128
	maxConversionElements = 100000

	envelopePrefix  = "soapenv"
	operationPrefix = "tns"
)

// requestError is a problem with the client's request, reported as a 4xx.
type requestError struct {
	kind    string
	message string
}

const (
	errBody   = "body"
	errURI    = "uri"
	errHeader = "header"
)

func (e *requestError) Error() string { return e.message }

var errTooComplex = fmt.Errorf("payload exceeds the maximum nesting depth (%d) or element count (%d)",
	maxConversionDepth, maxConversionElements)

// ─── ordered JSON ────────────────────────────────────────────────────────────

// orderedObject is a JSON object that keeps its keys in document order. SOAP
// operations usually declare their children as an xsd:sequence, so the order
// the client wrote the fields in is the order the backend expects them.
type orderedObject []objectMember

type objectMember struct {
	key   string
	value interface{}
}

func (o orderedObject) get(key string) interface{} {
	for _, m := range o {
		if m.key == key {
			return m.value
		}
	}
	return nil
}

type budget struct{ remaining int }

func (b *budget) consume() bool {
	if b.remaining <= 0 {
		return false
	}
	b.remaining--
	return true
}

// parseOrderedJSON decodes a JSON document into orderedObject, []interface{}
// and scalar values (string, json.Number, bool, nil), failing closed past the
// depth or element budget.
func parseOrderedJSON(data []byte) (interface{}, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	b := &budget{remaining: maxConversionElements}
	value, err := decodeValue(dec, 0, b)
	if err != nil {
		return nil, err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("unexpected data after the JSON value")
	}
	return value, nil
}

func decodeValue(dec *json.Decoder, depth int, b *budget) (interface{}, error) {
	if depth > maxConversionDepth || !b.consume() {
		return nil, errTooComplex
	}
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	switch v := tok.(type) {
	case json.Delim:
		switch v {
		case '{':
			obj := orderedObject{}
			for dec.More() {
				keyTok, err := dec.Token()
				if err != nil {
					return nil, err
				}
				key, _ := keyTok.(string)
				value, err := decodeValue(dec, depth+1, b)
				if err != nil {
					return nil, err
				}
				obj = append(obj, objectMember{key: key, value: value})
			}
			if _, err := dec.Token(); err != nil {
				return nil, err
			}
			return obj, nil
		case '[':
			arr := []interface{}{}
			for dec.More() {
				value, err := decodeValue(dec, depth+1, b)
				if err != nil {
					return nil, err
				}
				arr = append(arr, value)
			}
			if _, err := dec.Token(); err != nil {
				return nil, err
			}
			return arr, nil
		}
		return nil, fmt.Errorf("unexpected delimiter %q", v)
	default:
		return v, nil
	}
}

// scalarString renders a JSON scalar as element text.
func scalarString(v interface{}) (string, bool) {
	switch s := v.(type) {
	case string:
		return s, true
	case json.Number:
		return s.String(), true
	case bool:
		if s {
			return "true", true
		}
		return "false", true
	}
	return "", false
}

// ─── request parameters ─────────────────────────────────────────────────────

// extractPathParams matches the operation's path template against the end of
// the request path. Matching from the end keeps the result independent of how
// much of the API context and version prefix the engine reports in Path.
func extractPathParams(operationPath, requestPath string) (map[string]string, error) {
	params := map[string]string{}
	opPath := strings.Trim(operationPath, "/")
	if opPath == "" || !strings.Contains(opPath, "{") {
		return params, nil
	}
	opSegs := strings.Split(opPath, "/")
	reqSegs := strings.Split(strings.Trim(requestPath, "/"), "/")
	if len(reqSegs) < len(opSegs) {
		return params, nil
	}
	reqSegs = reqSegs[len(reqSegs)-len(opSegs):]
	for i, seg := range opSegs {
		if len(seg) < 3 || seg[0] != '{' || seg[len(seg)-1] != '}' {
			continue
		}
		value, err := url.PathUnescape(reqSegs[i])
		if err != nil {
			return nil, &requestError{kind: errURI, message: "request path contains an invalid escape sequence"}
		}
		params[seg[1:len(seg)-1]] = value
	}
	return params, nil
}

func splitPathAndQuery(raw string) (string, url.Values, error) {
	pathOnly, rawQuery, _ := strings.Cut(raw, "?")
	values, err := url.ParseQuery(rawQuery)
	if err != nil {
		return pathOnly, nil, &requestError{kind: errURI, message: "request query string is malformed"}
	}
	return pathOnly, values, nil
}

// backendRequestPath returns the API context followed by the backend path. The
// gateway's path-rewrite filter strips the API context again and appends what
// remains to the upstream URL's path, so the backend receives
// "<upstream path><backendPath>", as with request-rewrite.
func backendRequestPath(apiContext, pathOnly, backendPath string) string {
	base := strings.TrimSuffix(strings.TrimSpace(apiContext), "/")
	if base != "" && !strings.HasPrefix(base, "/") {
		base = "/" + base
	}
	if base == "" || !strings.HasPrefix(pathOnly, base) {
		base = ""
	}
	return base + backendPath
}

// ─── envelope construction ──────────────────────────────────────────────────

// soapRequest is everything the request phase needs to build the envelope.
type soapRequest struct {
	body       interface{}
	pathParams map[string]string
	query      url.Values
}

func (c *config) buildEnvelope(in soapRequest) ([]byte, error) {
	var header, content []byte
	var err error
	tplIn := templateInput{body: in.body, pathParams: in.pathParams, query: in.query}

	if c.headerTemplate != nil {
		if header, err = c.headerTemplate.render(tplIn); err != nil {
			return nil, err
		}
	}
	if c.mode == modeTemplate {
		content, err = c.bodyTemplate.render(tplIn)
	} else {
		content, err = c.buildAutoContent(in)
	}
	if err != nil {
		return nil, err
	}

	var buf bytes.Buffer
	buf.WriteString(`<?xml version="1.0" encoding="UTF-8"?>`)
	fmt.Fprintf(&buf, `<%s:Envelope xmlns:%s="%s">`, envelopePrefix, envelopePrefix, c.envelopeNamespace())
	if len(header) > 0 {
		fmt.Fprintf(&buf, "<%s:Header>", envelopePrefix)
		buf.Write(header)
		fmt.Fprintf(&buf, "</%s:Header>", envelopePrefix)
	}
	fmt.Fprintf(&buf, "<%s:Body>", envelopePrefix)
	buf.Write(content)
	fmt.Fprintf(&buf, "</%s:Body></%s:Envelope>", envelopePrefix, envelopePrefix)
	return buf.Bytes(), nil
}

// buildAutoContent writes the operation element: mapped parameters first, in
// the configured order, then the JSON body's fields in document order.
func (c *config) buildAutoContent(in soapRequest) ([]byte, error) {
	var fields orderedObject
	switch body := in.body.(type) {
	case nil:
	case orderedObject:
		fields = body
		// Accept the wrapped form {"<Operation>": {...}} as well, the shape the
		// legacy API Manager's generated sequences read from.
		if len(body) == 1 && body[0].key == c.operationName {
			if inner, ok := body[0].value.(orderedObject); ok {
				fields = inner
			}
		}
	default:
		return nil, &requestError{kind: errBody, message: "request body must be a JSON object"}
	}

	var buf bytes.Buffer
	opName := c.operationName
	childPrefix := ""
	if c.operationNamespace != "" {
		opName = operationPrefix + ":" + c.operationName
		if c.qualifyChildElements {
			childPrefix = operationPrefix + ":"
		}
		fmt.Fprintf(&buf, `<%s xmlns:%s="`, opName, operationPrefix)
		if err := xml.EscapeText(&buf, []byte(c.operationNamespace)); err != nil {
			return nil, err
		}
		buf.WriteString(`">`)
	} else {
		fmt.Fprintf(&buf, "<%s>", opName)
	}

	for _, m := range c.parameters {
		value, present := in.parameterValue(m)
		if !present {
			if m.required {
				return nil, &requestError{kind: errURI, message: fmt.Sprintf("required %s parameter %q is missing", m.from, m.name)}
			}
			continue
		}
		writeTextElement(&buf, childPrefix+m.element, value)
	}

	b := &budget{remaining: maxConversionElements}
	for _, f := range fields {
		if err := writeJSONField(&buf, childPrefix, f.key, f.value, 1, b); err != nil {
			return nil, err
		}
	}
	fmt.Fprintf(&buf, "</%s>", opName)
	return buf.Bytes(), nil
}

func (in soapRequest) parameterValue(m parameterMapping) (string, bool) {
	if m.from == sourcePath {
		v, ok := in.pathParams[m.name]
		return v, ok
	}
	values, ok := in.query[m.name]
	if !ok || len(values) == 0 {
		return "", false
	}
	return values[0], true
}

func writeTextElement(buf *bytes.Buffer, name, value string) {
	fmt.Fprintf(buf, "<%s>", name)
	_ = xml.EscapeText(buf, []byte(value))
	fmt.Fprintf(buf, "</%s>", name)
}

// writeJSONField writes one JSON member as XML: objects nest, arrays repeat the
// element, null omits it. Keys must already be valid element names; the
// policy rejects a key it would otherwise have to rewrite, rather than
// silently sending the backend a field the client did not name.
func writeJSONField(buf *bytes.Buffer, prefix, key string, value interface{}, depth int, b *budget) error {
	if depth > maxConversionDepth || !b.consume() {
		return errTooComplex
	}
	if !isNCName(key) {
		return &requestError{kind: errBody, message: fmt.Sprintf("request body field %q is not a valid XML element name", key)}
	}
	name := prefix + key
	switch v := value.(type) {
	case nil:
		return nil
	case orderedObject:
		fmt.Fprintf(buf, "<%s>", name)
		for _, m := range v {
			if err := writeJSONField(buf, prefix, m.key, m.value, depth+1, b); err != nil {
				return err
			}
		}
		fmt.Fprintf(buf, "</%s>", name)
	case []interface{}:
		for _, item := range v {
			if _, nested := item.([]interface{}); nested {
				return &requestError{kind: errBody, message: fmt.Sprintf("request body field %q contains a nested array, which has no XML representation", key)}
			}
			if err := writeJSONField(buf, prefix, key, item, depth+1, b); err != nil {
				return err
			}
		}
	default:
		s, _ := scalarString(v)
		writeTextElement(buf, name, s)
	}
	return nil
}

// soapHeaders returns the content type (and, for SOAP 1.1, the SOAPAction
// header) the backend expects for this SOAP version.
func (c *config) soapHeaders() map[string]string {
	if c.soapVersion == soapVersion12 {
		ct := "application/soap+xml; charset=utf-8"
		if c.soapAction != "" {
			ct += `; action="` + c.soapAction + `"`
		}
		return map[string]string{"content-type": ct}
	}
	return map[string]string{
		"content-type": "text/xml; charset=utf-8",
		"soapaction":   `"` + c.soapAction + `"`,
	}
}
