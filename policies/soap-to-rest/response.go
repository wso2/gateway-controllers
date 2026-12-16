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
	"strconv"
	"strings"
)

const (
	xsiNS = "http://www.w3.org/2001/XMLSchema-instance"
	// xmlNS is the namespace encoding/xml gives the reserved xml: prefix.
	xmlNS = "http://www.w3.org/XML/1998/namespace"
)

var doctypeMarker = []byte("<!doctype")

// xmlNode is a namespace-aware element tree built from the backend response.
type xmlNode struct {
	name     xml.Name
	attrs    []xml.Attr
	children []*xmlNode
	text     strings.Builder
	// preserveSpace is the effective xml:space="preserve", inherited from the
	// nearest ancestor that sets xml:space.
	preserveSpace bool
}

// xmlSpace returns the element's own xml:space setting, if it has one.
func xmlSpace(attrs []xml.Attr) (preserve, set bool) {
	for _, a := range attrs {
		if a.Name.Space == xmlNS && a.Name.Local == "space" {
			return strings.TrimSpace(a.Value) == "preserve", true
		}
	}
	return false, false
}

func (n *xmlNode) child(space, local string) *xmlNode {
	for _, c := range n.children {
		if c.name.Local == local && (space == "*" || c.name.Space == space) {
			return c
		}
	}
	return nil
}

// parseXML builds the element tree, refusing DOCTYPE declarations outright and
// failing closed past the depth or element budget. The caller has already
// bounded the input size.
func parseXML(data []byte) (*xmlNode, error) {
	if bytes.Contains(bytes.ToLower(data), doctypeMarker) {
		return nil, errors.New("response contains a DOCTYPE declaration")
	}
	dec := xml.NewDecoder(bytes.NewReader(data))
	dec.Strict = true
	b := &budget{remaining: maxConversionElements}

	var root *xmlNode
	var stack []*xmlNode
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("response is not well-formed XML: %w", err)
		}
		switch t := tok.(type) {
		case xml.StartElement:
			if len(stack) >= maxConversionDepth || !b.consume() {
				return nil, errTooComplex
			}
			node := &xmlNode{name: t.Name, attrs: t.Attr}
			if len(stack) > 0 {
				node.preserveSpace = stack[len(stack)-1].preserveSpace
			}
			if preserve, set := xmlSpace(t.Attr); set {
				node.preserveSpace = preserve
			}
			if len(stack) == 0 {
				if root != nil {
					return nil, errors.New("response has more than one root element")
				}
				root = node
			} else {
				parent := stack[len(stack)-1]
				parent.children = append(parent.children, node)
			}
			stack = append(stack, node)
		case xml.EndElement:
			stack = stack[:len(stack)-1]
		case xml.CharData:
			if len(stack) > 0 {
				stack[len(stack)-1].text.Write(t)
			}
		case xml.Directive:
			return nil, errors.New("response contains an XML declaration directive")
		}
	}
	if root == nil {
		return nil, errors.New("response contains no XML element")
	}
	return root, nil
}

// soapBody locates the first element inside soap:Body. A nil element with a
// nil error means the body was empty.
func soapBody(root *xmlNode) (payload *xmlNode, envelopeNS string, err error) {
	envelopeNS = root.name.Space
	if root.name.Local != "Envelope" || (envelopeNS != soap11EnvelopeNS && envelopeNS != soap12EnvelopeNS) {
		return nil, "", errors.New("response is not a SOAP envelope")
	}
	body := root.child(envelopeNS, "Body")
	if body == nil {
		return nil, "", errors.New("SOAP envelope has no Body")
	}
	if len(body.children) == 0 {
		return nil, envelopeNS, nil
	}
	return body.children[0], envelopeNS, nil
}

// ─── JSON rendering ─────────────────────────────────────────────────────────

type jsonWriter struct {
	buf           bytes.Buffer
	arrayElements map[string]bool
	inferTypes    bool
}

func (w *jsonWriter) writeString(s string) {
	encoded, _ := json.Marshal(s)
	w.buf.Write(encoded)
}

func (w *jsonWriter) writeScalar(s string) {
	if w.inferTypes {
		switch {
		case s == "true" || s == "false":
			w.buf.WriteString(s)
			return
		case isJSONNumber(s):
			w.buf.WriteString(s)
			return
		}
	}
	w.writeString(s)
}

// isJSONNumber reports whether s is already a canonical JSON number. Values
// with leading zeros ("0123") stay strings: they are identifiers, not numbers.
func isJSONNumber(s string) bool {
	if s == "" || !json.Valid([]byte(s)) {
		return false
	}
	if _, err := strconv.ParseFloat(s, 64); err != nil {
		return false
	}
	digits := strings.TrimPrefix(s, "-")
	return !(len(digits) > 1 && digits[0] == '0' && digits[1] != '.')
}

func isNil(n *xmlNode) bool {
	for _, a := range n.attrs {
		if a.Name.Space == xsiNS && a.Name.Local == "nil" {
			// xsd:boolean spells true as "true" or "1".
			v := strings.TrimSpace(a.Value)
			return v == "true" || v == "1"
		}
	}
	return false
}

// dataAttrs returns the attributes that carry data: namespace declarations,
// xsi:* typing hints and xml:space are XML plumbing, not part of the payload.
func dataAttrs(n *xmlNode) []xml.Attr {
	var out []xml.Attr
	for _, a := range n.attrs {
		if a.Name.Space == "xmlns" || (a.Name.Space == "" && a.Name.Local == "xmlns") || a.Name.Space == xsiNS ||
			(a.Name.Space == xmlNS && a.Name.Local == "space") {
			continue
		}
		out = append(out, a)
	}
	return out
}

// writeNode writes an element's value: null for xsi:nil, a scalar for a text
// leaf, otherwise an object with "@attr" members, child members (repeated
// children become arrays) and "#text" for mixed content.
//
// A leaf's text is its value and is kept verbatim, leading and trailing
// whitespace included. Text beside child elements is usually indentation, so
// it is trimmed there and dropped when nothing else remains, unless
// xml:space="preserve" applies to the element.
func (w *jsonWriter) writeNode(n *xmlNode) {
	if isNil(n) {
		w.buf.WriteString("null")
		return
	}
	attrs := dataAttrs(n)
	text := n.text.String()
	if len(n.children) > 0 {
		if n.preserveSpace {
			if strings.TrimSpace(text) == "" {
				text = "" // indentation only, even under preserve
			}
		} else {
			text = strings.TrimSpace(text)
		}
	}
	if len(n.children) == 0 && len(attrs) == 0 {
		w.writeScalar(text)
		return
	}

	w.buf.WriteByte('{')
	first := true
	member := func(key string) {
		if !first {
			w.buf.WriteByte(',')
		}
		first = false
		w.writeString(key)
		w.buf.WriteByte(':')
	}
	for _, a := range attrs {
		member("@" + a.Name.Local)
		w.writeScalar(a.Value)
	}
	w.writeChildren(n, member)
	if text != "" {
		member("#text")
		w.writeScalar(text)
	}
	w.buf.WriteByte('}')
}

// writeChildren groups children by local name in first-appearance order.
func (w *jsonWriter) writeChildren(n *xmlNode, member func(string)) {
	var order []string
	groups := map[string][]*xmlNode{}
	for _, c := range n.children {
		if _, seen := groups[c.name.Local]; !seen {
			order = append(order, c.name.Local)
		}
		groups[c.name.Local] = append(groups[c.name.Local], c)
	}
	for _, name := range order {
		group := groups[name]
		member(name)
		if len(group) == 1 && !w.arrayElements[name] {
			w.writeNode(group[0])
			continue
		}
		w.buf.WriteByte('[')
		for i, c := range group {
			if i > 0 {
				w.buf.WriteByte(',')
			}
			w.writeNode(c)
		}
		w.buf.WriteByte(']')
	}
}

// payloadJSON renders the first element of soap:Body. With unwrapping on, the
// operation's "<Name>Response" wrapper is dropped and its children become the
// top-level object.
func (c *config) payloadJSON(payload *xmlNode) []byte {
	w := &jsonWriter{arrayElements: c.arrayElements, inferTypes: c.inferTypes}
	if payload == nil {
		return []byte("{}")
	}
	if c.unwrapResponseElement && strings.HasSuffix(payload.name.Local, "Response") &&
		len(dataAttrs(payload)) == 0 && strings.TrimSpace(payload.text.String()) == "" && !isNil(payload) {
		w.buf.WriteByte('{')
		first := true
		w.writeChildren(payload, func(key string) {
			if !first {
				w.buf.WriteByte(',')
			}
			first = false
			w.writeString(key)
			w.buf.WriteByte(':')
		})
		w.buf.WriteByte('}')
		return w.buf.Bytes()
	}
	w.buf.WriteByte('{')
	w.writeString(payload.name.Local)
	w.buf.WriteByte(':')
	w.writeNode(payload)
	w.buf.WriteByte('}')
	return w.buf.Bytes()
}

// ─── faults ─────────────────────────────────────────────────────────────────

type soapFault struct {
	code   string
	reason string
	detail *xmlNode
}

func isFault(payload *xmlNode, envelopeNS string) bool {
	return payload != nil && payload.name.Local == "Fault" && payload.name.Space == envelopeNS
}

// extractFault reads a SOAP 1.1 fault (faultcode/faultstring/detail,
// unqualified) or a SOAP 1.2 fault (Code/Value, Reason/Text, Detail, in the
// envelope namespace).
func extractFault(fault *xmlNode, envelopeNS string) soapFault {
	var f soapFault
	if envelopeNS == soap12EnvelopeNS {
		if code := fault.child(envelopeNS, "Code"); code != nil {
			if v := code.child(envelopeNS, "Value"); v != nil {
				f.code = strings.TrimSpace(v.text.String())
			}
		}
		if reason := fault.child(envelopeNS, "Reason"); reason != nil {
			if t := reason.child(envelopeNS, "Text"); t != nil {
				f.reason = strings.TrimSpace(t.text.String())
			}
		}
		f.detail = fault.child(envelopeNS, "Detail")
		return f
	}
	if c := fault.child("*", "faultcode"); c != nil {
		f.code = strings.TrimSpace(c.text.String())
	}
	if s := fault.child("*", "faultstring"); s != nil {
		f.reason = strings.TrimSpace(s.text.String())
	}
	f.detail = fault.child("*", "detail")
	return f
}

// isClientFault reports whether the fault blames the caller: SOAP 1.1
// "Client" (including dotted subcodes such as Client.Authentication) or SOAP
// 1.2 "Sender".
func (f soapFault) isClientFault() bool {
	code := f.code
	if i := strings.LastIndex(code, ":"); i >= 0 {
		code = code[i+1:]
	}
	code, _, _ = strings.Cut(code, ".")
	return code == "Client" || code == "Sender"
}

func (c *config) faultBody(f soapFault) []byte {
	w := &jsonWriter{arrayElements: c.arrayElements, inferTypes: c.inferTypes}
	w.buf.WriteString(`{"error":"SOAP Fault","message":"The backend service returned a fault."`)
	if c.exposeFaultDetails {
		w.buf.WriteString(`,"faultCode":`)
		w.writeString(f.code)
		w.buf.WriteString(`,"faultString":`)
		w.writeString(f.reason)
		if f.detail != nil {
			w.buf.WriteString(`,"detail":`)
			w.writeNode(f.detail)
		}
	}
	w.buf.WriteByte('}')
	return w.buf.Bytes()
}

const maxFaultDescription = 512

func (f soapFault) description() string {
	d := fmt.Sprintf("backend SOAP fault: code=%q reason=%q", f.code, f.reason)
	if len(d) > maxFaultDescription {
		d = d[:maxFaultDescription]
	}
	return d
}
