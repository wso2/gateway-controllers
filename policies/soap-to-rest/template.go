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
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
)

// A template is operator-supplied XML with [[source.name]] placeholders. The
// gateway controller renders policy parameters as Go templates, so {{ }} is
// not available to a policy; [[ ]] follows the prompt-template policy. It is
// not a template language: the only thing a placeholder can do is insert one
// XML-escaped value from an allowlisted source (body, path, query). There are
// no functions, conditionals or loops, so nothing in a template is ever
// evaluated against the runtime.

var (
	placeholderPattern = regexp.MustCompile(`\[\[(.*?)\]\]`)
	referencePattern   = regexp.MustCompile(`^(body|path|query)\.([A-Za-z0-9_\-]+(?:\.[A-Za-z0-9_\-]+)*)$`)
)

type reference struct {
	source string
	// path is the dotted lookup for body references (numeric segments index
	// arrays); for path and query references it holds the single parameter name.
	path []string
}

type templateSegment struct {
	literal string
	ref     *reference
}

type template struct {
	segments []templateSegment
	// usesBody reports whether any placeholder reads the request body, so a
	// template that does not can accept a request without a JSON body.
	usesBody bool
}

func compileTemplate(src string) (*template, error) {
	t := &template{}
	last := 0
	for _, loc := range placeholderPattern.FindAllStringSubmatchIndex(src, -1) {
		inner := strings.TrimSpace(src[loc[2]:loc[3]])
		match := referencePattern.FindStringSubmatch(inner)
		if match == nil {
			return nil, fmt.Errorf("unsupported placeholder [[%s]]: use [[body.<field>]], [[path.<name>]] or [[query.<name>]]", inner)
		}
		ref := &reference{source: match[1]}
		if ref.source == "body" {
			ref.path = strings.Split(match[2], ".")
			t.usesBody = true
		} else {
			if strings.Contains(match[2], ".") {
				return nil, fmt.Errorf("placeholder [[%s]]: %s parameters are referenced by a single name", inner, ref.source)
			}
			ref.path = []string{match[2]}
		}
		if loc[0] > last {
			t.segments = append(t.segments, templateSegment{literal: src[last:loc[0]]})
		}
		t.segments = append(t.segments, templateSegment{ref: ref})
		last = loc[1]
	}
	if last < len(src) {
		t.segments = append(t.segments, templateSegment{literal: src[last:]})
	}
	for _, seg := range t.segments {
		if seg.ref == nil && strings.Contains(seg.literal, "[[") {
			return nil, fmt.Errorf("unterminated or multi-line placeholder")
		}
	}
	if err := checkTemplateMarkup(t); err != nil {
		return nil, err
	}
	return t, nil
}

// placeholderSentinel stands in for every placeholder while the template is
// checked. It is a valid XML name as well as valid text, so a placeholder in an
// element or attribute name still parses and can be found and refused.
const placeholderSentinel = "soapToRestPlaceholder"

var errPlaceholderPosition = errors.New("placeholders are allowed only in element text and attribute values")

// checkTemplateMarkup renders the template with a sentinel value and confirms
// the result is well-formed XML content with no DOCTYPE, entity declaration or
// processing instruction, and that every placeholder sits where an escaped
// value is safe: element text or a quoted attribute value. In a name, a value
// would decide the markup; in a comment it would be lost; in CDATA its escaping
// would reach the backend as literal entity text.
func checkTemplateMarkup(t *template) error {
	var buf bytes.Buffer
	buf.WriteString("<root>")
	var preceding strings.Builder
	for _, seg := range t.segments {
		if seg.ref != nil {
			if insideCDATA(preceding.String()) {
				return errPlaceholderPosition
			}
			buf.WriteString(placeholderSentinel)
			continue
		}
		preceding.WriteString(seg.literal)
		buf.WriteString(seg.literal)
	}
	buf.WriteString("</root>")

	dec := xml.NewDecoder(&buf)
	dec.Strict = true
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("not well-formed XML: %w", err)
		}
		switch tk := tok.(type) {
		case xml.Directive:
			return fmt.Errorf("DOCTYPE and other declarations are not allowed")
		case xml.ProcInst:
			return fmt.Errorf("processing instructions are not allowed")
		case xml.Comment:
			if bytes.Contains(tk, []byte(placeholderSentinel)) {
				return errPlaceholderPosition
			}
		case xml.StartElement:
			if nameHasSentinel(tk.Name) {
				return errPlaceholderPosition
			}
			for _, a := range tk.Attr {
				if nameHasSentinel(a.Name) {
					return errPlaceholderPosition
				}
			}
		}
	}
}

func nameHasSentinel(n xml.Name) bool {
	return strings.Contains(n.Local, placeholderSentinel) || strings.Contains(n.Space, placeholderSentinel)
}

// insideCDATA reports whether the template text before a placeholder leaves a
// CDATA section open. It follows comments and CDATA sections in order, so a
// "<![CDATA[" inside a comment, or a "-->" inside CDATA, is plain content.
func insideCDATA(preceding string) bool {
	const (
		commentOpen, commentClose = "<!--", "-->"
		cdataOpen, cdataClose     = "<![CDATA[", "]]>"
	)
	inComment, inCDATA := false, false
	for i := 0; i < len(preceding); {
		rest := preceding[i:]
		switch {
		case inComment:
			if strings.HasPrefix(rest, commentClose) {
				inComment = false
				i += len(commentClose)
				continue
			}
		case inCDATA:
			if strings.HasPrefix(rest, cdataClose) {
				inCDATA = false
				i += len(cdataClose)
				continue
			}
		case strings.HasPrefix(rest, commentOpen):
			inComment = true
			i += len(commentOpen)
			continue
		case strings.HasPrefix(rest, cdataOpen):
			inCDATA = true
			i += len(cdataOpen)
			continue
		}
		i++
	}
	return inCDATA
}

// templateInput carries the values a template can reference.
type templateInput struct {
	body       interface{} // parsed JSON (orderedObject, []interface{}, scalars), nil if absent
	pathParams map[string]string
	query      map[string][]string
}

// render writes the template, XML-escaping every substituted value. A
// placeholder whose value is missing renders as an empty string.
func (t *template) render(in templateInput) ([]byte, error) {
	var buf bytes.Buffer
	for _, seg := range t.segments {
		if seg.ref == nil {
			buf.WriteString(seg.literal)
			continue
		}
		value, err := in.resolve(seg.ref)
		if err != nil {
			return nil, err
		}
		if err := xml.EscapeText(&buf, []byte(value)); err != nil {
			return nil, err
		}
	}
	return buf.Bytes(), nil
}

func (in templateInput) resolve(ref *reference) (string, error) {
	switch ref.source {
	case sourcePath:
		return in.pathParams[ref.path[0]], nil
	case sourceQuery:
		if values := in.query[ref.path[0]]; len(values) > 0 {
			return values[0], nil
		}
		return "", nil
	}

	current := in.body
	for _, key := range ref.path {
		switch node := current.(type) {
		case orderedObject:
			current = node.get(key)
		case []interface{}:
			idx, err := strconv.Atoi(key)
			if err != nil || idx < 0 || idx >= len(node) {
				current = nil
			} else {
				current = node[idx]
			}
		default:
			current = nil
		}
		if current == nil {
			return "", nil
		}
	}
	s, ok := scalarString(current)
	if !ok {
		return "", &requestError{
			kind:    errBody,
			message: fmt.Sprintf("request body field %q must be a string, number or boolean", strings.Join(ref.path, ".")),
		}
	}
	return s, nil
}
