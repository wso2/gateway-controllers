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
	"encoding/json"
	"fmt"
	"math"
	"strings"
)

const (
	soapVersion11 = "1.1"
	soapVersion12 = "1.2"

	soap11EnvelopeNS = "http://schemas.xmlsoap.org/soap/envelope/"
	soap12EnvelopeNS = "http://www.w3.org/2003/05/soap-envelope"

	modeAuto     = "auto"
	modeTemplate = "template"

	sourcePath  = "path"
	sourceQuery = "query"

	defaultClientFaultStatus = 400
	defaultServerFaultStatus = 502

	// defaultMaxResponseBodyBytes bounds the SOAP response the policy will parse.
	// Operators raise it through response.maxBodyBytes; the policy never parses
	// more than the configured ceiling.
	defaultMaxResponseBodyBytes = 10 << 20
)

// parameterMapping places one path or query parameter into the operation
// element in auto mode.
type parameterMapping struct {
	element  string
	from     string
	name     string
	required bool
}

// config is the validated, per-operation configuration of the policy.
type config struct {
	soapVersion string
	soapAction  string

	operationName        string
	operationNamespace   string
	qualifyChildElements bool

	backendPath string

	mode           string
	parameters     []parameterMapping
	bodyTemplate   *template
	headerTemplate *template

	unwrapResponseElement bool
	arrayElements         map[string]bool
	inferTypes            bool
	maxResponseBodyBytes  int

	clientFaultStatus  int
	serverFaultStatus  int
	exposeFaultDetails bool
}

func (c *config) envelopeNamespace() string {
	if c.soapVersion == soapVersion12 {
		return soap12EnvelopeNS
	}
	return soap11EnvelopeNS
}

// parseConfig validates the policy parameters. Every structural problem is
// reported here, at load time, so a misconfigured operation never reaches the
// request path.
func parseConfig(params map[string]interface{}) (*config, error) {
	cfg := &config{
		soapVersion:           soapVersion11,
		mode:                  modeAuto,
		qualifyChildElements:  true,
		unwrapResponseElement: true,
		arrayElements:         map[string]bool{},
		maxResponseBodyBytes:  defaultMaxResponseBodyBytes,
		clientFaultStatus:     defaultClientFaultStatus,
		serverFaultStatus:     defaultServerFaultStatus,
	}

	var err error
	if cfg.soapVersion, err = optionalString(params, "soapVersion", cfg.soapVersion); err != nil {
		return nil, err
	}
	if cfg.soapVersion != soapVersion11 && cfg.soapVersion != soapVersion12 {
		return nil, fmt.Errorf("soapVersion must be %q or %q", soapVersion11, soapVersion12)
	}

	if cfg.soapAction, err = optionalString(params, "soapAction", ""); err != nil {
		return nil, err
	}
	// The action is written into a header value, quoted. A quote or a control
	// character would let the configuration break out of that value.
	if strings.ContainsAny(cfg.soapAction, "\"\\") || containsControl(cfg.soapAction) {
		return nil, fmt.Errorf("soapAction must not contain quotes, backslashes or control characters")
	}

	// backendPath is required: the router appends it to the upstream URL's
	// path, so "/" would send the request to "<upstream path>/", which a SOAP
	// endpoint such as service.asmx does not answer.
	if cfg.backendPath, err = optionalString(params, "backendPath", ""); err != nil {
		return nil, err
	}
	if !strings.HasPrefix(cfg.backendPath, "/") || strings.ContainsAny(cfg.backendPath, "?#") ||
		containsControl(cfg.backendPath) || strings.Contains(cfg.backendPath, "..") {
		return nil, fmt.Errorf("backendPath is required and must be an absolute path without a query, fragment or '..' segment")
	}

	if err := parseOperation(params, cfg); err != nil {
		return nil, err
	}
	if err := parseRequest(params, cfg); err != nil {
		return nil, err
	}
	if err := parseResponse(params, cfg); err != nil {
		return nil, err
	}
	if err := parseFaults(params, cfg); err != nil {
		return nil, err
	}

	if cfg.mode == modeAuto && cfg.operationName == "" {
		return nil, fmt.Errorf("operation.name is required when request.mode is %q", modeAuto)
	}
	return cfg, nil
}

func parseOperation(params map[string]interface{}, cfg *config) error {
	op, err := optionalObject(params, "operation")
	if err != nil || op == nil {
		return err
	}
	if cfg.operationName, err = optionalString(op, "name", ""); err != nil {
		return err
	}
	if cfg.operationName != "" && !isNCName(cfg.operationName) {
		return fmt.Errorf("operation.name must be a valid XML element name")
	}
	if cfg.operationNamespace, err = optionalString(op, "namespace", ""); err != nil {
		return err
	}
	if containsControl(cfg.operationNamespace) {
		return fmt.Errorf("operation.namespace must not contain control characters")
	}
	if cfg.qualifyChildElements, err = optionalBool(op, "qualifyChildElements", cfg.qualifyChildElements); err != nil {
		return err
	}
	return nil
}

func parseRequest(params map[string]interface{}, cfg *config) error {
	req, err := optionalObject(params, "request")
	if err != nil || req == nil {
		return err
	}
	if cfg.mode, err = optionalString(req, "mode", cfg.mode); err != nil {
		return err
	}
	if cfg.mode != modeAuto && cfg.mode != modeTemplate {
		return fmt.Errorf("request.mode must be %q or %q", modeAuto, modeTemplate)
	}

	rawParams, err := optionalArray(req, "parameters")
	if err != nil {
		return err
	}
	seen := map[string]bool{}
	for i, raw := range rawParams {
		entry, ok := raw.(map[string]interface{})
		if !ok {
			return fmt.Errorf("request.parameters[%d] must be an object", i)
		}
		var m parameterMapping
		if m.element, err = optionalString(entry, "element", ""); err != nil {
			return err
		}
		if !isNCName(m.element) {
			return fmt.Errorf("request.parameters[%d].element must be a valid XML element name", i)
		}
		if seen[m.element] {
			return fmt.Errorf("request.parameters[%d].element %q is mapped more than once", i, m.element)
		}
		seen[m.element] = true
		if m.from, err = optionalString(entry, "from", ""); err != nil {
			return err
		}
		if m.from != sourcePath && m.from != sourceQuery {
			return fmt.Errorf("request.parameters[%d].from must be %q or %q", i, sourcePath, sourceQuery)
		}
		if m.name, err = optionalString(entry, "name", ""); err != nil {
			return err
		}
		if strings.TrimSpace(m.name) == "" {
			return fmt.Errorf("request.parameters[%d].name is required", i)
		}
		if m.required, err = optionalBool(entry, "required", false); err != nil {
			return err
		}
		cfg.parameters = append(cfg.parameters, m)
	}

	bodyTemplate, err := optionalString(req, "template", "")
	if err != nil {
		return err
	}
	headerTemplate, err := optionalString(req, "headerTemplate", "")
	if err != nil {
		return err
	}

	switch cfg.mode {
	case modeTemplate:
		if strings.TrimSpace(bodyTemplate) == "" {
			return fmt.Errorf("request.template is required when request.mode is %q", modeTemplate)
		}
		if len(cfg.parameters) > 0 {
			return fmt.Errorf("request.parameters apply to %q mode only; reference [[path.x]] or [[query.x]] in the template instead", modeAuto)
		}
		if cfg.bodyTemplate, err = compileTemplate(bodyTemplate); err != nil {
			return fmt.Errorf("request.template: %w", err)
		}
	case modeAuto:
		if bodyTemplate != "" {
			return fmt.Errorf("request.template applies to %q mode only", modeTemplate)
		}
	}

	if strings.TrimSpace(headerTemplate) != "" {
		if cfg.headerTemplate, err = compileTemplate(headerTemplate); err != nil {
			return fmt.Errorf("request.headerTemplate: %w", err)
		}
	}
	return nil
}

func parseResponse(params map[string]interface{}, cfg *config) error {
	resp, err := optionalObject(params, "response")
	if err != nil || resp == nil {
		return err
	}
	if cfg.unwrapResponseElement, err = optionalBool(resp, "unwrapResponseElement", cfg.unwrapResponseElement); err != nil {
		return err
	}
	if cfg.inferTypes, err = optionalBool(resp, "inferTypes", cfg.inferTypes); err != nil {
		return err
	}
	if cfg.maxResponseBodyBytes, err = optionalInt(resp, "maxBodyBytes", cfg.maxResponseBodyBytes); err != nil {
		return err
	}
	if cfg.maxResponseBodyBytes < 1 {
		return fmt.Errorf("response.maxBodyBytes must be positive")
	}
	names, err := optionalArray(resp, "arrayElements")
	if err != nil {
		return err
	}
	for i, raw := range names {
		name, ok := raw.(string)
		if !ok || !isNCName(name) {
			return fmt.Errorf("response.arrayElements[%d] must be a valid XML element name", i)
		}
		cfg.arrayElements[name] = true
	}
	return nil
}

func parseFaults(params map[string]interface{}, cfg *config) error {
	faults, err := optionalObject(params, "faults")
	if err != nil || faults == nil {
		return err
	}
	if cfg.clientFaultStatus, err = optionalInt(faults, "clientFaultStatus", cfg.clientFaultStatus); err != nil {
		return err
	}
	if cfg.serverFaultStatus, err = optionalInt(faults, "serverFaultStatus", cfg.serverFaultStatus); err != nil {
		return err
	}
	for name, status := range map[string]int{
		"faults.clientFaultStatus": cfg.clientFaultStatus,
		"faults.serverFaultStatus": cfg.serverFaultStatus,
	} {
		if status < 400 || status > 599 {
			return fmt.Errorf("%s must be an HTTP error status (400-599)", name)
		}
	}
	if cfg.exposeFaultDetails, err = optionalBool(faults, "exposeFaultDetails", cfg.exposeFaultDetails); err != nil {
		return err
	}
	return nil
}

// ─── parameter accessors ─────────────────────────────────────────────────────

func optionalString(m map[string]interface{}, key, def string) (string, error) {
	raw, ok := m[key]
	if !ok || raw == nil {
		return def, nil
	}
	s, ok := raw.(string)
	if !ok {
		return "", fmt.Errorf("%s must be a string", key)
	}
	return strings.TrimSpace(s), nil
}

func optionalBool(m map[string]interface{}, key string, def bool) (bool, error) {
	raw, ok := m[key]
	if !ok || raw == nil {
		return def, nil
	}
	b, ok := raw.(bool)
	if !ok {
		return false, fmt.Errorf("%s must be a boolean", key)
	}
	return b, nil
}

func optionalInt(m map[string]interface{}, key string, def int) (int, error) {
	raw, ok := m[key]
	if !ok || raw == nil {
		return def, nil
	}
	var f float64
	switch v := raw.(type) {
	case int:
		return v, nil
	case int64:
		f = float64(v)
	case float64:
		f = v
	case json.Number:
		parsed, err := v.Float64()
		if err != nil {
			return 0, fmt.Errorf("%s must be an integer", key)
		}
		f = parsed
	default:
		return 0, fmt.Errorf("%s must be an integer", key)
	}
	if f != math.Trunc(f) || f > math.MaxInt32 || f < math.MinInt32 {
		return 0, fmt.Errorf("%s must be an integer", key)
	}
	return int(f), nil
}

func optionalObject(m map[string]interface{}, key string) (map[string]interface{}, error) {
	raw, ok := m[key]
	if !ok || raw == nil {
		return nil, nil
	}
	obj, ok := raw.(map[string]interface{})
	if !ok {
		return nil, fmt.Errorf("%s must be an object", key)
	}
	return obj, nil
}

func optionalArray(m map[string]interface{}, key string) ([]interface{}, error) {
	raw, ok := m[key]
	if !ok || raw == nil {
		return nil, nil
	}
	arr, ok := raw.([]interface{})
	if !ok {
		return nil, fmt.Errorf("%s must be an array", key)
	}
	return arr, nil
}

func containsControl(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

// isNCName reports whether s is a valid unprefixed XML name. The check is
// deliberately ASCII-strict: SOAP element names in WSDLs are ASCII in practice,
// and a narrow rule keeps request JSON keys from producing surprising markup.
func isNCName(s string) bool {
	if s == "" {
		return false
	}
	for i, r := range s {
		switch {
		case r >= 'A' && r <= 'Z', r >= 'a' && r <= 'z', r == '_':
		case i > 0 && (r >= '0' && r <= '9' || r == '-' || r == '.'):
		default:
			return false
		}
	}
	return true
}
