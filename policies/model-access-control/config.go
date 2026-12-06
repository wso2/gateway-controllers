/*
 * Copyright (c) 2026, Choreo Labs LLC. (https://choreolabs.com).
 *
 * Choreo Labs licenses this file to you under the Apache License,
 * Version 2.0 (the "License"); you may not use this file except
 * in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing,
 * software distributed under the License is distributed on an
 * "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
 * KIND, either express or implied.  See the License for the
 * specific language governing permissions and limitations
 * under the License.
 */

package modelaccesscontrol

import (
	"fmt"
	"math"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Bounds on operator-supplied regular expressions. RE2 never backtracks, but every
// pattern runs on every request, so the count and the length are capped.
const (
	maxPatterns      = 50
	maxPatternLength = 512
)

type accessMode string

const (
	modeAllow accessMode = "allow"
	modeDeny  accessMode = "deny"
)

type missingModelAction string

const (
	missingModelDeny missingModelAction = "deny"
	missingModelSkip missingModelAction = "skip"
)

// maxModels bounds the listed model names.
const maxModels = 100

// A denied model with no fallback gets statusModelNotFound unless deniedStatusCode
// sets another status. Only client errors are allowed.
const (
	minDeniedStatus = 400
	maxDeniedStatus = 499
)

// config is the parsed, validated and compiled policy configuration. It is built once
// in GetPolicy and never written afterwards, so one instance can serve concurrent
// requests.
type config struct {
	access   accessConfig
	fallback *fallbackConfig
	// deniedStatus is the status of a denied model that has no fallback.
	deniedStatus int
}

type accessConfig struct {
	mode accessMode
	// models is keyed by normalizeKey of each configured name.
	models         map[string]struct{}
	patterns       []*regexp.Regexp
	onMissingModel missingModelAction
}

type patternMapping struct {
	re *regexp.Regexp
	to string
	// dynamic is true when to inserts capture groups, so the client's model decides
	// part of the target. Such a target is checked against the access rule.
	dynamic bool
}

// fallbackConfig sends a denied model to another model: the first matching mapping,
// else model. At least one of the two is set.
type fallbackConfig struct {
	mappings []patternMapping
	model    string
}

// parseConfig validates the policy settings. The gateway checks only the schema at
// deploy time, so an error here does not fail the deployment: the route gets no
// policy chain, and the gateway answers 500 to every request on it. Errors are kept
// for settings the policy cannot run with (a regular expression that does not
// compile, for example), never for ones it can safely read another way.
//
// Only the policy's own settings are read. Any other key, at any level, is ignored:
// the gateway controller merges provider-template values (requestModel, promptTokens
// and so on) into the settings of a per-operation attachment.
func parseConfig(params map[string]any) (*config, error) {
	access, err := parseAccess(params)
	if err != nil {
		return nil, err
	}
	fallback, err := parseFallback(params["fallback"])
	if err != nil {
		return nil, err
	}
	deniedStatus, err := parseDeniedStatus(params["deniedStatusCode"])
	if err != nil {
		return nil, err
	}
	return &config{access: access, fallback: fallback, deniedStatus: deniedStatus}, nil
}

func parseAccess(params map[string]any) (accessConfig, error) {
	cfg := accessConfig{mode: modeAllow, onMissingModel: missingModelDeny}

	// The mode is compared exactly: accepting "DENY" here could disagree with another
	// tool that reads the same configuration. The gateway does not apply schema
	// defaults, so a missing mode is allow.
	if raw, ok := params["mode"]; ok && raw != nil {
		mode, ok := raw.(string)
		if !ok || (accessMode(mode) != modeAllow && accessMode(mode) != modeDeny) {
			return cfg, fmt.Errorf("'mode' must be 'allow' or 'deny'")
		}
		cfg.mode = accessMode(mode)
	}

	models, err := parseModels(params["models"])
	if err != nil {
		return cfg, err
	}
	cfg.models = models

	if cfg.patterns, err = parseModelPatterns(params["modelPatterns"]); err != nil {
		return cfg, err
	}

	if raw, ok := params["onMissingModel"]; ok && raw != nil {
		action, ok := raw.(string)
		if !ok || (missingModelAction(action) != missingModelDeny && missingModelAction(action) != missingModelSkip) {
			return cfg, fmt.Errorf("'onMissingModel' must be 'deny' or 'skip'")
		}
		cfg.onMissingModel = missingModelAction(action)
	}
	return cfg, nil
}

// parseDeniedStatus reads deniedStatusCode: a whole number from 400 to 499. Anything
// else is an error. The gateway does not apply schema defaults, so a missing value is
// statusModelNotFound.
func parseDeniedStatus(raw any) (int, error) {
	if raw == nil {
		return statusModelNotFound, nil
	}
	status, ok := raw.(float64) // the policy engine passes JSON numbers as float64
	if !ok || status != math.Trunc(status) || status < minDeniedStatus || status > maxDeniedStatus {
		return 0, fmt.Errorf("'deniedStatusCode' must be an integer from %d to %d", minDeniedStatus, maxDeniedStatus)
	}
	return int(status), nil
}

func parseModels(raw any) (map[string]struct{}, error) {
	if raw == nil {
		return nil, fmt.Errorf("'models' is required")
	}
	list, ok := raw.([]any)
	if !ok {
		return nil, fmt.Errorf("'models' must be an array")
	}
	if len(list) == 0 || len(list) > maxModels {
		return nil, fmt.Errorf("'models' must contain 1 to %d models, got %d", maxModels, len(list))
	}
	models := make(map[string]struct{}, len(list))
	for i, item := range list {
		field := fmt.Sprintf("models[%d]", i)
		value, err := modelName(item, field)
		if err != nil {
			return nil, err
		}
		// Names that differ only in case or outer spaces are one model. They are not
		// an error: the gateway checks only the schema at deploy time, so an error here
		// would take the route down instead of failing the deployment.
		models[normalizeKey(value)] = struct{}{}
	}
	return models, nil
}

func parseModelPatterns(raw any) ([]*regexp.Regexp, error) {
	if raw == nil {
		return nil, nil
	}
	list, ok := raw.([]any)
	if !ok {
		return nil, fmt.Errorf("'modelPatterns' must be an array")
	}
	if len(list) > maxPatterns {
		return nil, fmt.Errorf("'modelPatterns' must contain at most %d entries, got %d", maxPatterns, len(list))
	}
	patterns := make([]*regexp.Regexp, 0, len(list))
	for i, item := range list {
		field := fmt.Sprintf("modelPatterns[%d]", i)
		value, err := nonBlankString(item, field)
		if err != nil {
			return nil, err
		}
		// Listed models ignore case, and so do model patterns: a deny-list pattern that
		// matched only one spelling could be bypassed on a provider whose model names
		// ignore case. A pattern can still opt out with (?-i).
		re, err := compileFullMatch("(?i)", value, field)
		if err != nil {
			return nil, err
		}
		patterns = append(patterns, re)
	}
	return patterns, nil
}

func parseFallback(raw any) (*fallbackConfig, error) {
	if raw == nil {
		return nil, nil
	}
	entry, ok := raw.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("'fallback' must be an object")
	}
	cfg := &fallbackConfig{}
	if rawModel, ok := entry["model"]; ok && rawModel != nil {
		model, err := modelName(rawModel, "fallback.model")
		if err != nil {
			return nil, err
		}
		cfg.model = model
	}
	if rawMappings, ok := entry["mappings"]; ok && rawMappings != nil {
		mappings, err := parseMappings(rawMappings)
		if err != nil {
			return nil, err
		}
		cfg.mappings = mappings
	}
	if cfg.model == "" && len(cfg.mappings) == 0 {
		return nil, fmt.Errorf("'fallback' must set 'model' or 'mappings'")
	}
	return cfg, nil
}

func parseMappings(raw any) ([]patternMapping, error) {
	list, ok := raw.([]any)
	if !ok {
		return nil, fmt.Errorf("'fallback.mappings' must be an array")
	}
	if len(list) == 0 || len(list) > maxPatterns {
		return nil, fmt.Errorf("'fallback.mappings' must contain 1 to %d entries, got %d", maxPatterns, len(list))
	}
	mappings := make([]patternMapping, 0, len(list))
	for i, item := range list {
		field := fmt.Sprintf("fallback.mappings[%d]", i)
		entry, ok := item.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("'%s' must be an object", field)
		}
		fromPattern, err := nonBlankString(entry["fromPattern"], field+".fromPattern")
		if err != nil {
			return nil, err
		}
		re, err := compileFullMatch("", fromPattern, field+".fromPattern")
		if err != nil {
			return nil, err
		}
		to, err := modelName(entry["to"], field+".to")
		if err != nil {
			return nil, err
		}
		dynamic, err := validateExpansion(re, to, field+".to")
		if err != nil {
			return nil, err
		}
		mappings = append(mappings, patternMapping{re: re, to: to, dynamic: dynamic})
	}
	return mappings, nil
}

// compileFullMatch compiles an operator expression so that it must match the whole
// model name. Without the anchors "gpt-4o" would also match "gpt-4o-preview" and
// silently widen an allow list; the non-capturing group keeps an alternation inside
// the expression from escaping them.
func compileFullMatch(flags, pattern, field string) (*regexp.Regexp, error) {
	// The limit applies to the pattern as configured, not to the flags added to it, and
	// counts characters as the schema's maxLength does.
	if n := utf8.RuneCountInString(pattern); n > maxPatternLength {
		return nil, fmt.Errorf("'%s' must be at most %d characters, got %d", field, maxPatternLength, n)
	}
	re, err := regexp.Compile(`^(?:` + flags + pattern + `)$`)
	if err != nil {
		return nil, fmt.Errorf("'%s' is not a valid RE2 expression: %w", field, err)
	}
	return re, nil
}

// captureRef matches what regexp.Expand reads after a '$': "$$", "${...}" (also an
// unterminated "${"), or the longest run of Unicode letters, digits and underscores,
// which is empty for a lone '$'.
var captureRef = regexp.MustCompile(`\$(\$|\{[^}]*\}?|[\p{L}\p{Nd}_]*)`)

// validateExpansion rejects a replacement that refers to a capture group the
// expression does not define (Go expands it to an empty string), or that has an empty
// or unterminated ${}. dynamic reports whether the replacement inserts any capture
// group. A capture that is empty for a given model (x-(.*) on "x-") is caught at
// request time as a configuration error.
func validateExpansion(re *regexp.Regexp, replacement, field string) (dynamic bool, err error) {
	for _, match := range captureRef.FindAllStringSubmatch(replacement, -1) {
		ref := match[1]
		switch {
		case ref == "" || ref == "$":
			// "$$" and a lone '$' are kept literally by regexp.Expand.
			continue
		case ref[0] == '{':
			if !strings.HasSuffix(ref, "}") {
				return false, fmt.Errorf("'%s' has an unterminated '${'", field)
			}
			if ref = ref[1 : len(ref)-1]; ref == "" {
				return false, fmt.Errorf("'%s' has an empty capture reference '${}'", field)
			}
		}
		dynamic = true
		if index := captureIndex(ref); index > re.NumSubexp() {
			return false, fmt.Errorf("'%s' references capture group $%s, but the expression has %d group(s)", field, ref, re.NumSubexp())
		} else if index < 0 && re.SubexpIndex(ref) < 0 {
			return false, fmt.Errorf("'%s' references capture group '%s', which the expression does not define", field, ref)
		}
	}
	return dynamic, nil
}

// captureIndex returns the group number a reference names, or -1 when regexp.Expand
// reads it as a group name: a reference with a non-digit, a leading zero ("01") or a
// number of 1e8 or more is a name.
func captureIndex(ref string) int {
	if ref == "" || (ref[0] == '0' && len(ref) > 1) {
		return -1
	}
	num := 0
	for i := 0; i < len(ref); i++ {
		if ref[i] < '0' || ref[i] > '9' || num >= 1e8 {
			return -1
		}
		num = num*10 + int(ref[i]-'0')
	}
	return num
}

// normalizeKey is the comparison key of listed model names.
func normalizeKey(value string) string {
	return strings.ToLower(strings.TrimSpace(value))
}

func nonBlankString(raw any, field string) (string, error) {
	if raw == nil {
		return "", fmt.Errorf("'%s' is required", field)
	}
	value, ok := raw.(string)
	if !ok {
		return "", fmt.Errorf("'%s' must be a string", field)
	}
	trimmed := strings.TrimSpace(value)
	if trimmed == "" {
		return "", fmt.Errorf("'%s' must not be empty", field)
	}
	return trimmed, nil
}

// modelName reads a configured model name: listed, fallback or mapping target. It
// must be valid UTF-8 without control or invisible characters or U+FFFD, and at most
// maxModelLength characters. These are the rules evaluate applies to a requested
// model, so every configured name can be requested.
func modelName(raw any, field string) (string, error) {
	value, err := nonBlankString(raw, field)
	if err != nil {
		return "", err
	}
	if hasControlOrInvisible(value) || !utf8.ValidString(value) || strings.ContainsRune(value, utf8.RuneError) {
		return "", fmt.Errorf("'%s' must be valid UTF-8 without control or invisible characters or U+FFFD", field)
	}
	if tooLong(value) {
		return "", fmt.Errorf("'%s' must be at most %d characters, got %d", field, maxModelLength, utf8.RuneCountInString(value))
	}
	return value, nil
}

// hasControlOrInvisible reports a control character, or a character that is
// invisible when shown: a format character (U+200B zero width space, U+200D, U+FEFF,
// bidirectional marks, tag characters), a variation selector, or another default
// ignorable code point (U+034F, U+3164 and others). No model name holds one, and a
// name with one looks the same as a listed name while it is a different string, so
// a deny list would miss it.
func hasControlOrInvisible(value string) bool {
	for _, r := range value {
		if unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Variation_Selector, unicode.Other_Default_Ignorable_Code_Point) {
			return true
		}
	}
	return false
}

// permits applies the access rule to the client-requested model. The mode is the
// action for the listed models; every other model gets the opposite:
//
//	allow + listed     -> permit (the models are an allow list)
//	allow + not listed -> deny
//	deny  + listed     -> deny   (the models are a deny list)
//	deny  + not listed -> permit
//
// A blank model is never permitted, whatever the mode.
func (a accessConfig) permits(model string) bool {
	model = strings.TrimSpace(model)
	return model != "" && a.lists(model) == (a.mode == modeAllow)
}

// lists reports whether the trimmed model is one of the models (ignoring case) or
// matches one of the model patterns as a whole.
func (a accessConfig) lists(trimmed string) bool {
	if _, ok := a.models[normalizeKey(trimmed)]; ok {
		return true
	}
	for _, re := range a.patterns {
		if re.MatchString(trimmed) {
			return true
		}
	}
	return false
}

// fallbackResult is the model a denied model is sent to.
type fallbackResult struct {
	model string
	found bool
	// fromMapping is true when a mapping, not fallback.model, gave the model.
	fromMapping bool
	// dynamic is true when the model inserts capture groups of the requested model.
	dynamic bool
	// unusable is a mapping match whose expansion is blank or holds control
	// characters. It is a configuration fault, never forwarded upstream.
	unusable bool
}

// resolve finds the fallback of a denied, trimmed model: the mappings in declared
// order (first match wins, case-sensitive unless the expression sets (?i)), then
// fallback.model.
func (f *fallbackConfig) resolve(trimmed string) fallbackResult {
	if f == nil {
		return fallbackResult{}
	}
	for _, pm := range f.mappings {
		idx := pm.re.FindStringSubmatchIndex(trimmed)
		if idx == nil {
			continue
		}
		expanded := strings.TrimSpace(string(pm.re.ExpandString(nil, pm.to, trimmed, idx)))
		if expanded == "" || hasControlOrInvisible(expanded) || tooLong(expanded) {
			return fallbackResult{found: true, fromMapping: true, unusable: true}
		}
		return fallbackResult{model: expanded, found: true, fromMapping: true, dynamic: pm.dynamic}
	}
	if f.model != "" {
		return fallbackResult{model: f.model, found: true}
	}
	return fallbackResult{}
}
