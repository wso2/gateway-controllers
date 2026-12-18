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

package mistralmoderation

import (
	"reflect"
	"strings"
	"testing"
	"time"

	policy "github.com/wso2/api-platform/sdk/core/policy/v1alpha2"
)

func TestParseSystemConfig(t *testing.T) {
	t.Run("valid", func(t *testing.T) {
		t.Setenv(endpointEnvVar, "https://eu.example.com")
		cfg, err := parseSystemConfig(map[string]interface{}{
			"apiKey": "k", "model": "mistral-moderation-latest",
		})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if cfg.apiKey != "k" || cfg.endpoint != "https://eu.example.com" || cfg.model != "mistral-moderation-latest" {
			t.Errorf("unexpected config: %+v", cfg)
		}
	})

	t.Run("defaults for endpoint and model", func(t *testing.T) {
		t.Setenv(endpointEnvVar, "")
		cfg, err := parseSystemConfig(map[string]interface{}{"apiKey": "k", "model": ""})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if cfg.endpoint != defaultEndpoint || cfg.model != defaultModel {
			t.Errorf("unexpected defaults: %+v", cfg)
		}
	})

	t.Run("missing key", func(t *testing.T) {
		t.Setenv(apiKeyEnvVar, "")
		for _, params := range []map[string]interface{}{{}, {"apiKey": ""}, {"apiKey": "   "}, {"apiKey": nil}} {
			if _, err := parseSystemConfig(params); err == nil || !strings.Contains(err.Error(), "not configured") {
				t.Errorf("params %v: expected a missing key error, got %v", params, err)
			}
		}
	})

	t.Run("key from environment", func(t *testing.T) {
		t.Setenv(apiKeyEnvVar, "env-key")
		cfg, err := parseSystemConfig(map[string]interface{}{"apiKey": ""})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if cfg.apiKey != "env-key" {
			t.Errorf("apiKey = %q, want env-key", cfg.apiKey)
		}
	})

	t.Run("config key wins over environment", func(t *testing.T) {
		t.Setenv(apiKeyEnvVar, "env-key")
		cfg, _ := parseSystemConfig(map[string]interface{}{"apiKey": "config-key"})
		if cfg.apiKey != "config-key" {
			t.Errorf("apiKey = %q, want config-key", cfg.apiKey)
		}
	})

	t.Run("invalid values", func(t *testing.T) {
		t.Setenv(endpointEnvVar, "")
		for name, params := range map[string]map[string]interface{}{
			"key not a string":   {"apiKey": 42},
			"model not a string": {"apiKey": "k", "model": 1},
		} {
			if _, err := parseSystemConfig(params); err == nil {
				t.Errorf("%s: expected an error", name)
			}
		}
	})

	t.Run("invalid endpoint environment variable", func(t *testing.T) {
		for _, endpoint := range []string{"api.mistral.ai", "ftp://api.mistral.ai", "https://"} {
			t.Setenv(endpointEnvVar, endpoint)
			if _, err := parseSystemConfig(map[string]interface{}{"apiKey": "k"}); err == nil {
				t.Errorf("endpoint %q: expected an error", endpoint)
			}
		}
	})

	t.Run("an endpoint parameter cannot redirect the key", func(t *testing.T) {
		t.Setenv(endpointEnvVar, "")
		cfg, err := parseSystemConfig(map[string]interface{}{"apiKey": "k", "endpoint": "https://attacker.example"})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if cfg.endpoint != defaultEndpoint {
			t.Errorf("endpoint = %q, want %q", cfg.endpoint, defaultEndpoint)
		}
	})

	t.Run("error never holds the key", func(t *testing.T) {
		t.Setenv(endpointEnvVar, "nope")
		_, err := parseSystemConfig(map[string]interface{}{"apiKey": "secret-key"})
		if err == nil || strings.Contains(err.Error(), "secret-key") {
			t.Errorf("unexpected error: %v", err)
		}
	})
}

func TestParsePhaseParams_Defaults(t *testing.T) {
	p, err := parsePhaseParams(map[string]interface{}{}, requestDefaultJSONPath)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !p.Enabled || p.JSONPath != requestDefaultJSONPath || p.PassthroughOnError || p.ShowAssessment || p.Timeout != defaultTimeout {
		t.Errorf("unexpected defaults: %+v", p)
	}
	if !reflect.DeepEqual(p.Thresholds, defaultCategoryThresholds) {
		t.Errorf("thresholds = %v, want %v", p.Thresholds, defaultCategoryThresholds)
	}
}

func TestParsePhaseParams_Valid(t *testing.T) {
	p, err := parsePhaseParams(map[string]interface{}{
		"jsonPath":           "$.input",
		"passthroughOnError": true,
		"showAssessment":     true,
		"timeout":            "1500ms",
		"categoryThresholds": map[string]interface{}{
			"sexual":       0.2,
			"selfharm":     -1,
			"jailbreaking": "0.8",
			"pii":          1,
		},
	}, requestDefaultJSONPath)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if p.JSONPath != "$.input" || !p.PassthroughOnError || !p.ShowAssessment || p.Timeout != 1500*time.Millisecond {
		t.Errorf("unexpected params: %+v", p)
	}
	want := map[string]float64{
		categorySexual:                0.2,
		categoryHateAndDiscrimination: 0.5,
		categoryViolenceAndThreats:    0.5,
		categoryJailbreaking:          0.8,
		categoryPII:                   1,
	}
	if !reflect.DeepEqual(p.Thresholds, want) {
		t.Errorf("thresholds = %v, want %v", p.Thresholds, want)
	}
}

func TestParsePhaseParams_BooleanStrings(t *testing.T) {
	p, err := parsePhaseParams(map[string]interface{}{
		"enabled":            "false",
		"passthroughOnError": "true",
		"showAssessment":     "true",
	}, requestDefaultJSONPath)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if p.Enabled || !p.PassthroughOnError || !p.ShowAssessment {
		t.Errorf("unexpected params: %+v", p)
	}
}

func TestParsePhaseParams_NegativeThresholdDisables(t *testing.T) {
	// The schema allows -1 to 1, so every negative value in that range must load, and disables.
	for _, v := range []interface{}{-1, -0.5, "-0.01"} {
		p, err := parsePhaseParams(map[string]interface{}{"categoryThresholds": map[string]interface{}{"sexual": v}}, requestDefaultJSONPath)
		if err != nil {
			t.Fatalf("threshold %v: unexpected error: %v", v, err)
		}
		if _, ok := p.Thresholds[categorySexual]; ok {
			t.Errorf("threshold %v: sexual still enabled", v)
		}
	}
}

func TestParsePhaseParams_MaxMessages(t *testing.T) {
	for _, v := range []interface{}{3, 3.0, "3"} {
		p, err := parsePhaseParams(map[string]interface{}{"maxMessages": v}, requestDefaultJSONPath)
		if err != nil || p.MaxMessages != 3 {
			t.Errorf("maxMessages %v: got %d, %v", v, p.MaxMessages, err)
		}
	}
	if p, _ := parsePhaseParams(map[string]interface{}{}, requestDefaultJSONPath); p.MaxMessages != 0 {
		t.Errorf("default maxMessages = %d, want 0 (all)", p.MaxMessages)
	}
}

func TestParsePhaseParams_Invalid(t *testing.T) {
	tests := map[string]map[string]interface{}{
		"enabled not a boolean":            {"enabled": "off"},
		"enabled a number":                 {"enabled": 0},
		"jsonPath not a string":            {"jsonPath": 1},
		"passthroughOnError not a boolean": {"passthroughOnError": "yes"},
		"showAssessment not a boolean":     {"showAssessment": 1},
		"timeout not a string":             {"timeout": 5},
		"timeout not a duration":           {"timeout": "five"},
		"timeout zero":                     {"timeout": "0s"},
		"timeout too long":                 {"timeout": "31s"},
		"thresholds not an object":         {"categoryThresholds": []interface{}{0.5}},
		"threshold above 1":                {"categoryThresholds": map[string]interface{}{"sexual": 1.5}},
		"threshold NaN":                    {"categoryThresholds": map[string]interface{}{"sexual": "NaN"}},
		"maxMessages zero":                 {"maxMessages": 0},
		"maxMessages fractional":           {"maxMessages": 2.5},
		"maxMessages not a number":         {"maxMessages": "all"},
		"threshold below -1":               {"categoryThresholds": map[string]interface{}{"sexual": -2}},
		"threshold not a number":           {"categoryThresholds": map[string]interface{}{"sexual": "high"}},
		"threshold null":                   {"categoryThresholds": map[string]interface{}{"sexual": nil}},
		"unknown category":                 {"categoryThresholds": map[string]interface{}{"hate": 0.5}},
		"2411 category name":               {"categoryThresholds": map[string]interface{}{"dangerous_and_criminal_content": 0.5}},
	}
	for name, params := range tests {
		t.Run(name, func(t *testing.T) {
			if _, err := parsePhaseParams(params, requestDefaultJSONPath); err == nil {
				t.Errorf("expected an error for %v", params)
			}
		})
	}
}

func TestGetPolicy(t *testing.T) {
	sys := map[string]interface{}{"apiKey": "k"}
	with := func(extra map[string]interface{}) map[string]interface{} {
		params := map[string]interface{}{}
		for k, v := range sys {
			params[k] = v
		}
		for k, v := range extra {
			params[k] = v
		}
		return params
	}

	t.Run("request only", func(t *testing.T) {
		p, err := GetPolicy(policy.PolicyMetadata{}, with(map[string]interface{}{"request": map[string]interface{}{}}))
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		mode := p.Mode()
		if mode.RequestBodyMode != policy.BodyModeBuffer || mode.ResponseBodyMode != policy.BodyModeSkip {
			t.Errorf("unexpected mode: %+v", mode)
		}
	})

	t.Run("response only", func(t *testing.T) {
		p, err := GetPolicy(policy.PolicyMetadata{}, with(map[string]interface{}{"response": map[string]interface{}{}}))
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		mode := p.Mode()
		if mode.RequestBodyMode != policy.BodyModeSkip || mode.ResponseBodyMode != policy.BodyModeBuffer {
			t.Errorf("unexpected mode: %+v", mode)
		}
		mp := p.(*MistralModerationPolicy)
		if mp.responseParams.JSONPath != responseDefaultJSONPath {
			t.Errorf("response jsonPath = %q", mp.responseParams.JSONPath)
		}
	})

	t.Run("both phases", func(t *testing.T) {
		p, err := GetPolicy(policy.PolicyMetadata{}, with(map[string]interface{}{
			"request":  map[string]interface{}{},
			"response": map[string]interface{}{},
		}))
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		mode := p.Mode()
		if mode.RequestBodyMode != policy.BodyModeBuffer || mode.ResponseBodyMode != policy.BodyModeBuffer {
			t.Errorf("unexpected mode: %+v", mode)
		}
		if mode.RequestHeaderMode != policy.HeaderModeSkip || mode.ResponseHeaderMode != policy.HeaderModeSkip {
			t.Errorf("unexpected header mode: %+v", mode)
		}
	})

	t.Run("missing request and response", func(t *testing.T) {
		if _, err := GetPolicy(policy.PolicyMetadata{}, with(nil)); err == nil {
			t.Error("expected an error")
		}
	})

	t.Run("missing key", func(t *testing.T) {
		t.Setenv(apiKeyEnvVar, "")
		if _, err := GetPolicy(policy.PolicyMetadata{}, map[string]interface{}{"request": map[string]interface{}{}}); err == nil {
			t.Error("expected an error")
		}
	})

	t.Run("invalid request parameters", func(t *testing.T) {
		_, err := GetPolicy(policy.PolicyMetadata{}, with(map[string]interface{}{
			"request": map[string]interface{}{"categoryThresholds": map[string]interface{}{"sexual": 2}},
		}))
		if err == nil || !strings.Contains(err.Error(), "invalid request parameters") {
			t.Errorf("unexpected error: %v", err)
		}
	})

	t.Run("invalid response parameters", func(t *testing.T) {
		_, err := GetPolicy(policy.PolicyMetadata{}, with(map[string]interface{}{
			"request":  map[string]interface{}{},
			"response": map[string]interface{}{"categoryThresholds": map[string]interface{}{"unknown": 0.5}},
		}))
		if err == nil || !strings.Contains(err.Error(), "invalid response parameters") {
			t.Errorf("unexpected error: %v", err)
		}
	})
}
