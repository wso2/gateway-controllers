/*
 * Copyright (c) 2026, WSO2 LLC. (https://www.wso2.com).
 *
 * WSO2 LLC. licenses this file to you under the Apache License,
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
	"strings"
	"testing"

	policy "github.com/wso2/api-platform/sdk/core/policy/v1alpha2"
)

func TestParseConfig_Defaults(t *testing.T) {
	cfg, err := parseConfig(map[string]any{"models": []any{" GPT-4o "}})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.access.mode != modeAllow || cfg.access.onMissingModel != missingModelDeny || cfg.fallback != nil {
		t.Fatalf("cfg = %+v, want allow, deny on missing, no fallback", cfg)
	}
	if _, ok := cfg.access.models["gpt-4o"]; !ok {
		t.Fatalf("models = %v, want the trimmed lower-case key", cfg.access.models)
	}
}

// Only the policy's own settings are read: template values merged in by the controller,
// and any other key at any level, are ignored.
func TestParseConfig_IgnoresUnknownKeys(t *testing.T) {
	params := map[string]any{
		"mode":         "deny",
		"mdoe":         "allow",
		"models":       []any{"a"},
		"requestModel": loc("pathParam", "model/(.*)/"),
		"promptTokens": loc("payload", "$.usage.prompt_tokens"),
		"fallback": map[string]any{
			"model":    "b",
			"provider": "other",
			"mappings": []any{map[string]any{"fromPattern": "x", "to": "y", "provider": "p"}},
		},
	}
	cfg, err := parseConfig(params)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.access.mode != modeDeny || cfg.fallback.model != "b" || len(cfg.fallback.mappings) != 1 {
		t.Fatalf("cfg = %+v", cfg)
	}
}

func TestParseConfig_Errors(t *testing.T) {
	models := func(n int) []any {
		list := make([]any, n)
		for i := range list {
			list[i] = fmt.Sprintf("m%d", i)
		}
		return list
	}
	cases := map[string]map[string]any{
		"nil params":             nil,
		"no models":              {"mode": "allow"},
		"models not an array":    {"models": "a"},
		"empty models":           {"models": []any{}},
		"101 models":             {"models": models(101)},
		"mode other":             {"mode": "other", "models": []any{"a"}},
		"mode in another case":   {"mode": "DENY", "models": []any{"a"}},
		"mode not a string":      {"mode": 1, "models": []any{"a"}},
		"repeat ignoring case":   {"models": []any{"gpt-4o", "GPT-4O"}},
		"blank name":             {"models": []any{"  "}},
		"name not a string":      {"models": []any{1}},
		"name over 1024 bytes":   {"models": []any{strings.Repeat("a", 1025)}},
		"control character":      {"models": []any{"a\tb"}},
		"invalid UTF-8":          {"models": []any{"a\xffb"}},
		"bad modelPatterns RE2":  {"models": []any{"a"}, "modelPatterns": []any{"("}},
		"modelPatterns not list": {"models": []any{"a"}, "modelPatterns": "a.*"},
		"51 modelPatterns":       {"models": []any{"a"}, "modelPatterns": models(51)},
		"long pattern":           {"models": []any{"a"}, "modelPatterns": []any{strings.Repeat("a", 513)}},
		"onMissingModel other":   {"models": []any{"a"}, "onMissingModel": "allow"},
		"fallback not an object": {"models": []any{"a"}, "fallback": "b"},
		"empty fallback":         {"models": []any{"a"}, "fallback": map[string]any{}},
		"blank fallback.model":   {"models": []any{"a"}, "fallback": map[string]any{"model": " "}},
		"empty mappings":         {"models": []any{"a"}, "fallback": map[string]any{"mappings": []any{}}},
		"mappings not a list":    {"models": []any{"a"}, "fallback": map[string]any{"mappings": "x"}},
		"mapping not an object":  {"models": []any{"a"}, "fallback": map[string]any{"mappings": []any{"x"}}},
		"bad fromPattern RE2":    {"models": []any{"a"}, "fallback": mappings("(", "b")},
		"missing to":             {"models": []any{"a"}, "fallback": mappings("x", nil)},
		"to with missing group":  {"models": []any{"a"}, "fallback": mappings("x-(.*)", "y-$2")},
		"to with unknown name":   {"models": []any{"a"}, "fallback": mappings("x-(.*)", "y-${v}")},
		"to with empty ${}":      {"models": []any{"a"}, "fallback": mappings("x-(.*)", "y-${}")},
		"to unterminated ${":     {"models": []any{"a"}, "fallback": mappings("x-(.*)", "y-${1")},
		"to only references":     {"models": []any{"a"}, "fallback": mappings("(.*)", "$1")},
	}
	for name, params := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := newPolicy(policy.PolicyMetadata{}, params, policy.NewLazyResourceStore()); err == nil {
				t.Fatal("want a deploy error")
			}
		})
	}
}

func mappings(fromPattern string, to any) map[string]any {
	return map[string]any{"mappings": []any{map[string]any{"fromPattern": fromPattern, "to": to}}}
}

func TestParseConfig_ValidCaptureReferences(t *testing.T) {
	for _, to := range []string{"y-$1", "y-${1}", "y-${v}", "$$1", "cost $", "y-$v"} {
		fromPattern := "x-(?P<v>.*)"
		if _, err := parseConfig(map[string]any{"models": []any{"a"}, "fallback": mappings(fromPattern, to)}); err != nil {
			t.Errorf("to %q: %v", to, err)
		}
	}
	// A reference-only target is fine when the pattern cannot match an empty name.
	if _, err := parseConfig(map[string]any{"models": []any{"a"}, "fallback": mappings("x-(.+)", "$1")}); err != nil {
		t.Error(err)
	}
}

func TestAccessRule(t *testing.T) {
	cfg, err := parseConfig(map[string]any{
		"models":        []any{"gpt-4o"},
		"modelPatterns": []any{"claude-.*", "(?-i)Exact-[0-9]"},
	})
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]bool{
		"gpt-4o": true, " GPT-4O ": true, "gpt-4o-mini": false, "xgpt-4o": false,
		"claude-3": true, "CLAUDE-3": true, "my-claude-3": false,
		"Exact-1": true, "exact-1": false, "": false, "  ": false,
	}
	for model, want := range cases {
		if got := cfg.access.permits(model); got != want {
			t.Errorf("allow permits(%q) = %v, want %v", model, got, want)
		}
	}
	cfg.access.mode = modeDeny
	if cfg.access.permits("gpt-4o") || cfg.access.permits("claude-x") || !cfg.access.permits("other") || cfg.access.permits("") {
		t.Error("deny mode is not the opposite of allow for listed models")
	}
}

func TestFallbackResolve(t *testing.T) {
	cfg, err := parseConfig(map[string]any{
		"models": []any{"a"},
		"fallback": map[string]any{
			"model": "fb",
			"mappings": []any{
				map[string]any{"fromPattern": "gpt-4-(.*)", "to": "gpt-4o-$1"},
				map[string]any{"fromPattern": "gpt-.*", "to": "gpt-4o"},
				map[string]any{"fromPattern": "Blank-(.*)", "to": "${1}"},
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		model string
		want  fallbackResult
	}{
		{"gpt-4-turbo", fallbackResult{model: "gpt-4o-turbo", found: true, fromMapping: true, dynamic: true}},
		{"gpt-3.5", fallbackResult{model: "gpt-4o", found: true, fromMapping: true}},
		{"GPT-3.5", fallbackResult{model: "fb", found: true}},
		{"other", fallbackResult{model: "fb", found: true}},
		{"Blank- ", fallbackResult{found: true, fromMapping: true, unusable: true}},
	}
	for _, tc := range cases {
		if got := cfg.fallback.resolve(tc.model); got != tc.want {
			t.Errorf("resolve(%q) = %+v, want %+v", tc.model, got, tc.want)
		}
	}
	var none *fallbackConfig
	if got := none.resolve("x"); got.found {
		t.Errorf("nil fallback resolved %+v", got)
	}
}
