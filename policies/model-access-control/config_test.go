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
	"strings"
	"testing"

	policy "github.com/wso2/api-platform/sdk/core/policy/v1alpha2"
)

func TestParseConfig_Defaults(t *testing.T) {
	cfg, err := parseConfig(map[string]any{"models": []any{" GPT-4o "}})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.access.mode != modeAllow || cfg.access.onMissingModel != missingModelDeny || cfg.fallback != nil ||
		cfg.deniedStatus != 404 {
		t.Fatalf("cfg = %+v, want allow, deny on missing, no fallback, 404 for a denied model", cfg)
	}
	if _, ok := cfg.access.models["gpt-4o"]; !ok {
		t.Fatalf("models = %v, want the trimmed lower-case key", cfg.access.models)
	}
}

// Names that differ only in case or outer spaces are one model, not a deploy error:
// the gateway would deploy the error and then answer 500 on the route.
func TestParseConfig_RepeatedNamesCountOnce(t *testing.T) {
	cfg, err := parseConfig(map[string]any{"models": []any{"gpt-4o", "GPT-4O", " gpt-4o ", "o1"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.access.models) != 2 {
		t.Fatalf("models = %v, want gpt-4o and o1 once each", cfg.access.models)
	}
	p := mustPolicy(t, map[string]any{"models": []any{"gpt-4o", "GPT-4O"}})
	unchanged(t, run(p, openai(`{"model":"Gpt-4o"}`).context()))
	rejected(t, run(p, openai(`{"model":"o1"}`).context()), 404)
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
		"blank name":             {"models": []any{"  "}},
		"name not a string":      {"models": []any{1}},
		"name over 1024 bytes":   {"models": []any{strings.Repeat("a", 1025)}},
		"control character":      {"models": []any{"a\tb"}},
		"invalid UTF-8":          {"models": []any{"a\xffb"}},
		"U+FFFD in a name":       {"models": []any{"a\uFFFDb"}},
		"zero width space":       {"models": []any{"gpt-4o" + string(rune(0x200b))}},
		"variation selector":     {"models": []any{"a" + string(rune(0xfe0f))}},
		"invisible in fallback":  {"models": []any{"a"}, "fallback": map[string]any{"model": "b" + string(rune(0x2060))}},
		"invisible in a target":  {"models": []any{"a"}, "fallback": mappings("x", "y"+string(rune(0xfeff)))},
		"U+FFFD in a fallback":   {"models": []any{"a"}, "fallback": map[string]any{"model": "\uFFFD"}},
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
		"denied status 399":      {"models": []any{"a"}, "deniedStatusCode": 399.0},
		"denied status 500":      {"models": []any{"a"}, "deniedStatusCode": 500.0},
		"denied status fraction": {"models": []any{"a"}, "deniedStatusCode": 403.5},
		"denied status NaN":      {"models": []any{"a"}, "deniedStatusCode": math.NaN()},
		"denied status infinite": {"models": []any{"a"}, "deniedStatusCode": math.Inf(1)},
		"denied status a string": {"models": []any{"a"}, "deniedStatusCode": "abc"},
		"denied status bool":     {"models": []any{"a"}, "deniedStatusCode": true},
	}
	for name, params := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := newPolicy(policy.PolicyMetadata{}, params, policy.NewLazyResourceStore()); err == nil {
				t.Fatal("want a deploy error")
			}
		})
	}
}

// deniedStatusCode accepts every client error. The policy engine passes JSON numbers
// as float64.
func TestParseConfig_DeniedStatusCode(t *testing.T) {
	for _, status := range []float64{400, 403, 451, 499} {
		cfg, err := parseConfig(map[string]any{"models": []any{"a"}, "deniedStatusCode": status})
		if err != nil || cfg.deniedStatus != int(status) {
			t.Errorf("deniedStatusCode %v: cfg %+v, err %v", status, cfg, err)
		}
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
	// A target made only of references is accepted, also when the expression can
	// match an empty name: the policy never resolves one (only non-blank models), and
	// a capture that is empty for a real model is a 500 at request time.
	for _, fromPattern := range []string{"x-(.+)", "(.*)", "(?:x-(.+)|)"} {
		if _, err := parseConfig(map[string]any{"models": []any{"a"}, "fallback": mappings(fromPattern, "$1")}); err != nil {
			t.Errorf("fromPattern %q: %v", fromPattern, err)
		}
	}
	p := mustPolicy(t, with(allowList("good"), "fallback", mappings("(?:x-(.*)|)", "$1")))
	if mods := forwarded(t, run(p, openai(`{"model":"x-good"}`).context())); string(mods.Body) != `{"model":"good"}` {
		t.Errorf("body = %s", mods.Body)
	}
	rejected(t, run(p, openai(`{"model":"x-"}`).context()), 500)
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

// Length limits count characters, as the schema's maxLength does, so a setting the
// gateway accepts is never refused when the policy is built (and requests match).
func TestLimitsCountCharacters(t *testing.T) {
	name := strings.Repeat("é", maxModelLength) // 2048 bytes
	pattern := strings.Repeat("é", maxPatternLength)
	p := mustPolicy(t, with(allowList(name), "modelPatterns", []any{pattern}))
	unchanged(t, run(p, openai(`{"model":"`+name+`"}`).context()))
	multipart := req{provider: "openai", path: "/ctx/audio/transcriptions",
		body:    "--B\r\nContent-Disposition: form-data; name=\"model\"\r\n\r\n" + name + "\r\n--B--\r\n",
		headers: map[string][]string{"content-type": {"multipart/form-data; boundary=B"}}}
	unchanged(t, run(p, multipart.context()))
	// Spaces around a multipart value are trimmed before the limit applies, as in JSON.
	padded := multipart
	padded.body = strings.Replace(multipart.body, name, "  "+name+"  ", 1)
	unchanged(t, run(p, padded.context()))
	unchanged(t, run(p, openai(`{"model":"  `+name+`  "}`).context()))
	// 1,024 four-byte characters and a trailing space are more than
	// utf8.UTFMax*maxModelLength bytes, but the trimmed name is within the limit.
	wide := strings.Repeat(string(rune(0x1F600)), maxModelLength) // 4096 bytes
	pw := mustPolicy(t, allowList(wide))
	wideForm := multipart
	wideForm.body = strings.Replace(multipart.body, name, wide+" ", 1)
	unchanged(t, run(pw, wideForm.context()))
	unchanged(t, run(pw, openai(`{"model":"`+wide+` "}`).context()))

	for field, params := range map[string]map[string]any{
		"models":        allowList(name + "é"),
		"modelPatterns": with(allowList("a"), "modelPatterns", []any{pattern + "é"}),
		"fallback":      with(allowList("a"), "fallback", map[string]any{"model": name + "é"}),
	} {
		if _, err := parseConfig(params); err == nil || !strings.Contains(err.Error(), "characters") {
			t.Errorf("%s: err = %v, want a length error in characters", field, err)
		}
	}
	rejectedAt(t, run(p, openai(`{"model":"`+name+`é"}`).context()), locationPayload)
	multipart.body = strings.Replace(multipart.body, name, name+"é", 1)
	rejectedAt(t, run(p, multipart.context()), locationPayload)
}
