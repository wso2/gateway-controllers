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
	"encoding/json"
	"strings"
	"testing"

	policy "github.com/wso2/api-platform/sdk/core/policy/v1alpha2"
)

// FuzzForwardedModelIsPermitted checks the core promise: whatever the body, a
// forwarded OpenAI-format request carries exactly one model, and that model is on the
// list (or is the fallback), as a transformer would read it.
func FuzzForwardedModelIsPermitted(f *testing.F) {
	for _, seed := range []string{
		`{"model":"gpt-4o"}`, `{"model":"o1"}`, `{"model":"GPT-4O "}`, `{"model":"gpt-4o","model":"o1"}`,
		`{"model":null}`, `{"Model":"o1","model":"gpt-4o"}`, "{\"model\":\"gpt\\u002d4o\"}", `[]`, `{}`,
		"\xef\xbb\xbf{\"model\":\"o1\"}", `{"model":"gpt-4o"} x`, `{"model":"fb"}`, `{"model":" FB"}`,
	} {
		f.Add(seed)
	}
	reject := mustPolicyF(f, allowList("gpt-4o"))
	fallback := mustPolicyF(f, with(allowList("gpt-4o", "fb"), "fallback", map[string]any{"model": "fb"}))
	permitted := map[*Policy]map[string]bool{
		reject:   {"gpt-4o": true},
		fallback: {"gpt-4o": true, "fb": true},
	}
	f.Fuzz(func(t *testing.T, body string) {
		for _, p := range []*Policy{reject, fallback} {
			r := openai(body)
			r.noBody = body == ""
			mods, ok := run(p, r.context()).(policy.UpstreamRequestModifications)
			if !ok {
				continue
			}
			sent := []byte(body)
			if mods.Body != nil {
				sent = mods.Body
			}
			var payload map[string]any
			if err := json.Unmarshal(sent, &payload); err != nil {
				t.Fatalf("forwarded a body a transformer cannot read: %q", sent)
			}
			model, _ := payload["model"].(string)
			model = strings.ToLower(strings.TrimSpace(model))
			if !permitted[p][model] {
				t.Fatalf("forwarded model %q from body %q, want one of %v", model, body, permitted[p])
			}
		}
	})
}

// FuzzReadModel checks that the strict reader never panics, and that a value it reads
// is what encoding/json reads at the same place.
func FuzzReadModel(f *testing.F) {
	for _, seed := range []string{`{"model":"a"}`, `{"a":{"model":1}}`, `{"model":"\ud800"}`, `{"model":1e999}`} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, body string) {
		value, err := readPayload([]byte(body), topLevelModel)
		if err != nil {
			return
		}
		var payload map[string]any
		if json.Unmarshal([]byte(body), &payload) != nil {
			t.Fatalf("strict reader accepted a body encoding/json rejects: %q", body)
		}
		model, present, isString := value.stringValue()
		got, ok := payload["model"].(string)
		if isString && present && (!ok || got != model) {
			t.Fatalf("reader read %q, encoding/json %q, body %q", model, got, body)
		}
	})
}

// FuzzJSONRewrite checks that a splice changes only the model: the result parses, has
// the new model, and every byte outside the model value is unchanged.
func FuzzJSONRewrite(f *testing.F) {
	f.Add(`{"model":"a","x":[1,{"model":"b"}],"y":"<&>"}`, "fb")
	f.Add(`{ "model" : "a" }`, `q"uote\`)
	f.Fuzz(func(t *testing.T, body, model string) {
		value, err := readPayload([]byte(body), topLevelModel)
		if err != nil {
			return
		}
		if _, present, isString := value.stringValue(); !present || !isString {
			return
		}
		out, err := value.splice([]byte(body), model)
		if err != nil {
			return
		}
		var before, after map[string]any
		_ = json.Unmarshal([]byte(body), &before)
		if err := json.Unmarshal(out, &after); err != nil {
			t.Fatalf("splice gave invalid JSON %q", out)
		}
		var want string
		_ = json.Unmarshal(mustJSON(model), &want)
		if after["model"] != want {
			t.Fatalf("model = %v, want %q", after["model"], want)
		}

		// The replaced range is exactly the old model value, and only it changed.
		var old any
		if err := json.Unmarshal([]byte(body[value.start:value.end]), &old); err != nil || old != before["model"] {
			t.Fatalf("replaced range %q is not the model value %v", body[value.start:value.end], before["model"])
		}
		suffix := len(body) - value.end
		if len(out) < value.start+suffix || string(out[:value.start]) != body[:value.start] ||
			string(out[len(out)-suffix:]) != body[value.end:] {
			t.Fatalf("bytes outside the model changed: %q -> %q", body, out)
		}
		var inserted string
		if err := json.Unmarshal(out[value.start:len(out)-suffix], &inserted); err != nil || inserted != want {
			t.Fatalf("inserted value %q, want %q", out[value.start:len(out)-suffix], want)
		}
	})
}

func mustJSON(v any) []byte {
	out, _ := json.Marshal(v)
	return out
}

// FuzzPathModel checks that a forwarded Bedrock path holds a permitted model in the
// model segment, read as the provider reads it.
func FuzzPathModel(f *testing.F) {
	for _, seed := range []string{
		"/model/amazon.nova-lite-v1:0/converse", "/model/x/converse", "/model/%61mazon.nova-lite-v1:0/converse",
		"/model/amazon.nova-lite-v1:0/../x/converse", "/model/amazon.nova-lite-v1:0;a/converse",
	} {
		f.Add(seed)
	}
	reject := mustPolicyF(f, allowList(novaLite))
	fallback := mustPolicyF(f, with(allowList(novaLite), "fallback", map[string]any{"model": novaLite}))
	f.Fuzz(func(t *testing.T, path string) {
		if !strings.HasPrefix(path, "/") {
			return
		}
		for _, p := range []*Policy{reject, fallback} {
			mods, ok := run(p, req{provider: "bedrock", path: path, body: converseBody}.context()).(policy.UpstreamRequestModifications)
			if !ok {
				continue
			}
			sent := path
			if mods.Path != nil {
				sent = *mods.Path
			}
			loc, _ := parseModelLocation(loc("pathParam", "model/([A-Za-z0-9.:%-]+)/"))
			model, found, err := loc.extractFromRequestLine(nil, sent, 0)
			if err != nil || !found || !strings.EqualFold(strings.TrimSpace(model), novaLite) {
				t.Fatalf("forwarded path %q (from %q) has model %q, found %v, err %v", sent, path, model, found, err)
			}
		}
	})
}

func mustPolicyF(f *testing.F, params map[string]any) *Policy {
	store := policy.NewLazyResourceStore()
	for handle, s := range defaultStoreSpecs {
		for _, r := range []*policy.LazyResource{
			{ID: handle, ResourceType: resourceTypeProviderTemplateMapping, Resource: map[string]any{"template_handle": handle}},
			{ID: handle, ResourceType: resourceTypeLlmProviderTemplate, Resource: map[string]any{"spec": s}},
		} {
			if err := store.StoreResource(r); err != nil {
				f.Fatal(err)
			}
		}
	}
	p, err := newPolicy(policy.PolicyMetadata{}, params, store)
	if err != nil {
		f.Fatal(err)
	}
	return p
}
