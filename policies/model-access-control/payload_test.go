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
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	policy "github.com/wso2/api-platform/sdk/core/policy/v1alpha2"
)

const chatPath = "/ctx/chat/completions"

func openai(body string) req { return req{provider: "openai", path: chatPath, body: body} }

func TestPayload_AllowList(t *testing.T) {
	p := mustPolicy(t, allowList("gpt-4o", "gpt-4o-mini"))
	unchanged(t, run(p, openai(`{"model":"gpt-4o","messages":[]}`).context()))
	unchanged(t, run(p, openai(`{"model":" GPT-4O ","messages":[]}`).context()))
	rejected(t, run(p, openai(`{"model":"gpt-4o-2024"}`).context()), 404)
	rejected(t, run(p, openai(`{"model":"o1"}`).context()), 404)
}

func TestPayload_DenyList(t *testing.T) {
	p := mustPolicy(t, map[string]any{"mode": "deny", "models": []any{"gpt-4"}, "modelPatterns": []any{"o1-.*"}})
	rejected(t, run(p, openai(`{"model":"GPT-4"}`).context()), 404)
	rejected(t, run(p, openai(`{"model":"o1-preview"}`).context()), 404)
	unchanged(t, run(p, openai(`{"model":"gpt-4o"}`).context()))
}

// A model with an invisible character is not a listed name, so a deny list would
// forward it while it looks like a denied one. It is rejected in every mode, raw or
// as a JSON escape, and never sent to a fallback.
func TestPayload_InvisibleCharacters(t *testing.T) {
	deny := mustPolicy(t, map[string]any{"mode": "deny", "models": []any{"gpt-4"}})
	allow := mustPolicy(t, with(allowList("gpt-4"), "fallback", map[string]any{"model": "gpt-4"}))
	invisible := []rune{
		0x00ad, 0x034f, 0x061c, 0x115f, 0x180e, 0x200b, 0x200d, 0x200e, 0x202e,
		0x2060, 0x2064, 0x3164, 0xfe0f, 0xfeff, 0xffa0, 0xe0067, 0xe0100,
	}
	for _, r := range invisible {
		bodies := []string{`{"model":"gpt-4` + string(r) + `"}`}
		if r <= 0xffff {
			bodies = append(bodies, fmt.Sprintf(`{"model":"gpt-4%su%04x"}`, "\\", r))
		}
		for _, body := range bodies {
			for name, p := range map[string]*Policy{"deny": deny, "allow": allow} {
				action := run(p, openai(body).context())
				if resp, ok := action.(policy.ImmediateResponse); !ok || resp.StatusCode != statusInvalidModel {
					t.Fatalf("%s U+%04X %q: %+v, want 400", name, r, body, action)
				}
				rejectedAt(t, action, locationPayload)
			}
		}
	}
	// Positive controls: visible names still pass or are denied as before.
	unchanged(t, run(deny, openai(`{"model":"gpt-4o"}`).context()))
	rejected(t, run(deny, openai(`{"model":"gpt-4"}`).context()), 404)
	unchanged(t, run(allow, openai(`{"model":"gpt-4"}`).context()))
}

// A fallback changes only the bytes of the model value: key order, spacing, escapes,
// large numbers and other "model" keys deeper in the body stay as the client sent them.
func TestPayload_FallbackSplicesOnlyTheModelValue(t *testing.T) {
	p := mustPolicy(t, with(allowList("fb"), "fallback", map[string]any{"model": "fb"}))
	body := "{ \"z\" : 1e400x,\n  \"model\" :  \"gpt\\u002d4\" , \"n\": 12345678901234567890, " +
		"\"tools\":[{\"model\":\"inner\"}], \"html\":\"<a&b>\", \"a\": 1 }"
	body = strings.Replace(body, "1e400x", "1.50", 1)
	mods := forwarded(t, run(p, openai(body).context()))
	want := strings.Replace(body, `"gpt`+"\\"+`u002d4"`, `"fb"`, 1)
	if string(mods.Body) != want {
		t.Fatalf("body =\n%s\nwant\n%s", mods.Body, want)
	}
	if mods.Path != nil || mods.HeadersToSet != nil {
		t.Fatalf("mods = %+v, want only the body changed", mods)
	}

	// A target with a quote, a backslash and HTML characters is written as one JSON
	// string, with no HTML escaping.
	target := `q"uote\<&>`
	odd := mustPolicy(t, with(allowList(target), "fallback", map[string]any{"model": target}))
	mods = forwarded(t, run(odd, openai(`{"model":"gpt-4o","x":1}`).context()))
	if want := `{"model":"q\"uote\\<&>","x":1}`; string(mods.Body) != want {
		t.Fatalf("body = %s, want %s", mods.Body, want)
	}
}

// The model the policy reads is the one encoding/json, which the transformers use,
// reads from the same body.
func TestReadPayload_AgreesWithEncodingJSON(t *testing.T) {
	for _, body := range []string{
		`{"model":"a"}`,
		`{ "model" : "a" , "x" : [1, {"model":"b"}] }`,
		`{"a":{"model":1},"model":"b"}`,
		`{"model":"gpt\u002d4o"}`,
		`{"model":"a\/b"}`,
		`{"model":"\ud83d\ude00"}`,
		`{"model":"x","n":12345678901234567890}`,
		`{"model":null}`,
		`{}`,
	} {
		value, err := readPayload([]byte(body), topLevelModel)
		if err != nil {
			t.Fatalf("%s: %v", body, err)
		}
		var payload map[string]any
		if err := json.Unmarshal([]byte(body), &payload); err != nil {
			t.Fatalf("%s: encoding/json: %v", body, err)
		}
		model, present, isString := value.stringValue()
		want, wantPresent := payload["model"].(string)
		if !isString || present != wantPresent || model != want {
			t.Errorf("%s: read %q (present %v), encoding/json %q (present %v)", body, model, present, want, wantPresent)
		}
	}
	// A body encoding/json cannot decode is refused, the model value included.
	for _, body := range []string{`{"model":1e999}`, `{"model":"a","t":1e1000}`, `{"model":"a"} x`} {
		if json.Unmarshal([]byte(body), new(map[string]any)) == nil {
			t.Fatalf("%s: encoding/json accepts it", body)
		}
		if _, err := readPayload([]byte(body), topLevelModel); err == nil {
			t.Errorf("%s: the reader accepts a body encoding/json refuses", body)
		}
	}
}

func TestPayload_FallbackOrder(t *testing.T) {
	p := mustPolicy(t, map[string]any{
		"models": []any{"gpt-4o", "gpt-4o-mini", "fb"},
		"fallback": map[string]any{
			"model": "fb",
			"mappings": []any{
				map[string]any{"fromPattern": "gpt-4-(.*)", "to": "gpt-4o-$1"},
				map[string]any{"fromPattern": "legacy-.*", "to": "not-listed"},
				map[string]any{"fromPattern": "gpt-4o", "to": "never-used"},
			},
		},
	})
	cases := map[string]string{
		"gpt-4-mini": "gpt-4o-mini", // capture target, listed
		"legacy-x":   "not-listed",  // a fixed target is not checked again
		"other":      "fb",          // no mapping: fallback.model
	}
	for model, want := range cases {
		ctx := openai(fmt.Sprintf(`{"model":%q}`, model)).context()
		mods := forwarded(t, run(p, ctx))
		if got := modelOf(t, mods.Body); got != want {
			t.Errorf("%s -> %s, want %s", model, got, want)
		}
		if ctx.Metadata[MetadataMappingMatched] != (want != "fb") {
			t.Errorf("%s: mapping_matched = %v", model, ctx.Metadata[MetadataMappingMatched])
		}
	}
	// A capture target that is not permitted is denied.
	rejected(t, run(p, openai(`{"model":"gpt-4-turbo"}`).context()), 404)
	// A permitted model is never redirected, even when a mapping matches it.
	unchanged(t, run(p, openai(`{"model":"gpt-4o"}`).context()))
}

func modelOf(t *testing.T, body []byte) string {
	t.Helper()
	var payload map[string]any
	if err := json.Unmarshal(body, &payload); err != nil {
		t.Fatalf("body %q: %v", body, err)
	}
	model, _ := payload["model"].(string)
	return model
}

func TestPayload_FallbackOfSameValueKeepsBody(t *testing.T) {
	p := mustPolicy(t, with(map[string]any{"mode": "deny", "models": []any{"x"}}, "fallback",
		map[string]any{"mappings": []any{map[string]any{"fromPattern": "(?i)x", "to": "x"}}}))
	// The target equals the requested model, so nothing is rewritten.
	unchanged(t, run(p, openai(`{"model":"x"}`).context()))
}

// Strict JSON (test plan R7 to R11, F12): a body the transformers would read another
// way, or not at all, is 400 whatever onMissingModel says.
func TestPayload_InvalidBodies(t *testing.T) {
	for _, skip := range []string{"deny", "skip"} {
		p := mustPolicy(t, with(allowList("gpt-4o"), "onMissingModel", skip))
		bodies := map[string]string{
			"no model":            `{"messages":[]}`,
			"null model":          `{"model":null}`,
			"empty model":         `{"model":""}`,
			"blank model":         `{"model":"   "}`,
			"number model":        `{"model":4}`,
			"object model":        `{"model":{"id":"gpt-4o"}}`,
			"repeated key":        `{"model":"gpt-4o","model":"o1"}`,
			"key in other case":   `{"model":"gpt-4o","MODEL":"o1"}`,
			"trailing data":       `{"model":"gpt-4o"} {"model":"o1"}`,
			"trailing comma":      `{"model":"gpt-4o",}`,
			"top-level array":     `[{"model":"gpt-4o"}]`,
			"invalid UTF-8":       "{\"model\":\"gpt-4o\",\"x\":\"\xff\"}",
			"number out of range": `{"model":"gpt-4o","temperature":1e1000}`,
			"model out of range":  `{"model":1e999}`,
			"lone surrogate":      `{"model":"gpt-4o\ud800"}`,
			"byte order mark":     "\xef\xbb\xbf{\"model\":\"gpt-4o\"}",
			"UTF-16 body":         "\xff\xfe{\x00}\x00",
			"long model":          fmt.Sprintf(`{"model":%q}`, strings.Repeat("a", 1025)),
			"control character":   `{"model":"gpt-4o\u0000"}`,
			"replacement char":    "{\"model\":\"gpt-4o\\ufffd\"}",
		}
		for name, body := range bodies {
			resp := rejectedAt(t, run(p, openai(body).context()), locationPayload)
			if resp.Fault.Code != policy.FaultCodeInvalidRequestBody || !bytes.Equal(resp.Body, bodyInvalidModel) {
				t.Errorf("%s/%s: fault %+v body %s", skip, name, resp.Fault, resp.Body)
			}
		}
	}
}

// JSON is read whatever the Content-Type says (R8).
func TestPayload_JSONUnderOtherContentTypes(t *testing.T) {
	p := mustPolicy(t, with(allowList("gpt-4o"), "onMissingModel", "skip"))
	for _, contentType := range []string{"text/plain", "application/octet-stream", "application/x-www-form-urlencoded"} {
		r := openai(" \n" + `{"model":"o1"}`)
		r.headers = map[string][]string{"content-type": {contentType}}
		rejected(t, run(p, r.context()), 404)
	}
}

func TestPayload_NestedJSONPath(t *testing.T) {
	store := newStore(t, map[string]map[string]any{"nested": spec(loc("payload", "$.request.items[1].model"))})
	p := mustPolicyWithStore(t, with(allowList("a"), "fallback", map[string]any{"model": "a"}), store)
	r := req{provider: "nested", path: chatPath, body: `{"request":{"items":[{"model":"x"},{"model":"b"}]},"model":"y"}`}
	mods := forwarded(t, run(p, r.context()))
	if want := `{"request":{"items":[{"model":"x"},{"model":"a"}]},"model":"y"}`; string(mods.Body) != want {
		t.Fatalf("body = %s", mods.Body)
	}
	r.body = `{"request":{"items":[{"model":"x"}]}}`
	rejected(t, run(p, r.context()), 400)
	r.body = `{"request":{"items":[{"model":"x"},{"model":"a"}],"ITEMS":[]}}`
	rejected(t, run(p, r.context()), 400)
}

// Requests that cannot carry a model (R1, R2, R12, R13, R15, R18).
func TestPayload_MissingModel(t *testing.T) {
	gz := func() string {
		var buf bytes.Buffer
		w := gzip.NewWriter(&buf)
		_, _ = w.Write([]byte("opaque"))
		_ = w.Close()
		return buf.String()
	}()
	cases := []struct {
		name     string
		r        req
		skipPass bool
	}{
		{"GET no body", req{method: "GET", path: "/ctx/models", noBody: true}, true},
		{"HEAD", req{method: "HEAD", path: "/ctx/models", noBody: true}, true},
		{"DELETE", req{method: "DELETE", path: "/ctx/files/f1", noBody: true}, true},
		{"OPTIONS", req{method: "OPTIONS", path: "/ctx/models", noBody: true}, true},
		{"GET JSON without model", req{method: "GET", path: "/ctx/models", body: `{"limit":1}`}, true},
		{"empty POST", req{path: chatPath, noBody: true, headers: map[string][]string{"content-length": {"0"}}}, false},
		{"empty JSON POST", req{path: chatPath, noBody: true, headers: map[string][]string{"content-type": {"application/json"}}}, false},
		{"octet-stream body", req{path: "/ctx/files", body: "\x00\x01binary",
			headers: map[string][]string{"content-type": {"application/octet-stream"}}}, true},
		{"text body", req{path: chatPath, body: "model=o1", headers: map[string][]string{"content-type": {"text/plain"}}}, false},
		{"deflate body", req{path: "/ctx/files", body: "x\x9c\x01binary",
			headers: map[string][]string{"content-type": {"application/octet-stream"}, "content-encoding": {"deflate"}}}, false},
		{"undecoded gzip", req{path: "/ctx/files", body: gz,
			headers: map[string][]string{"content-type": {"application/octet-stream"}, "content-encoding": {"gzip, br"}}}, false},
		{"identity encoding", req{path: "/ctx/files", body: "\x00\x01binary",
			headers: map[string][]string{"content-type": {"application/octet-stream"}, "content-encoding": {"identity"}}}, true},
	}
	for _, tc := range cases {
		tc.r.provider = "openai"
		deny := mustPolicy(t, allowList("gpt-4o"))
		rejected(t, run(deny, tc.r.context()), 400)

		skip := mustPolicy(t, with(allowList("gpt-4o"), "onMissingModel", "skip"))
		ctx := tc.r.context()
		action := run(skip, ctx)
		if tc.skipPass {
			unchanged(t, action)
			if ctx.Metadata[MetadataDecision] != decisionSkipped {
				t.Errorf("%s: decision = %v", tc.name, ctx.Metadata[MetadataDecision])
			}
		} else {
			rejected(t, action, 400)
		}
	}
}

// A request that says it has a body, but reaches the policy without one, is never
// forwarded unchecked (R16).
func TestDeclaredButMissingBody(t *testing.T) {
	skip := mustPolicy(t, with(allowList("gpt-4o"), "onMissingModel", "skip"))
	for _, headers := range []map[string][]string{
		{"content-length": {"42"}},
		{"content-length": {"x"}},
		{"transfer-encoding": {"chunked"}},
	} {
		for _, provider := range []string{"openai", "bedrock"} {
			r := req{provider: provider, method: "GET", path: "/ctx/model/gpt-4o/converse", noBody: true, headers: headers}
			resp := rejected(t, run(skip, r.context()), 400)
			if resp.Fault.Code != policy.FaultCodeInvalidRequestBody {
				t.Errorf("fault code = %s", resp.Fault.Code)
			}
		}
	}
}

// Forms and multipart bodies (R2 to R5).
func TestPayload_Forms(t *testing.T) {
	p := mustPolicy(t, with(map[string]any{"models": []any{"whisper-1", "fb"}, "onMissingModel": "skip"},
		"fallback", map[string]any{"model": "fb"}))
	form := func(body string) req {
		return req{provider: "openai", path: "/ctx/audio/transcriptions", body: body,
			headers: map[string][]string{"content-type": {"application/x-www-form-urlencoded"}}}
	}
	unchanged(t, run(p, form("model=whisper-1&language=en").context()))
	mods := forwarded(t, run(p, form("language=en&model=other+model&x=1").context()))
	if string(mods.Body) != "language=en&model=fb&x=1" {
		t.Errorf("form body = %s", mods.Body)
	}
	for _, body := range []string{"model=a&model=b", "model=a&MODEL=b", "model=a&model%5B%5D=b", "model=a;b"} {
		rejectedAt(t, run(p, form(body).context()), locationPayload)
	}
	unchanged(t, run(p, form("purpose=batch").context()))

	multipart := func(parts ...string) req {
		body := ""
		for _, part := range parts {
			body += "--B\r\n" + part + "\r\n"
		}
		return req{provider: "openai", path: "/ctx/audio/transcriptions", body: body + "--B--\r\n",
			headers: map[string][]string{"content-type": {"multipart/form-data; boundary=B"}}}
	}
	file := "Content-Disposition: form-data; name=\"file\"; filename=\"a.wav\"\r\n\r\nRIFF...."
	unchanged(t, run(p, multipart(file, "Content-Disposition: form-data; name=\"model\"\r\n\r\nwhisper-1").context()))
	mods = forwarded(t, run(p, multipart(file, "Content-Disposition: form-data; name=\"model\"\r\n\r\nother").context()))
	if !strings.Contains(string(mods.Body), "name=\"model\"\r\n\r\nfb\r\n") || !strings.Contains(string(mods.Body), "RIFF....") {
		t.Errorf("multipart body = %q", mods.Body)
	}
	unchanged(t, run(p, multipart(file).context())) // POST /files: no model part, skipped
	for _, part := range []string{
		"Content-Disposition: form-data; name=\"MODEL\"\r\n\r\nother",
		"Content-Disposition: form-data; name=\"model[]\"\r\n\r\nother",
		"Content-Disposition: form-data; name*=utf-8''model\r\n\r\nother",
	} {
		rejected(t, run(p, multipart(file, "Content-Disposition: form-data; name=\"model\"\r\n\r\nwhisper-1", part).context()), 400)
	}
	bad := multipart(file)
	bad.headers = map[string][]string{"content-type": {"multipart/form-data"}}
	rejected(t, run(p, bad.context()), 400)
}

// The fallback target must not be able to forge a multipart delimiter.
func TestPayload_MultipartBoundaryInTarget(t *testing.T) {
	p := mustPolicy(t, with(allowList("--B-x"), "fallback",
		map[string]any{"mappings": []any{map[string]any{"fromPattern": "(.+)", "to": "--B-$1"}}}))
	r := req{provider: "openai", path: "/ctx/audio/transcriptions",
		body:    "--B\r\nContent-Disposition: form-data; name=\"model\"\r\n\r\nx\r\n--B--\r\n",
		headers: map[string][]string{"content-type": {"multipart/form-data; boundary=B"}}}
	rejected(t, run(p, r.context()), 500)
}
