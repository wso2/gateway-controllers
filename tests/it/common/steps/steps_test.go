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

package steps

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cucumber/godog"
	"github.com/stretchr/testify/require"
	"github.com/wso2/api-platform/tests/framework/core/components"
	frameworkruntime "github.com/wso2/api-platform/tests/framework/core/runtime"
	"github.com/wso2/api-platform/tests/framework/core/util/httpx"
	"github.com/wso2/api-platform/tests/framework/core/util/tcontext"
	"gopkg.in/yaml.v3"
)

func TestSetRequestHostExpandsContextValues(t *testing.T) {
	local := tcontext.NewLocal("runner")
	local.Set("host", "main-unique.local")
	ctx := tcontext.WithLocal(context.Background(), local)
	base := &Base{}

	require.NoError(t, base.setRequestHost(ctx, "${CTX:host}"))
	value, ok := tcontext.Get(ctx, keyRequestHost)
	require.True(t, ok)
	require.Equal(t, "main-unique.local", value)

	err := base.setRequestHost(ctx, "${CTX:missing}")
	require.ErrorContains(t, err, `no value in context for key "missing"`)
}

func TestJSONStringField(t *testing.T) {
	tests := []struct {
		name    string
		body    string
		field   string
		want    string
		wantErr bool
	}{
		{name: "nested string", body: `{"apiKey":{"apiKey":"secret"}}`, field: "apiKey.apiKey", want: "secret"},
		{name: "missing field", body: `{"status":"success"}`, field: "apiKey.apiKey", wantErr: true},
		{name: "non-string field", body: `{"totalCount":1}`, field: "totalCount", wantErr: true},
		{name: "empty string", body: `{"apiKey":" "}`, field: "apiKey", wantErr: true},
		{name: "invalid JSON", body: `{`, field: "apiKey", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := jsonStringField([]byte(tt.body), tt.field)
			if tt.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tt.want, got)
		})
	}
}

func TestGatewayListenerTLSConfig(t *testing.T) {
	t.Run("trusts the checked-in listener certificate under its own name", func(t *testing.T) {
		pem, err := gatewayListenerCertificate()
		require.NoError(t, err)

		cfg, err := gatewayListenerTLSConfig(pem)
		require.NoError(t, err)
		require.Equal(t, "localhost", cfg.ServerName)
		require.NotNil(t, cfg.RootCAs)
	})
	t.Run("rejects malformed PEM", func(t *testing.T) {
		_, err := gatewayListenerTLSConfig([]byte("not a PEM certificate"))
		require.ErrorContains(t, err, "loading the gateway listener certificate")
	})
	t.Run("rejects empty input", func(t *testing.T) {
		_, err := gatewayListenerTLSConfig(nil)
		require.ErrorContains(t, err, "loading the gateway listener certificate")
	})
	t.Run("newSuite fails on an invalid listener certificate", func(t *testing.T) {
		_, err := newSuite(nil, []byte("bad"))
		require.ErrorContains(t, err, "loading the gateway listener certificate")
	})
}

func TestJSONFieldGreaterThanComparesFractionalValues(t *testing.T) {
	tests := []struct {
		name      string
		body      string
		threshold int
		wantErr   bool
	}{
		{name: "fraction above the threshold", body: `{"n":5.5}`, threshold: 5},
		{name: "whole number above the threshold", body: `{"n":6}`, threshold: 5},
		{name: "equal to the threshold", body: `{"n":5}`, threshold: 5, wantErr: true},
		{name: "fraction below the threshold", body: `{"n":4.9}`, threshold: 5, wantErr: true},
		{name: "not a number", body: `{"n":"6"}`, threshold: 5, wantErr: true},
		{name: "missing field", body: `{"m":6}`, threshold: 5, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := tcontext.WithLocal(context.Background(), tcontext.NewLocal("runner"))
			require.NoError(t, tcontext.Set(ctx, httpx.ResponseKey, &httpx.Response{Body: []byte(tt.body)}))

			err := (&Base{}).jsonFieldGreaterThan(ctx, "n", tt.threshold)
			if tt.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
		})
	}
}

func TestSendRequestOnListenerRejectsUnknownContextValue(t *testing.T) {
	ctx := tcontext.WithLocal(context.Background(), tcontext.NewLocal("runner"))
	base := &Base{}

	err := base.sendRequestOnListener(ctx, "GET", " over HTTPS", "${CTX:missing}/card")
	require.Error(t, err)
}

func TestJSONFieldNotEqual(t *testing.T) {
	const oldToken = "previous-subscription-token"
	tests := []struct {
		name    string
		body    string
		wantErr bool
	}{
		{name: "regenerated token", body: `{"subscriptionToken":"new-subscription-token"}`},
		{name: "unchanged token", body: `{"subscriptionToken":"previous-subscription-token"}`, wantErr: true},
		{name: "empty token", body: `{"subscriptionToken":""}`, wantErr: true},
		{name: "non-string token", body: `{"subscriptionToken":1}`, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			local := tcontext.NewLocal("runner")
			local.Set("oldToken", oldToken)
			ctx := tcontext.WithLocal(context.Background(), local)
			require.NoError(t, tcontext.Set(ctx, httpx.ResponseKey, &httpx.Response{Body: []byte(tt.body)}))

			err := (&Base{}).jsonFieldNotEqual(ctx, "subscriptionToken", "${CTX:oldToken}")
			if tt.wantErr {
				require.Error(t, err)
				require.NotContains(t, err.Error(), oldToken)
				return
			}
			require.NoError(t, err)
		})
	}
}

func TestJSONFieldContainsBefore(t *testing.T) {
	tests := []struct {
		name    string
		body    string
		first   string
		second  string
		wantErr bool
	}{
		{name: "ordered values", body: `{"prompt":"instruction original prompt"}`, first: "instruction", second: "original"},
		{name: "reversed values", body: `{"prompt":"original prompt instruction"}`, first: "instruction", second: "original", wantErr: true},
		{name: "missing first value", body: `{"prompt":"original prompt"}`, first: "instruction", second: "original", wantErr: true},
		{name: "missing second value", body: `{"prompt":"instruction"}`, first: "instruction", second: "original", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := tcontext.WithLocal(context.Background(), tcontext.NewLocal("runner"))
			require.NoError(t, tcontext.Set(ctx, httpx.ResponseKey, &httpx.Response{Body: []byte(tt.body)}))

			err := (&Base{}).jsonFieldContainsBefore(ctx, "prompt", tt.first, tt.second)
			if tt.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
		})
	}
}

func TestJSONFieldEqualsJSON(t *testing.T) {
	// The response every case reads: two messages, the second with a number, true and null; and an
	// id above 2^53, where a float64 can no longer hold every integer.
	const first = `{"role":"system","content":"Be brief."}`
	const second = `{"role":"user","content":"Hi","n":1,"ok":true,"tool":null}`
	const body = `{"json":{"messages":[` + first + `,` + second + `],"id":9007199254740993}}`

	tests := []struct {
		name    string
		field   string
		want    string
		wantErr string // empty when the step must pass
	}{
		// Cases that must pass.
		{
			name:  "same value, keys in another order and extra spaces",
			field: "json.messages",
			want:  `[ {"content":"Be brief.","role":"system"}, {"tool":null,"ok":true,"n":1.0,"content":"Hi","role":"user"} ]`,
		},
		{
			name:  "a stored value is filled in",
			field: "json.messages[0]",
			want:  `{"role":"system","content":"${CTX:instruction}"}`,
		},
		{
			name:  "a string",
			field: "json.messages[1].content",
			want:  `"Hi"`,
		},
		{
			name:  "a number",
			field: "json.messages[1].n",
			want:  `1`,
		},
		{
			name:  "true",
			field: "json.messages[1].ok",
			want:  `true`,
		},
		{
			name:  "null counts as present",
			field: "json.messages[1].tool",
			want:  `null`,
		},
		{
			name:  "a large integer, exactly",
			field: "json.id",
			want:  `9007199254740993`,
		},

		// Cases that must fail.
		{
			name:    "items in another order",
			field:   "json.messages",
			want:    `[` + second + `,` + first + `]`,
			wantErr: `JSON field "json.messages": expected`,
		},
		{
			name:    "one value differs",
			field:   "json.messages[0]",
			want:    `{"role":"system","content":"Be short."}`,
			wantErr: `expected {"content":"Be short.","role":"system"}, got {"content":"Be brief.","role":"system"}`,
		},
		{
			name:    "an extra item",
			field:   "json.messages",
			want:    `[` + first + `,` + second + `,` + second + `]`,
			wantErr: `JSON field "json.messages": expected`,
		},
		{
			name:    "an object with a key missing",
			field:   "json.messages[0]",
			want:    `{"role":"system"}`,
			wantErr: `JSON field "json.messages[0]": expected`,
		},
		{
			name:    "an object with an extra key",
			field:   "json.messages[0]",
			want:    `{"role":"system","content":"Be brief.","extra":1}`,
			wantErr: `JSON field "json.messages[0]": expected`,
		},
		{
			name:    "a string where the response has a number",
			field:   "json.messages[1].n",
			want:    `"1"`,
			wantErr: `JSON field "json.messages[1].n": expected`,
		},
		{
			name:    "a large integer that rounds to the same float64",
			field:   "json.id",
			want:    `9007199254740992`,
			wantErr: `expected 9007199254740992, got 9007199254740993`,
		},
		{
			name:    "absent field",
			field:   "json.history",
			want:    `[]`,
			wantErr: "is absent",
		},
		{
			name:    "index past the end",
			field:   "json.messages[5]",
			want:    `{}`,
			wantErr: "is absent",
		},
		{
			name:    "expected value is not valid JSON",
			field:   "json.messages",
			want:    `[{"role":}]`,
			wantErr: "is not valid JSON",
		},
		{
			name:    "a stored value that was never set",
			field:   "json.messages[0]",
			want:    `{"role":"system","content":"${CTX:missing}"}`,
			wantErr: `no value in context for key "missing"`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			local := tcontext.NewLocal("runner")
			local.Set("instruction", "Be brief.")
			ctx := tcontext.WithLocal(context.Background(), local)
			require.NoError(t, tcontext.Set(ctx, httpx.ResponseKey, &httpx.Response{Body: []byte(body)}))

			err := (&Base{}).jsonFieldEqualsJSON(ctx, tt.field, &godog.DocString{Content: tt.want})
			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
				return
			}
			require.NoError(t, err)
		})
	}
}

func TestResponseHeaderPattern(t *testing.T) {
	tests := []struct {
		name    string
		pattern string
		value   string
		want    bool
	}{
		{name: "exact dynamic redirect", pattern: `^http://example\.org:[0-9]+/api-[^/]+/v1\.0/go$`, value: "http://example.org:39859/api-abc/v1.0/go", want: true},
		{name: "wrong path", pattern: `^http://example\.org:[0-9]+/api-[^/]+/v1\.0/go$`, value: "http://example.org:39859/api-abc/v1.0/other", want: false},
		{name: "invalid pattern", pattern: `[`, value: "anything", want: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			re, err := regexp.Compile(tt.pattern)
			if err != nil {
				require.False(t, tt.want)
				return
			}
			require.Equal(t, tt.want, re.MatchString(tt.value))
		})
	}
}

func TestPrometheusAssertions(t *testing.T) {
	tests := []struct {
		name       string
		body       string
		valid      bool
		metric     string
		metricSeen bool
	}{
		{
			name:       "metadata and sample",
			body:       "# HELP requests_total Requests\n# TYPE requests_total counter\nrequests_total 2\n",
			valid:      true,
			metric:     "requests_total",
			metricSeen: true,
		},
		{
			name:       "labelled sample",
			body:       "# TYPE requests_total counter\nrequests_total{method=\"GET\"} 1\n",
			valid:      true,
			metric:     "requests_total",
			metricSeen: true,
		},
		{
			name:       "comments without sample",
			body:       "# HELP requests_total Requests\n# TYPE requests_total counter\n",
			valid:      false,
			metric:     "requests_total",
			metricSeen: true,
		},
		{
			name:       "name only appears in another metric",
			body:       "# TYPE other_requests_total counter\nother_requests_total 1\n",
			valid:      true,
			metric:     "requests_total",
			metricSeen: false,
		},
		{
			name:       "empty",
			body:       "",
			valid:      false,
			metric:     "requests_total",
			metricSeen: false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.valid, validPrometheusExposition(tt.body))
			require.Equal(t, tt.metricSeen, prometheusMetricPresent(tt.body, tt.metric))
		})
	}
}

func TestCanonicalResourceTemplates(t *testing.T) {
	_, source, _, ok := runtime.Caller(0)
	require.True(t, ok)

	root := filepath.Join(filepath.Dir(source), "..", "resources", "templates")
	// Platform Gateway templates own the gateway resource envelope.
	gatewayKinds := map[string]string{
		"agent.yaml":                 "Agent",
		"graphql-api.yaml":           "GraphQLApi",
		"llm-provider-template.yaml": "LlmProviderTemplate",
		"llm-provider.yaml":          "LlmProvider",
		"llm-proxy.yaml":             "LlmProxy",
		"mcp.yaml":                   "Mcp",
		"rest-api.yaml":              "RestApi",
	}

	paths, err := filepath.Glob(filepath.Join(root, "*.yaml"))
	require.NoError(t, err)
	require.Len(t, paths, len(gatewayKinds))
	for _, path := range paths {
		name := filepath.Base(path)
		content, err := os.ReadFile(path)
		require.NoError(t, err)
		var document map[string]any
		require.NoError(t, yaml.Unmarshal(content, &document))

		expectedKind, expected := gatewayKinds[name]
		require.Truef(t, expected, "unexpected canonical template %q", name)
		require.Equal(t, expectedKind, document["kind"], "template %q", name)
		require.NotEmpty(t, document["apiVersion"], "template %q", name)
		require.NotEmpty(t, document["metadata"], "template %q", name)
		spec, ok := document["spec"].(map[string]any)
		require.True(t, ok, "template %q must define a spec mapping", name)
		require.NotNil(t, spec, "template %q", name)
	}
}

func TestJSONArrayItemSteps(t *testing.T) {
	base := &Base{}
	publish := func(t *testing.T, body string) context.Context {
		t.Helper()
		ctx := tcontext.WithLocal(context.Background(), tcontext.NewLocal("runner"))
		require.NoError(t, tcontext.Set(ctx, httpx.ResponseKey, &httpx.Response{Body: []byte(body)}))
		return ctx
	}
	const listBody = `{"list":[{"id":"a","status":"active","nested":{"kind":"x"}},{"id":"b","status":"revoked"},"not-an-object",{"id":7}]}`

	t.Run("presence", func(t *testing.T) {
		ctx := publish(t, listBody)
		require.NoError(t, base.jsonArrayItemPresence(ctx, "list", "contain", "id", "a"))
		require.NoError(t, base.jsonArrayItemPresence(ctx, "list", "contain", "id", "7"), "numbers match their rendered value")
		require.NoError(t, base.jsonArrayItemPresence(ctx, "list", "not contain", "id", "c"))
		require.Error(t, base.jsonArrayItemPresence(ctx, "list", "contain", "id", "c"))
		require.Error(t, base.jsonArrayItemPresence(ctx, "list", "not contain", "id", "b"))
		require.Error(t, base.jsonArrayItemPresence(ctx, "list", "sometimes contain", "id", "a"))
	})
	t.Run("root array", func(t *testing.T) {
		ctx := publish(t, `[{"name":"k1","artifactUuid":"u1"},{"name":"k2"}]`)
		require.NoError(t, base.jsonArrayItemPresence(ctx, "", "contain", "name", "k2"))
		require.NoError(t, base.jsonArrayItemFieldIs(ctx, "", "name", "k1", "artifactUuid", "u1"))
	})
	t.Run("selected item field", func(t *testing.T) {
		ctx := publish(t, listBody)
		require.NoError(t, base.jsonArrayItemFieldIs(ctx, "list", "id", "a", "status", "active"))
		require.NoError(t, base.jsonArrayItemFieldIs(ctx, "list", "id", "a", "nested.kind", "x"))
		require.ErrorContains(t, base.jsonArrayItemFieldIs(ctx, "list", "id", "a", "status", "revoked"), `expected "revoked"`)
		require.ErrorContains(t, base.jsonArrayItemFieldIs(ctx, "list", "id", "b", "nested", "x"), "has no field")
		require.ErrorContains(t, base.jsonArrayItemFieldIs(ctx, "list", "id", "z", "status", "active"), "has 0 items")
		require.NoError(t, base.jsonArrayItemFieldAbsent(ctx, "list", "id", "b", "nested"))
		require.ErrorContains(t, base.jsonArrayItemFieldAbsent(ctx, "list", "id", "a", "nested"), "should not have field")
	})
	t.Run("ambiguous selection", func(t *testing.T) {
		ctx := publish(t, `{"list":[{"id":"dup","v":1},{"id":"dup","v":2}]}`)
		require.ErrorContains(t, base.jsonArrayItemFieldIs(ctx, "list", "id", "dup", "v", "1"), "want exactly one")
	})
	t.Run("expands context values", func(t *testing.T) {
		ctx := publish(t, listBody)
		local, ok := tcontext.LocalOf(ctx)
		require.True(t, ok)
		local.Set("keyId", "a")
		require.NoError(t, base.jsonArrayItemFieldIs(ctx, "list", "id", "${CTX:keyId}", "status", "active"))
	})
	t.Run("malformed input", func(t *testing.T) {
		require.ErrorContains(t, base.jsonArrayItemPresence(publish(t, `{`), "list", "contain", "id", "a"), "not JSON")
		require.ErrorContains(t, base.jsonArrayItemPresence(publish(t, `{"list":{}}`), "list", "contain", "id", "a"), "not an array")
		require.ErrorContains(t, base.jsonArrayItemPresence(publish(t, `{}`), "list", "contain", "id", "a"), "absent")
	})
}

func headerTable(t *testing.T, rows ...[]string) *godog.Table {
	t.Helper()
	type cell struct {
		Value string `json:"value"`
	}
	type row struct {
		Cells []cell `json:"cells"`
	}
	payload := struct {
		Rows []row `json:"rows"`
	}{}
	for _, values := range rows {
		r := row{}
		for _, v := range values {
			r.Cells = append(r.Cells, cell{Value: v})
		}
		payload.Rows = append(payload.Rows, r)
	}
	raw, err := json.Marshal(payload)
	require.NoError(t, err)
	table := &godog.Table{}
	require.NoError(t, json.Unmarshal(raw, table))
	return table
}

func TestPerRequestHeaders(t *testing.T) {
	local := tcontext.NewLocal("runner")
	local.Set("uid", "run-1")
	ctx := tcontext.WithLocal(context.Background(), local)

	headers, err := perRequestHeaders(ctx, headerTable(t,
		[]string{"x-correlation-id", "${CTX:uid}"}, []string{" X-Secret ", "secret"}))
	require.NoError(t, err)
	require.Equal(t, []perRequestHeader{
		{name: "X-Correlation-Id", prefix: "run-1"}, {name: "X-Secret", prefix: "secret"},
	}, headers)

	tests := []struct {
		name  string
		table *godog.Table
		want  string
	}{
		{name: "nil table", want: "table is required"},
		{name: "empty table", table: &godog.Table{}, want: "table is required"},
		{name: "wrong cell count", table: headerTable(t, []string{"X-A"}), want: "exactly two cells"},
		{name: "empty name", table: headerTable(t, []string{" ", "a"}), want: "empty header name"},
		{name: "empty prefix", table: headerTable(t, []string{"X-A", " "}), want: "empty value prefix"},
		{name: "duplicate", table: headerTable(t, []string{"X-A", "a"}, []string{"x-a", "b"}), want: "duplicate"},
		{name: "missing context", table: headerTable(t, []string{"X-A", "${CTX:missing}"}), want: "missing"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := perRequestHeaders(ctx, tt.table)
			require.ErrorContains(t, err, tt.want)
		})
	}
}

func TestConcurrentRequests(t *testing.T) {
	shared := map[string]string{"Authorization": "Basic x"}
	requests := concurrentRequests(3, "GET", "http://gw/p", "host.local", shared,
		[]perRequestHeader{{name: "X-Correlation-Id", prefix: "run"}})

	require.Len(t, requests, 3)
	for i, req := range requests {
		require.Equal(t, "GET", req.Method)
		require.Equal(t, "http://gw/p", req.URL)
		require.Equal(t, "host.local", req.Host)
		require.Equal(t, "Basic x", req.Headers["Authorization"])
		require.Equal(t, fmt.Sprintf("run-%d", i+1), req.Headers["X-Correlation-Id"])
	}
	require.Len(t, shared, 1, "shared headers must not be modified")
	require.NotNil(t, concurrentRequests(1, "GET", "u", "", nil, nil)[0].Headers)
}

func TestSendAllConcurrently(t *testing.T) {
	var inFlight, peak atomic.Int32
	var mu sync.Mutex
	seen := map[string]int{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		current := inFlight.Add(1)
		defer inFlight.Add(-1)
		for {
			old := peak.Load()
			if current <= old || peak.CompareAndSwap(old, current) {
				break
			}
		}
		time.Sleep(20 * time.Millisecond)
		id := r.Header.Get("X-Correlation-Id")
		mu.Lock()
		seen[id]++
		mu.Unlock()
		if strings.HasSuffix(id, "-fail") {
			w.WriteHeader(http.StatusInternalServerError)
		}
	}))
	defer server.Close()
	client := httpx.NewClient(httpx.Options{})

	requests := concurrentRequests(12, "GET", server.URL, "", nil,
		[]perRequestHeader{{name: "X-Correlation-Id", prefix: "req"}})
	require.NoError(t, sendAllConcurrently(context.Background(), client, requests, 4))
	require.Len(t, seen, 12)
	for id, count := range seen {
		require.Equal(t, 1, count, "request %s", id)
	}
	require.LessOrEqual(t, peak.Load(), int32(4))
	require.Greater(t, peak.Load(), int32(1))

	failing := []httpx.Request{
		{Method: "GET", URL: server.URL, Headers: map[string]string{"X-Correlation-Id": "ok"}},
		{Method: "GET", URL: server.URL, Headers: map[string]string{"X-Correlation-Id": "b-fail"}},
	}
	err := sendAllConcurrently(context.Background(), client, failing, 2)
	require.ErrorContains(t, err, "request 2 of 2 returned")

	require.ErrorContains(t, sendAllConcurrently(context.Background(), client, requests, 0), "must be positive")
	require.ErrorContains(t, sendAllConcurrently(context.Background(), nil, requests, 1), "client is required")
	require.NoError(t, sendAllConcurrently(context.Background(), client, nil, 1))
}

func TestSendConcurrentRejectsInvalidCount(t *testing.T) {
	ctx := tcontext.WithLocal(context.Background(), tcontext.NewLocal("runner"))
	table := headerTable(t, []string{"X-A", "a"})
	for _, n := range []int{0, -1, maxConcurrentSendRequests + 1} {
		require.ErrorContains(t, (&Base{}).sendConcurrent(ctx, n, "GET", "/p", table), "must be between")
	}
}

// sendConcurrent is a funnel exception: it clears the previously published response and
// publishes none of its own, whether its requests succeed or fail, so a later response
// assertion can neither pass against a stale response nor read an arbitrary concurrent one.
func TestSendUntilStatusAndBodyContainsWaitsForTheBodyNotJustTheStatus(t *testing.T) {
	var calls atomic.Int32
	var sentBody atomic.Bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// The body-less step sends neither a body nor the Content-Type the with-body step adds.
		if got, _ := io.ReadAll(r.Body); len(got) > 0 || r.Header.Get("Content-Type") != "" {
			sentBody.Store(true)
		}
		w.WriteHeader(http.StatusServiceUnavailable)
		// The first answers are the router's 503 with no body; only later does it carry the cause.
		if calls.Add(1) > 2 {
			_, _ = w.Write([]byte("upstream connect error or disconnect/reset before headers"))
		}
	}))
	t.Cleanup(server.Close)

	const gatewayPort = 8080
	definition := &components.Definition{
		Name:      "platform-gateway",
		Alias:     "platform-gateway",
		Endpoints: []components.Endpoint{{Name: "http", Port: gatewayPort, Scheme: "http"}},
	}
	instance, err := components.NewInstance(definition, 0, 1, "127.0.0.1",
		map[int]int{gatewayPort: server.Listener.Addr().(*net.TCPAddr).Port})
	require.NoError(t, err)
	instances := components.NewSet()
	require.NoError(t, instances.Add(instance))
	base := &Base{
		topo:   &frameworkruntime.Topology{Instances: instances},
		funnel: httpx.NewFunnel(httpx.NewClient(httpx.Options{Timeout: 5 * time.Second}), 0, 0),
	}

	ctx := publishedContext(t, &httpx.Response{StatusCode: http.StatusTeapot})
	require.NoError(t, base.sendUntilStatusAndBodyContains(ctx, "get", "/api/v1/resource", http.StatusServiceUnavailable,
		"upstream connect error"))
	require.GreaterOrEqual(t, int(calls.Load()), 3, "a 503 with an empty body must not satisfy the wait")
	require.False(t, sentBody.Load(), "the body-less step must send no body and no Content-Type")
	resp, err := httpx.Published(ctx)
	require.NoError(t, err)
	require.Equal(t, http.StatusServiceUnavailable, resp.StatusCode)
	require.Contains(t, string(resp.Body), "upstream connect error")
}

// The policy engine answers 500 {"error":"Internal Server Error"} while it does not yet hold a new
// route's policy chain. A scenario that expects a 500 of its own must not stop at that one.
func TestSendUntilStatusAndBodyContainsWithBodySkipsTheWarmUp500(t *testing.T) {
	var calls atomic.Int32
	var bodies sync.Map
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := calls.Add(1)
		got, _ := io.ReadAll(r.Body)
		bodies.Store(n, string(got)+"|"+r.Header.Get("Content-Type"))
		w.WriteHeader(http.StatusInternalServerError)
		if n <= 2 {
			_, _ = w.Write([]byte(`{"error":"Internal Server Error"}`))
			return
		}
		_, _ = w.Write([]byte(`data: {"error":{"code":500,"message":"anthropic stream error"}}`))
	}))
	t.Cleanup(server.Close)

	const gatewayPort = 8080
	definition := &components.Definition{
		Name:      "platform-gateway",
		Alias:     "platform-gateway",
		Endpoints: []components.Endpoint{{Name: "http", Port: gatewayPort, Scheme: "http"}},
	}
	instance, err := components.NewInstance(definition, 0, 1, "127.0.0.1",
		map[int]int{gatewayPort: server.Listener.Addr().(*net.TCPAddr).Port})
	require.NoError(t, err)
	instances := components.NewSet()
	require.NoError(t, instances.Add(instance))
	base := &Base{
		topo:   &frameworkruntime.Topology{Instances: instances},
		funnel: httpx.NewFunnel(httpx.NewClient(httpx.Options{Timeout: 5 * time.Second}), 0, 0),
	}

	ctx := publishedContext(t, &httpx.Response{StatusCode: http.StatusTeapot})
	require.NoError(t, base.sendUntilStatusAndBodyContainsWithBody(ctx, "post", "/proxy/chat/completions",
		http.StatusInternalServerError, "anthropic stream error", &godog.DocString{Content: `{"stream":true}`}))
	require.Equal(t, int32(3), calls.Load(), "the warm-up 500s must not satisfy the wait")
	for i := int32(1); i <= calls.Load(); i++ {
		got, ok := bodies.Load(i)
		require.True(t, ok)
		require.Equal(t, `{"stream":true}|application/json`, got, "request %d must carry the body", i)
	}
	resp, err := httpx.Published(ctx)
	require.NoError(t, err)
	require.Equal(t, http.StatusInternalServerError, resp.StatusCode)
	require.Contains(t, string(resp.Body), "anthropic stream error")

	// The text alone is not enough either: an answer carrying it with another status must not
	// end the wait. Scenarios that use this step may assert nothing but the body afterwards.
	var wrongStatus atomic.Int32
	statusServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if wrongStatus.Add(1) == 1 {
			w.WriteHeader(http.StatusBadGateway)
		} else {
			w.WriteHeader(http.StatusInternalServerError)
		}
		_, _ = w.Write([]byte("anthropic stream error"))
	}))
	t.Cleanup(statusServer.Close)
	statusInstance, err := components.NewInstance(definition, 0, 1, "127.0.0.1",
		map[int]int{gatewayPort: statusServer.Listener.Addr().(*net.TCPAddr).Port})
	require.NoError(t, err)
	statusInstances := components.NewSet()
	require.NoError(t, statusInstances.Add(statusInstance))
	base.topo = &frameworkruntime.Topology{Instances: statusInstances}
	require.NoError(t, base.sendUntilStatusAndBodyContainsWithBody(ctx, "post", "/proxy/chat/completions",
		http.StatusInternalServerError, "anthropic stream error", &godog.DocString{Content: `{"stream":true}`}))
	require.Equal(t, int32(2), wrongStatus.Load(), "a 502 that carries the text must not satisfy the wait")
}

func TestSendConcurrentLeavesNoPublishedResponse(t *testing.T) {
	var mu sync.Mutex
	seen := map[string]string{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := r.Header.Get("X-Correlation-Id")
		mu.Lock()
		seen[id] = r.Method + " " + r.URL.Path
		mu.Unlock()
		if id == "fail-2" {
			w.WriteHeader(http.StatusInternalServerError)
		}
	}))
	t.Cleanup(server.Close)

	const gatewayPort = 8080
	definition := &components.Definition{
		Name:      "platform-gateway",
		Alias:     "platform-gateway",
		Endpoints: []components.Endpoint{{Name: "http", Port: gatewayPort, Scheme: "http"}},
	}
	instance, err := components.NewInstance(definition, 0, 1, "127.0.0.1",
		map[int]int{gatewayPort: server.Listener.Addr().(*net.TCPAddr).Port})
	require.NoError(t, err)
	instances := components.NewSet()
	require.NoError(t, instances.Add(instance))
	base := &Base{
		topo:   &frameworkruntime.Topology{Instances: instances},
		funnel: httpx.NewFunnel(httpx.NewClient(httpx.Options{Timeout: 5 * time.Second}), 0, 0),
	}
	stale := &httpx.Response{StatusCode: http.StatusTeapot}

	ctx := publishedContext(t, stale)
	require.NoError(t, base.sendConcurrent(ctx, 3, "get", "/api/v1/resource",
		headerTable(t, []string{"X-Correlation-Id", "req"})))
	require.Equal(t, map[string]string{
		"req-1": "GET /api/v1/resource",
		"req-2": "GET /api/v1/resource",
		"req-3": "GET /api/v1/resource",
	}, seen)
	_, err = httpx.Published(ctx)
	require.ErrorContains(t, err, "no response has been published")

	ctx = publishedContext(t, stale)
	require.ErrorContains(t, base.sendConcurrent(ctx, 2, "GET", "/api/v1/resource",
		headerTable(t, []string{"X-Correlation-Id", "fail"})), "request 2 of 2 returned")
	_, err = httpx.Published(ctx)
	require.ErrorContains(t, err, "no response has been published")
}

func TestNumberedRequests(t *testing.T) {
	gatewayURL := func(path string) (string, error) { return "http://gw" + path, nil }
	shared := map[string]string{"Content-Type": "application/json"}
	build, err := numberedRequests(3, "POST", "/items/{i}", []byte(`{"order":{i},"note":"n-{i}"}`),
		"host.local", shared, gatewayURL)
	require.NoError(t, err)
	requests := []httpx.Request{build(0), build(1), build(2)}
	for i, request := range requests {
		n := strconv.Itoa(i + 1)
		require.Equal(t, "POST", request.Method)
		require.Equal(t, "http://gw/items/"+n, request.URL)
		require.Equal(t, `{"order":`+n+`,"note":"n-`+n+`"}`, string(request.Body))
		require.Equal(t, "host.local", request.Host)
		require.Equal(t, shared, request.Headers)
	}
	requests[0].Headers["X-Changed"] = "1"
	require.NotContains(t, requests[1].Headers, "X-Changed")
	require.NotContains(t, build(0).Headers, "X-Changed", "every build returns fresh headers")
	require.NotContains(t, shared, "X-Changed")

	pathOnly, err := numberedRequests(2, "GET", "/items/{i}", nil, "", nil, gatewayURL)
	require.NoError(t, err)
	require.Equal(t, "http://gw/items/2", pathOnly(1).URL)
	require.Empty(t, pathOnly(1).Body)
	require.NotNil(t, pathOnly(1).Headers)

	bodyOnly, err := numberedRequests(2, "POST", "/items", []byte(`{"order":{i}}`), "", nil, gatewayURL)
	require.NoError(t, err)
	require.Equal(t, "http://gw/items", bodyOnly(1).URL)
	require.Equal(t, `{"order":2}`, string(bodyOnly(1).Body))

	_, err = numberedRequests(2, "POST", "/items", []byte(`{"order":1}`), "", nil, gatewayURL)
	require.ErrorContains(t, err, "must contain {i}")
	_, err = numberedRequests(1, "GET", "/items/{i}", nil, "", nil,
		func(string) (string, error) { return "", errors.New("no gateway") })
	require.ErrorContains(t, err, "no gateway")
}

func TestSendEachConcurrentlyBuildsRequestsOnlyWithinTheInFlightLimit(t *testing.T) {
	var outstanding, peak atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(20 * time.Millisecond)
		outstanding.Add(-1)
	}))
	defer server.Close()
	client := httpx.NewClient(httpx.Options{})

	build := func(i int) httpx.Request {
		current := outstanding.Add(1)
		for {
			old := peak.Load()
			if current <= old || peak.CompareAndSwap(old, current) {
				break
			}
		}
		return httpx.Request{Method: "GET", URL: server.URL}
	}
	require.NoError(t, sendEachConcurrently(context.Background(), client, 12, build, nil, 3))
	require.LessOrEqual(t, peak.Load(), int32(3), "a request is built only once it holds a slot")
	require.Greater(t, peak.Load(), int32(1))
}

func TestSendConcurrentWithBodyRejectsInvalidInput(t *testing.T) {
	ctx := publishedContext(t, &httpx.Response{StatusCode: http.StatusTeapot})
	body := &godog.DocString{Content: `{"order":{i}}`}
	for _, n := range []int{0, -1, maxConcurrentSendRequests + 1} {
		require.ErrorContains(t, (&Base{}).sendConcurrentWithBody(ctx, n, "POST", "/items", body), "must be between")
	}
	require.ErrorContains(t, (&Base{}).sendConcurrentWithBody(ctx, 1, "POST", "/items", nil), "per-request body is required")
}

func TestSendConcurrentWithBodySendsEachNumberedRequest(t *testing.T) {
	var mu sync.Mutex
	seen := map[string]string{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		seen[r.URL.Path] = r.Method + " " + r.Header.Get("Content-Type") + " " + string(body)
		mu.Unlock()
		if r.URL.Path == "/items/fail-2" {
			w.WriteHeader(http.StatusInternalServerError)
		}
	}))
	t.Cleanup(server.Close)

	const gatewayPort = 8080
	definition := &components.Definition{
		Name:      "platform-gateway",
		Alias:     "platform-gateway",
		Endpoints: []components.Endpoint{{Name: "http", Port: gatewayPort, Scheme: "http"}},
	}
	instance, err := components.NewInstance(definition, 0, 1, "127.0.0.1",
		map[int]int{gatewayPort: server.Listener.Addr().(*net.TCPAddr).Port})
	require.NoError(t, err)
	instances := components.NewSet()
	require.NoError(t, instances.Add(instance))
	base := &Base{
		topo:   &frameworkruntime.Topology{Instances: instances},
		funnel: httpx.NewFunnel(httpx.NewClient(httpx.Options{Timeout: 5 * time.Second}), 0, 0),
	}
	stale := &httpx.Response{StatusCode: http.StatusTeapot}

	ctx := publishedContext(t, stale)
	require.NoError(t, base.sendConcurrentWithBody(ctx, 3, "post", "/items/{i}",
		&godog.DocString{Content: `{"order":{i}}`}))
	require.Equal(t, map[string]string{
		"/items/1": `POST application/json {"order":1}`,
		"/items/2": `POST application/json {"order":2}`,
		"/items/3": `POST application/json {"order":3}`,
	}, seen)
	_, err = httpx.Published(ctx)
	require.ErrorContains(t, err, "no response has been published")

	ctx = publishedContext(t, stale)
	require.ErrorContains(t, base.sendConcurrentWithBody(ctx, 2, "POST", "/items/fail-{i}",
		&godog.DocString{Content: `{}`}), "request 2 of 2 returned")
	_, err = httpx.Published(ctx)
	require.ErrorContains(t, err, "no response has been published")
}

func publishedContext(t *testing.T, resp *httpx.Response) context.Context {
	t.Helper()
	ctx := tcontext.WithLocal(context.Background(), tcontext.NewLocal("runner"))
	require.NoError(t, tcontext.Set(ctx, httpx.ResponseKey, resp))
	return ctx
}

func TestStoreResponseBodyKeepsTheExactBytes(t *testing.T) {
	base := &Base{}
	body := "{\"name\": \"Trip Planner\"}\n"
	ctx := publishedContext(t, &httpx.Response{StatusCode: 200, Body: []byte(body)})

	require.NoError(t, base.storeResponseBody(ctx, "card"))
	value, ok := tcontext.Get(ctx, "card")
	require.True(t, ok)
	require.Equal(t, body, value, "the stored body must keep its whitespace for a byte comparison")

	require.ErrorContains(t, base.storeResponseBody(ctx, " "), "empty key")
	empty := publishedContext(t, &httpx.Response{StatusCode: 304})
	require.ErrorContains(t, base.storeResponseBody(empty, "card"), "empty response body")
	require.Error(t, base.storeResponseBody(tcontext.WithLocal(context.Background(), tcontext.NewLocal("r")), "card"),
		"nothing published")
	noLocal := context.Background()
	require.Error(t, base.storeResponseBody(noLocal, "card"))
}

func TestStoreResponseHeaderRequiresTheHeader(t *testing.T) {
	base := &Base{}
	ctx := publishedContext(t, &httpx.Response{StatusCode: 200, Headers: map[string][]string{"Etag": {`"abc"`}}})

	require.NoError(t, base.storeResponseHeader(ctx, "ETag", "etag"))
	value, ok := tcontext.Get(ctx, "etag")
	require.True(t, ok)
	require.Equal(t, `"abc"`, value)

	require.ErrorContains(t, base.storeResponseHeader(ctx, "X-Missing", "missing"), "did not send it")
	require.ErrorContains(t, base.storeResponseHeader(ctx, "ETag", ""), "empty key")
}

// A generated identity replaces a scenario header of the same name in any case, so the request
// always carries the generated value; other scenario headers are kept.
func TestSetRequestHeaderReplacesNamesDifferingOnlyInCase(t *testing.T) {
	headers := withRequestHeaders(map[string]string{
		"x-request-id": "from-scenario",
		"X-REQUEST-ID": "also-from-scenario",
		"Accept":       "application/json",
	})
	setRequestHeader(headers, "X-Request-Id", "request-1")
	require.Equal(t, map[string]string{"X-Request-Id": "request-1", "Accept": "application/json"}, headers)
}

// A header passes only when it is sent once with the wanted value; a second value, before or after
// it, fails, as does an absent header.
func TestResponseHeaderOnlyValue(t *testing.T) {
	base := &Base{}
	withValues := func(values ...string) context.Context {
		return publishedContext(t, &httpx.Response{StatusCode: 200, Headers: http.Header{"X-Set": values}})
	}

	require.NoError(t, base.responseHeaderOnlyValue(withValues("gateway-value"), "x-set", "gateway-value"))
	require.ErrorContains(t, base.responseHeaderOnlyValue(withValues("gateway-value", "backend"), "X-Set", "gateway-value"),
		"only the value")
	require.ErrorContains(t, base.responseHeaderOnlyValue(withValues("backend", "gateway-value"), "X-Set", "gateway-value"),
		"only the value")
	require.ErrorContains(t, base.responseHeaderOnlyValue(withValues("backend"), "X-Set", "gateway-value"),
		"only the value")
	require.ErrorContains(t, base.responseHeaderOnlyValue(withValues(), "X-Set", "gateway-value"), "only the value")
}

func TestResponseHeaderNotEquals(t *testing.T) {
	base := &Base{}
	ctx := publishedContext(t, &httpx.Response{StatusCode: 200, Headers: map[string][]string{"Etag": {`"new"`}}})
	require.NoError(t, tcontext.Set(ctx, "old", `"old"`))
	require.NoError(t, tcontext.Set(ctx, "same", `"new"`))

	require.NoError(t, base.responseHeaderNotEquals(ctx, "ETag", "${CTX:old}"))
	require.ErrorContains(t, base.responseHeaderNotEquals(ctx, "etag", "${CTX:same}"), "not to be")
	require.NoError(t, base.responseHeaderNotEquals(ctx, "X-Absent", "anything"), "an absent header is not the value")
	require.Error(t, base.responseHeaderNotEquals(ctx, "ETag", "${CTX:unknown}"))
}

func TestHeaderCondition(t *testing.T) {
	response := &httpx.Response{StatusCode: 200, Headers: map[string][]string{"X-Aws-Access-Key-Id": {"ASIA1"}}}
	absent := &httpx.Response{StatusCode: 403}

	is := headerCondition("x-aws-access-key-id", "ASIA1", false)
	require.True(t, is(response), "header names match case-insensitively")
	require.False(t, is(absent))
	require.False(t, is(nil))
	require.False(t, headerCondition("X-Aws-Access-Key-Id", "ASIA2", false)(response))

	isNot := headerCondition("X-Aws-Access-Key-Id", "ASIA1", true)
	require.False(t, isNot(response))
	require.True(t, headerCondition("X-Aws-Access-Key-Id", "ASIA2", true)(response))
	require.False(t, isNot(absent), "an absent header keeps a negated wait polling")
	require.False(t, isNot(nil), "no response satisfies either condition")

	require.True(t, headerCondition("X-Absent", "", false)(response), "an absent header equals the empty value")
	require.False(t, headerCondition("X-Absent", "", true)(response))
}

func TestExpectedErrorPathRejectsUnsafeSegments(t *testing.T) {
	path, err := expectedErrorPath("root", "1.2.0", "jwt-auth-missing-token")
	require.NoError(t, err)
	require.Equal(t, filepath.Join("root", "resources", "expected-error-responses", "jwt-auth-missing-token.json"), path)

	for _, id := range []string{"", "../escape", "Upper", "with space", "trailing-", "a/b"} {
		_, err := expectedErrorPath("root", "1.2.0", id)
		require.Error(t, err, "id %q", id)
	}
	for _, version := range []string{"", "..", "../x", "a/b", ".hidden"} {
		_, err := expectedErrorPath("root", version, "ok")
		require.Error(t, err, "version %q", version)
	}
	_, err = expectedErrorPath("", "1.2.0", "ok")
	require.Error(t, err)
}

func TestExpectedErrorPathPrefersAVersionOverride(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "resources", "expected-error-responses")
	shared := filepath.Join(dir, "jwt-auth-missing-token.json")
	override := filepath.Join(dir, "1.1.0", "jwt-auth-missing-token.json")
	require.NoError(t, os.MkdirAll(filepath.Dir(override), 0o755))
	require.NoError(t, os.WriteFile(override, []byte("{}"), 0o644))

	path, err := expectedErrorPath(root, "1.1.0", "jwt-auth-missing-token")
	require.NoError(t, err)
	require.Equal(t, override, path, "the version's own file wins")

	path, err = expectedErrorPath(root, "1.2.0", "jwt-auth-missing-token")
	require.NoError(t, err)
	require.Equal(t, shared, path, "a version without an override uses the shared file")
}

func TestNormalizeErrorResponseKeepsOnlyPinnedHeadersAndMasksVolatileValues(t *testing.T) {
	headers := http.Header{}
	headers.Set("Content-Type", "application/json")
	headers.Set("WWW-Authenticate", `Bearer realm="api"`)
	headers.Set("Date", "Mon, 05 Oct 2026 04:59:35 GMT")
	headers.Set("X-Request-Id", "3f2a1c9e-1b2c-4d5e-8f90-123456789abc")
	body := []byte(`{"message":"API orders_abcde_7 rejected at 2026-10-05T04:59:35Z",` +
		`"id":"3f2a1c9e-1b2c-4d5e-8f90-123456789abc","nested":[{"ctx":"/orders-abcde-12"}],"n":3}`)

	got, err := normalizeErrorResponse(401, headers, body, "abcde")
	require.NoError(t, err)

	require.Equal(t, 401, got.Status)
	require.Equal(t, map[string]string{
		"content-type":     "application/json",
		"www-authenticate": `Bearer realm="api"`,
	}, got.Headers)
	require.JSONEq(t, `{"message":"API orders<unique> rejected at <timestamp>","id":"<uuid>",`+
		`"nested":[{"ctx":"/orders<unique>"}],"n":3}`, string(got.Body))
	require.Nil(t, got.BodyText)
}

func TestNormalizeErrorResponseHandlesTextAndEmptyBodies(t *testing.T) {
	text, err := normalizeErrorResponse(503, http.Header{}, []byte("no healthy upstream"), "")
	require.NoError(t, err)
	require.NotNil(t, text.BodyText)
	require.Equal(t, "no healthy upstream", *text.BodyText)
	require.Nil(t, text.Body)
	require.Nil(t, text.Headers)

	empty, err := normalizeErrorResponse(204, nil, nil, "")
	require.NoError(t, err)
	require.Equal(t, normalizedErrorResponse{Status: 204}, empty)

	blank, err := normalizeErrorResponse(200, nil, []byte("  \n"), "")
	require.NoError(t, err)
	require.Nil(t, blank.Body)
	require.Nil(t, blank.BodyText)
}

func TestMatchExpectedErrorRecordsThenComparesStructurally(t *testing.T) {
	path := filepath.Join(t.TempDir(), "resources", "expected-error-responses", "1.2.0", "case.json")
	first, err := normalizeErrorResponse(422, http.Header{"Content-Type": {"application/json"}},
		[]byte(`{"b":2,"a":1}`), "")
	require.NoError(t, err)

	require.Error(t, matchExpectedError(path, first, expectedErrorCompare), "a missing expected error response must fail, not record")
	require.NoError(t, matchExpectedError(path, first, expectedErrorRecord))
	recorded, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Contains(t, string(recorded), `"a": 1`)

	reordered, err := normalizeErrorResponse(422, http.Header{"Content-Type": {"application/json"}},
		[]byte(`{ "a": 1, "b": 2 }`), "")
	require.NoError(t, err)
	require.NoError(t, matchExpectedError(path, reordered, expectedErrorCompare), "key order and whitespace are not a change")

	changed, err := normalizeErrorResponse(422, http.Header{"Content-Type": {"application/json"}},
		[]byte(`{"a":1,"b":3}`), "")
	require.NoError(t, err)
	require.ErrorContains(t, matchExpectedError(path, changed, expectedErrorCompare), "differs")

	status, err := normalizeErrorResponse(400, http.Header{"Content-Type": {"application/json"}},
		[]byte(`{"a":1,"b":2}`), "")
	require.NoError(t, err)
	require.Error(t, matchExpectedError(path, status, expectedErrorCompare), "a different status is a change")

	require.NoError(t, os.WriteFile(path, []byte("not json"), 0o644))
	require.ErrorContains(t, matchExpectedError(path, first, expectedErrorCompare), "not an expected error response")
}

func TestExpectedErrorModeRequested(t *testing.T) {
	cases := []struct {
		update, accept string
		want           expectedErrorMode
	}{
		{"", "", expectedErrorCompare},
		{"0", "no", expectedErrorCompare},
		{"1", "", expectedErrorRecord},
		{"TRUE", "1", expectedErrorRecord},
		{"", "true", expectedErrorAccept},
	}
	for _, c := range cases {
		t.Setenv(EnvRecordExpectedErrors, c.update)
		t.Setenv(EnvAcceptErrorChanges, c.accept)
		require.Equal(t, c.want, expectedErrorModeRequested(), "update %q accept %q", c.update, c.accept)
	}
}

func TestMatchExpectedErrorAcceptsARecordedChange(t *testing.T) {
	path := filepath.Join(t.TempDir(), "expected error response", "case.json")
	accepted := strings.TrimSuffix(path, ".json") + acceptedSuffix
	released, err := normalizeErrorResponse(401, nil, []byte(`{"error":"Unauthorized"}`), "")
	require.NoError(t, err)
	changed, err := normalizeErrorResponse(401, nil, []byte(`{"jsonrpc":"2.0","error":{"code":-32600}}`), "")
	require.NoError(t, err)
	other, err := normalizeErrorResponse(401, nil, []byte(`{"error":"something else"}`), "")
	require.NoError(t, err)

	require.Error(t, matchExpectedError(path, changed, expectedErrorAccept), "accepting needs an expected error response first")
	require.NoError(t, matchExpectedError(path, released, expectedErrorRecord))
	require.ErrorContains(t, matchExpectedError(path, changed, expectedErrorCompare), "differs")

	require.NoError(t, matchExpectedError(path, changed, expectedErrorAccept))
	require.FileExists(t, accepted)
	require.NoError(t, matchExpectedError(path, changed, expectedErrorCompare), "the accepted change passes")
	require.NoError(t, matchExpectedError(path, released, expectedErrorCompare), "and so does the expected error response")
	require.ErrorContains(t, matchExpectedError(path, other, expectedErrorCompare), "matches neither")

	require.NoError(t, matchExpectedError(path, released, expectedErrorAccept))
	_, statErr := os.Stat(accepted)
	require.NoError(t, statErr, "a response matching the expected error response leaves the accepted change alone")
}

func TestNormalizeErrorResponseMasksStreamIdentifiers(t *testing.T) {
	stream := "data: {\"created\":1791279593,\"id\":\"chatcmpl-388035d47928447293f25cb81cba71ef\"}\n\n"
	got, err := normalizeErrorResponse(200, nil, []byte(stream), "")
	require.NoError(t, err)
	require.NotNil(t, got.BodyText)
	require.Equal(t, "data: {\"created\":\"<unix-time>\",\"id\":\"chatcmpl-<hex-id>\"}\n\n", *got.BodyText)

	body, err := normalizeErrorResponse(200, nil, []byte(`{"created":1791279593,"count":3}`), "")
	require.NoError(t, err)
	require.JSONEq(t, `{"created":"<unix-time>","count":3}`, string(body.Body),
		"only the created time is masked; other numbers are compared")
}

func TestNormalizeErrorResponsePinsRateLimitHeaders(t *testing.T) {
	headers := http.Header{}
	headers.Set("Content-Type", "application/json")
	headers.Set("X-RateLimit-Limit", "1")
	headers.Set("X-RateLimit-Remaining", "0")
	headers.Set("X-RateLimit-Quota", "default")
	headers.Set("RateLimit-Policy", `"default";q=1;w=3600`)
	headers.Set("RateLimit", `"default";r=0;t=1712, "burst";r=4;t=58`)
	headers.Set("X-RateLimit-Reset", "1791212400")
	headers.Set("Retry-After", "1712")
	headers.Set("Location", "https://example.test/moved")
	headers.Set("X-Envoy-Upstream-Service-Time", "12")

	got, err := normalizeErrorResponse(429, headers, nil, "")
	require.NoError(t, err)
	require.Equal(t, map[string]string{
		"content-type":          "application/json",
		"x-ratelimit-limit":     "1",
		"x-ratelimit-remaining": "0",
		"x-ratelimit-quota":     "default",
		"ratelimit-policy":      `"default";q=1;w=3600`,
		"ratelimit":             `"default";r=0;t=<seconds>, "burst";r=4;t=<seconds>`,
		"x-ratelimit-reset":     "<present>",
		"retry-after":           "<present>",
		"location":              "https://example.test/moved",
	}, got.Headers)

	later := headers.Clone()
	later.Set("RateLimit", `"default";r=0;t=9, "burst";r=4;t=3`)
	later.Set("X-RateLimit-Reset", "1791216000")
	later.Set("Retry-After", "9")
	again, err := normalizeErrorResponse(429, later, nil, "")
	require.NoError(t, err)
	require.Equal(t, got, again, "clock-dependent values must not change the expected error response")

	missing := headers.Clone()
	missing.Del("Retry-After")
	without, err := normalizeErrorResponse(429, missing, nil, "")
	require.NoError(t, err)
	require.NotEqual(t, got, without, "a dropped Retry-After must change the expected error response")
}

func TestAlternatingValuesAndRequests(t *testing.T) {
	ctx := tcontext.WithLocal(context.Background(), tcontext.NewLocal("runner"))
	values, err := alternatingValues(ctx, headerTable(t, []string{"Basic good", "200"}, []string{"Basic bad", "401"}))
	require.NoError(t, err)
	require.Equal(t, []alternatingValue{{"Basic good", 200}, {"Basic bad", 401}}, values)

	shared := map[string]string{"Authorization": "Basic admin", "X-Keep": "k"}
	requests, wants := alternatingRequests(5, "GET", "http://gw/p", "host.local", shared, "Authorization", values)
	require.Equal(t, []int{200, 401, 200, 401, 200}, wants)
	for i, req := range requests {
		require.Equal(t, values[i%2].value, req.Headers["Authorization"], "request %d", i+1)
		require.Equal(t, "k", req.Headers["X-Keep"])
		require.Equal(t, "host.local", req.Host)
	}
	require.Equal(t, "Basic admin", shared["Authorization"], "shared headers must not be modified")

	_, err = alternatingValues(ctx, nil)
	require.ErrorContains(t, err, "is required")
	_, err = alternatingValues(ctx, headerTable(t, []string{"v"}))
	require.ErrorContains(t, err, "exactly two cells")
	for _, status := range []string{"ok", "99", "600"} {
		_, err = alternatingValues(ctx, headerTable(t, []string{"v", status}))
		require.ErrorContains(t, err, "invalid status", status)
	}
}

func TestSendAllConcurrentlyExpectingChecksEachStatus(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "good" {
			w.WriteHeader(http.StatusUnauthorized)
		}
	}))
	defer server.Close()
	client := httpx.NewClient(httpx.Options{})
	values := []alternatingValue{{"good", 200}, {"bad", 401}}
	requests, wants := alternatingRequests(10, "GET", server.URL, "", nil, "Authorization", values)
	require.NoError(t, sendAllConcurrentlyExpecting(context.Background(), client, requests, wants, 4))

	// A value whose status does not match fails, naming the request.
	wrong := []alternatingValue{{"good", 200}, {"bad", 200}}
	requests, wants = alternatingRequests(4, "GET", server.URL, "", nil, "Authorization", wrong)
	err := sendAllConcurrentlyExpecting(context.Background(), client, requests, wants, 4)
	require.ErrorContains(t, err, "request 2 of 4")
	require.ErrorContains(t, err, "want status 200")
	require.NotContains(t, err.Error(), "request 1 of 4")

	require.ErrorContains(t,
		sendAllConcurrentlyExpecting(context.Background(), client, requests, []int{200}, 4), "expected statuses")
}

func TestConcurrentExpectationCheck(t *testing.T) {
	ok := &httpx.Response{StatusCode: http.StatusOK, Body: []byte(`{"body":"item 7"}`)}
	blocked := &httpx.Response{StatusCode: http.StatusUnprocessableEntity, Body: []byte(`{"reason":"blocked"}`)}

	require.NoError(t, concurrentExpectation{}.check(ok))
	require.ErrorContains(t, concurrentExpectation{}.check(blocked), "returned")
	require.ErrorContains(t, concurrentExpectation{}.check(nil), "returned no response")
	require.NoError(t, concurrentExpectation{status: 422, contains: "blocked"}.check(blocked))
	require.ErrorContains(t, concurrentExpectation{status: 200}.check(blocked), "want status 200")
	require.NoError(t, concurrentExpectation{status: 200, contains: "item 7"}.check(ok))
	require.ErrorContains(t, concurrentExpectation{status: 200, contains: "item 8"}.check(ok), `without "item 8"`)
}

func TestCycledRequests(t *testing.T) {
	ctx := tcontext.WithLocal(context.Background(), tcontext.NewLocal("runner"))
	require.NoError(t, tcontext.Set(ctx, "word", "contraband"))

	rows, err := cycledRequests(ctx, headerTable(t,
		[]string{"body", "status", "contains"},
		[]string{`{"q":"{i}"}`, "200", "{i}"},
		[]string{` {"q":"${CTX:word} {i}"} `, "422", ""},
	))
	require.NoError(t, err)
	require.Equal(t, []cycledRequest{
		{body: `{"q":"{i}"}`, status: 200, contains: "{i}"},
		{body: `{"q":"contraband {i}"}`, status: 422},
	}, rows)

	rows, err = cycledRequests(ctx, headerTable(t, []string{"status", "body"}, []string{"204", ""}))
	require.NoError(t, err)
	require.Equal(t, []cycledRequest{{status: 204}}, rows)

	for name, tc := range map[string]struct {
		table *godog.Table
		want  string
	}{
		"nil table":       {nil, "header row and at least one request row"},
		"header only":     {headerTable(t, []string{"body", "status"}), "header row and at least one request row"},
		"unknown column":  {headerTable(t, []string{"body", "code"}, []string{"", "200"}), `unknown column "code"`},
		"duplicate":       {headerTable(t, []string{"body", "body"}, []string{"", ""}), `duplicate column "body"`},
		"no status":       {headerTable(t, []string{"body"}, []string{""}), "status column is required"},
		"no body":         {headerTable(t, []string{"status"}, []string{"200"}), "body column is required"},
		"short row":       {headerTable(t, []string{"body", "status"}, []string{"200"}), "row 1 must contain 2 cells"},
		"bad status":      {headerTable(t, []string{"body", "status"}, []string{"", "ok"}), `invalid status "ok"`},
		"status too low":  {headerTable(t, []string{"body", "status"}, []string{"", "99"}), `invalid status "99"`},
		"status too high": {headerTable(t, []string{"body", "status"}, []string{"", "600"}), `invalid status "600"`},
		"missing context": {headerTable(t, []string{"body", "status"}, []string{"${CTX:absent}", "200"}), "absent"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := cycledRequests(ctx, tc.table)
			require.ErrorContains(t, err, tc.want)
		})
	}
}

func TestSendConcurrentCyclingChecksEachResponse(t *testing.T) {
	var mu sync.Mutex
	seen := map[string]string{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		seen[r.URL.Path] = r.Method + " " + r.Header.Get("Content-Type") + " " + string(body)
		mu.Unlock()
		if strings.Contains(string(body), "blocked") {
			w.WriteHeader(http.StatusUnprocessableEntity)
		}
		_, _ = w.Write(body)
	}))
	t.Cleanup(server.Close)

	const gatewayPort = 8080
	definition := &components.Definition{
		Name:      "platform-gateway",
		Alias:     "platform-gateway",
		Endpoints: []components.Endpoint{{Name: "http", Port: gatewayPort, Scheme: "http"}},
	}
	instance, err := components.NewInstance(definition, 0, 1, "127.0.0.1",
		map[int]int{gatewayPort: server.Listener.Addr().(*net.TCPAddr).Port})
	require.NoError(t, err)
	instances := components.NewSet()
	require.NoError(t, instances.Add(instance))
	base := &Base{
		topo:   &frameworkruntime.Topology{Instances: instances},
		funnel: httpx.NewFunnel(httpx.NewClient(httpx.Options{Timeout: 5 * time.Second}), 0, 0),
	}
	stale := &httpx.Response{StatusCode: http.StatusTeapot}

	ctx := publishedContext(t, stale)
	require.NoError(t, base.sendConcurrentCycling(ctx, 4, "post", "/items/{i}", headerTable(t,
		[]string{"body", "status", "contains"},
		[]string{`{"allowed":{i}}`, "200", `{"allowed":{i}}`},
		[]string{`{"blocked":{i}}`, "422", `{"blocked":{i}}`},
	)))
	require.Equal(t, map[string]string{
		"/items/1": `POST application/json {"allowed":1}`,
		"/items/2": `POST application/json {"blocked":2}`,
		"/items/3": `POST application/json {"allowed":3}`,
		"/items/4": `POST application/json {"blocked":4}`,
	}, seen)
	_, err = httpx.Published(ctx)
	require.ErrorContains(t, err, "no response has been published")

	// Each response is checked against its own row: a wrong status and a body without its own
	// number both fail, naming the request.
	ctx = publishedContext(t, stale)
	err = base.sendConcurrentCycling(ctx, 2, "POST", "/items/{i}", headerTable(t,
		[]string{"body", "status", "contains"},
		[]string{`{"blocked":{i}}`, "200", ""},
		[]string{`{"allowed":{i}}`, "200", `{"allowed":1}`},
	))
	require.ErrorContains(t, err, "request 1 of 2 returned")
	require.ErrorContains(t, err, `request 2 of 2 returned a body without "{\"allowed\":1}"`)
	_, err = httpx.Published(ctx)
	require.ErrorContains(t, err, "no response has been published")

	for _, n := range []int{0, -1, maxConcurrentSendRequests + 1} {
		require.ErrorContains(t, base.sendConcurrentCycling(ctx, n, "POST", "/items",
			headerTable(t, []string{"body", "status"}, []string{"", "200"})), "must be between")
	}
	require.ErrorContains(t, base.sendConcurrentCycling(ctx, 1, "POST", "/items", nil), "header row")
	require.ErrorContains(t, base.sendConcurrentCycling(ctx, 1, "POST", "/items/${CTX:absent}",
		headerTable(t, []string{"body", "status"}, []string{"", "200"})), "absent")
	require.ErrorContains(t, sendEachConcurrentlyChecking(context.Background(), httpx.NewClient(httpx.Options{}),
		1, func(int) httpx.Request { return httpx.Request{} }, []concurrentExpectation{{}, {}}, 1),
		"2 expectations for 1 requests")
}

func TestSendConcurrentAlternatingRejectsInvalidInput(t *testing.T) {
	ctx := tcontext.WithLocal(context.Background(), tcontext.NewLocal("runner"))
	table := headerTable(t, []string{"v", "200"})
	for _, n := range []int{0, maxConcurrentSendRequests + 1} {
		require.ErrorContains(t, (&Base{}).sendConcurrentAlternating(ctx, n, "GET", "/p", "Authorization", table),
			"must be between")
	}
	require.ErrorContains(t, (&Base{}).sendConcurrentAlternating(ctx, 2, "GET", "/p", " ", table),
		"header name is required")
}

func TestSendOverHTTP2ReturnsTheHTTP2Response(t *testing.T) {
	var protocols http.Protocols
	protocols.SetUnencryptedHTTP2(true)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Seen-Key", r.Header.Get("API-Key"))
		w.Header().Set("X-Seen-Authority", r.Host)
		w.Header().Set("X-Seen-Proto", r.Proto)
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"ok":false}`))
	}))
	server.Config.Protocols = &protocols
	server.Start()
	t.Cleanup(server.Close)

	resp, err := sendOverHTTP2(context.Background(), "GET", server.URL+"/probe", "spoofed.example",
		map[string]string{"API-Key": "k1"})
	require.NoError(t, err)
	require.Equal(t, http.StatusUnauthorized, resp.StatusCode)
	require.Equal(t, "k1", resp.Headers.Get("X-Seen-Key"))
	require.Equal(t, "spoofed.example", resp.Headers.Get("X-Seen-Authority"))
	require.Equal(t, "HTTP/2.0", resp.Headers.Get("X-Seen-Proto"))
	require.Equal(t, `{"ok":false}`, string(resp.Body))
	require.Equal(t, "GET", resp.Method)
}

func TestSendOverHTTP2FailsAgainstAServerThatDoesNotSpeakHTTP2(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(server.Close)

	// The h2c client cannot talk to an HTTP/1-only server, so the request itself fails.
	_, err := sendOverHTTP2(context.Background(), "GET", server.URL+"/probe", "", nil)
	require.ErrorContains(t, err, "over HTTP/2")
}

func TestRequireHTTP2RejectsAnHTTP1Response(t *testing.T) {
	require.NoError(t, requireHTTP2(&http.Response{ProtoMajor: 2, Proto: "HTTP/2.0"}, "GET", "http://gw/p"))
	err := requireHTTP2(&http.Response{ProtoMajor: 1, Proto: "HTTP/1.1"}, "GET", "http://gw/p")
	require.ErrorContains(t, err, `expected an HTTP/2 response from GET http://gw/p, got protocol "HTTP/1.1"`)
}

func TestReadLimitedBodyRejectsAnOversizedBody(t *testing.T) {
	body, err := readLimitedBody(strings.NewReader("small"))
	require.NoError(t, err)
	require.Equal(t, "small", string(body))

	_, err = readLimitedBody(strings.NewReader(strings.Repeat("x", maxHTTP2ResponseBodyBytes+1)))
	require.ErrorContains(t, err, "byte limit")
}

// fakeIdentifiedBase stands in for the shared base: it resolves paths against a test server and
// returns fixed scenario headers and host.
type fakeIdentifiedBase struct {
	url     string
	headers map[string]string
	host    string
}

func (f fakeIdentifiedBase) GatewayURL(path string) (string, error) { return f.url + path, nil }

func (f fakeIdentifiedBase) ScenarioHeaders(context.Context) map[string]string { return f.headers }

func (f fakeIdentifiedBase) RequestHost(context.Context) string { return f.host }

func identifiedContext() context.Context {
	return tcontext.WithLocal(context.Background(), tcontext.NewLocal("test-runner"))
}

func identifiedSteps(base fakeIdentifiedBase) *concurrentIdentifiedSteps {
	return newConcurrentIdentifiedSteps(base, httpx.NewClient(httpx.Options{Timeout: 5 * time.Second}))
}

// echoingGateway returns the request headers as {"headers":{...}} after letting modify change
// them, standing in for the gateway in front of the echo backend.
func echoingGateway(t *testing.T, modify func(request, response http.Header)) *httptest.Server {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		headers := r.Header.Clone()
		if modify != nil {
			modify(headers, w.Header())
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"headers": headers})
	}))
	t.Cleanup(server.Close)
	return server
}

func TestConcurrentIdentifiedPassesWhenTheHeaderIsRemoved(t *testing.T) {
	var withExtra, withHost atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Internal-Token") != "" {
			withExtra.Add(1)
		}
		if r.Host == "api.example" && r.Header.Get("X-Scenario") == "kept" {
			withHost.Add(1)
		}
		headers := r.Header.Clone()
		headers.Del("X-Internal-Token")
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"headers": headers})
	}))
	t.Cleanup(server.Close)

	ctx := identifiedContext()
	require.NoError(t, tcontext.Set(ctx, "apiPath", "/api/v1/get"))
	steps := identifiedSteps(fakeIdentifiedBase{
		url: server.URL, headers: map[string]string{"X-Scenario": "kept"}, host: "api.example",
	})

	require.NoError(t, steps.sendConcurrentIdentified(ctx, 10, "get", "${CTX:apiPath}", "X-Request-Id", "X-Internal-Token"))
	require.Equal(t, int32(5), withExtra.Load(), "every other request carries the extra header")
	require.Equal(t, int32(10), withHost.Load(), "every request carries the scenario's headers and host")
	require.NoError(t, everyRequestEchoedOwnIdentityWithout(ctx, "X-Request-Id", "X-Internal-Token"))
	require.NoError(t, noConcurrentResponseCarriesHeader(ctx, "X-Removed-Response"))
}

func TestConcurrentIdentifiedFailsWhenTheHeaderReachesTheBackend(t *testing.T) {
	server := echoingGateway(t, nil)
	ctx := identifiedContext()

	require.NoError(t, identifiedSteps(fakeIdentifiedBase{url: server.URL}).sendConcurrentIdentified(
		ctx, 4, "GET", "/get", "X-Request-Id", "X-Internal-Token"))
	err := everyRequestEchoedOwnIdentityWithout(ctx, "X-Request-Id", "X-Internal-Token")
	require.ErrorContains(t, err, "2 of 4 concurrent requests failed the check")
	require.ErrorContains(t, err, "the backend received X-Internal-Token")
}

func TestConcurrentIdentifiedFailsWhenAnIdentityLeaks(t *testing.T) {
	// The fake gateway removes X-Internal-Token correctly but gives every request the first
	// request's X-Request-Id, as a leak between requests would.
	server := echoingGateway(t, func(request, _ http.Header) {
		request.Del("X-Internal-Token")
		request.Set("X-Request-Id", "request-1")
	})
	ctx := identifiedContext()

	require.NoError(t, identifiedSteps(fakeIdentifiedBase{url: server.URL}).sendConcurrentIdentified(
		ctx, 3, "GET", "/get", "X-Request-Id", "X-Internal-Token"))
	err := everyRequestEchoedOwnIdentityWithout(ctx, "X-Request-Id", "X-Internal-Token")
	require.ErrorContains(t, err, "2 of 3 concurrent requests failed the check")
	require.ErrorContains(t, err, "request-2: the backend received X-Request-Id [request-1]")
}

func TestConcurrentIdentifiedFailsWhenTheIdentityHeaderIsMissing(t *testing.T) {
	server := echoingGateway(t, func(request, _ http.Header) { request.Del("X-Internal-Token") })
	ctx := identifiedContext()

	require.NoError(t, identifiedSteps(fakeIdentifiedBase{url: server.URL}).sendConcurrentIdentified(
		ctx, 2, "GET", "/get", "X-Request-Id", "X-Internal-Token"))
	err := everyRequestEchoedOwnIdentityWithout(ctx, "X-Correlation-Id", "X-Internal-Token")
	require.ErrorContains(t, err, "the backend received no X-Correlation-Id header")
}

func TestConcurrentIdentifiedPassesWhenTheHeaderIsSetToTheConfiguredValue(t *testing.T) {
	// The fake gateway overwrites the client's X-Tenant with the configured value and adds the
	// configured response header, as set-headers does.
	server := echoingGateway(t, func(request, response http.Header) {
		request.Set("X-Tenant", "configured")
		response.Set("X-Gateway-Response", "configured")
	})
	ctx := identifiedContext()

	require.NoError(t, identifiedSteps(fakeIdentifiedBase{url: server.URL}).sendConcurrentIdentified(
		ctx, 6, "GET", "/get", "X-Request-Id", "X-Tenant"))
	require.NoError(t, everyRequestEchoedOwnIdentityWith(ctx, "X-Request-Id", "X-Tenant", "configured"))
	require.NoError(t, everyConcurrentResponseCarriesHeader(ctx, "X-Gateway-Response", "configured"))
}

func TestConcurrentIdentifiedFailsWhenTheClientValueSurvives(t *testing.T) {
	server := echoingGateway(t, nil)
	ctx := identifiedContext()

	require.NoError(t, identifiedSteps(fakeIdentifiedBase{url: server.URL}).sendConcurrentIdentified(
		ctx, 4, "GET", "/get", "X-Request-Id", "X-Tenant"))
	err := everyRequestEchoedOwnIdentityWith(ctx, "X-Request-Id", "X-Tenant", "configured")
	require.ErrorContains(t, err, "4 of 4 concurrent requests failed the check")
	require.ErrorContains(t, err, `request-1: the backend received X-Tenant [secret-1], want "configured"`)
	require.ErrorContains(t, err, "request-2: the backend received no X-Tenant header")
}

func TestConcurrentResponseHeaderAssertionsReportTheHeader(t *testing.T) {
	server := echoingGateway(t, func(_, response http.Header) { response.Set("X-Removed-Response", "removed") })
	ctx := identifiedContext()

	require.NoError(t, identifiedSteps(fakeIdentifiedBase{url: server.URL}).sendConcurrentIdentified(
		ctx, 2, "GET", "/get", "X-Request-Id", "X-Internal-Token"))
	err := noConcurrentResponseCarriesHeader(ctx, "X-Removed-Response")
	require.ErrorContains(t, err, "2 of 2 concurrent requests failed the check")
	require.ErrorContains(t, err, `response header X-Removed-Response is ["removed"]`)

	err = everyConcurrentResponseCarriesHeader(ctx, "X-Removed-Response", "configured")
	require.ErrorContains(t, err, `response header X-Removed-Response is ["removed"], want "configured"`)
}

func TestSendConcurrentIdentifiedRejectsInvalidInput(t *testing.T) {
	steps := identifiedSteps(fakeIdentifiedBase{url: "http://127.0.0.1:1"})
	ctx := identifiedContext()

	require.ErrorContains(t, steps.sendConcurrentIdentified(ctx, 0, "GET", "/get", "X-Request-Id", "X-Internal-Token"),
		"between 1 and 1000")
	require.ErrorContains(t, steps.sendConcurrentIdentified(ctx, 1001, "GET", "/get", "X-Request-Id", "X-Internal-Token"),
		"between 1 and 1000")
	require.ErrorContains(t, steps.sendConcurrentIdentified(ctx, 2, "GET", "/get", " ", "X-Internal-Token"),
		"need a name")
	require.ErrorContains(t, steps.sendConcurrentIdentified(ctx, 2, "GET", "/get", "X-Request-Id", "x-request-id"),
		"must differ")
}

func TestSendConcurrentIdentifiedStopsWhenTheScenarioIsCancelled(t *testing.T) {
	server := echoingGateway(t, nil)
	ctx, cancel := context.WithCancel(identifiedContext())
	cancel()

	err := identifiedSteps(fakeIdentifiedBase{url: server.URL}).sendConcurrentIdentified(
		ctx, 2*maxConcurrentSendInFlight, "GET", "/get", "X-Request-Id", "X-Internal-Token")
	require.ErrorIs(t, err, context.Canceled)
}

func TestConcurrentAssertionsRequireAConcurrentSend(t *testing.T) {
	ctx := identifiedContext()
	require.ErrorContains(t, everyRequestEchoedOwnIdentityWithout(ctx, "X-Request-Id", "X-Internal-Token"),
		"no concurrent requests have been sent")
	require.ErrorContains(t, everyRequestEchoedOwnIdentityWith(ctx, "X-Request-Id", "X-Tenant", "configured"),
		"no concurrent requests have been sent")
	require.ErrorContains(t, noConcurrentResponseCarriesHeader(ctx, "X-Removed-Response"),
		"no concurrent requests have been sent")
	require.ErrorContains(t, everyConcurrentResponseCarriesHeader(ctx, "X-Gateway-Response", "configured"),
		"no concurrent requests have been sent")
}

func TestCheckEchoedIdentity(t *testing.T) {
	noCheck := func(map[string]any) string { return "" }
	ok := identifiedResult{identity: "request-1", response: &httpx.Response{
		StatusCode: 200, Body: []byte(`{"headers":{"X-Request-Id":["request-1"]}}`),
	}}
	require.Empty(t, checkEchoedIdentity(ok, "x-request-id", noCheck))

	failed := identifiedResult{identity: "request-2", err: errors.New("connection reset")}
	require.Contains(t, checkEchoedIdentity(failed, "X-Request-Id", noCheck), "request failed")

	require.Contains(t, checkEchoedIdentity(identifiedResult{identity: "request-3"}, "X-Request-Id", noCheck),
		"no response")

	rejected := identifiedResult{identity: "request-4", response: &httpx.Response{StatusCode: 503}}
	require.Contains(t, checkEchoedIdentity(rejected, "X-Request-Id", noCheck), "status 503")

	notEcho := identifiedResult{identity: "request-5", response: &httpx.Response{StatusCode: 200, Body: []byte("plain")}}
	require.Contains(t, checkEchoedIdentity(notEcho, "X-Request-Id", noCheck), "parsing the echoed response")

	duplicated := identifiedResult{identity: "request-7", response: &httpx.Response{
		StatusCode: 200, Body: []byte(`{"headers":{"X-Request-Id":["request-7","request-8"]}}`),
	}}
	require.Contains(t, checkEchoedIdentity(duplicated, "X-Request-Id", noCheck), "[request-7 request-8]")

	rejectedByCheck := checkEchoedIdentity(ok, "X-Request-Id", func(map[string]any) string { return "custom reason" })
	require.Equal(t, "request-1: custom reason", rejectedByCheck)
}

func TestEchoedStrings(t *testing.T) {
	values, ok := echoedStrings("one")
	require.True(t, ok)
	require.Equal(t, []string{"one"}, values)

	values, ok = echoedStrings([]any{"a", 2})
	require.True(t, ok)
	require.Equal(t, []string{"a", "2"}, values)

	_, ok = echoedStrings(map[string]any{})
	require.False(t, ok)
}

func TestBase64BodyDecodesTheBytesAndDefaultsTheContentType(t *testing.T) {
	ctx := tcontext.WithLocal(context.Background(), tcontext.NewLocal("runner"))
	headers := map[string]string{}
	payload, err := base64Body(ctx, "AAH//kGA", headers)
	require.NoError(t, err)
	require.Equal(t, []byte{0x00, 0x01, 0xff, 0xfe, 'A', 0x80}, payload)
	require.Equal(t, "application/octet-stream", headers["Content-Type"])

	set := map[string]string{"Content-Type": "image/png"}
	_, err = base64Body(ctx, "AAE=", set)
	require.NoError(t, err)
	require.Equal(t, "image/png", set["Content-Type"], "a Content-Type the scenario set must be kept")

	lower := map[string]string{"content-type": "image/png"}
	_, err = base64Body(ctx, "AAE=", lower)
	require.NoError(t, err)
	require.Equal(t, map[string]string{"Content-Type": "image/png"}, lower,
		"a content-type the scenario set in another case must be kept, as one entry")

	empty := map[string]string{"content-type": ""}
	_, err = base64Body(ctx, "AAE=", empty)
	require.NoError(t, err)
	require.Equal(t, map[string]string{"Content-Type": "application/octet-stream"}, empty,
		"an empty content-type gets the default, as one entry")

	aliases := map[string]string{"Content-Type": "", "content-type": "image/png", "X-Other": "kept"}
	_, err = base64Body(ctx, "AAE=", aliases)
	require.NoError(t, err)
	require.Equal(t, map[string]string{"Content-Type": "image/png", "X-Other": "kept"}, aliases,
		"the non-empty value wins over an empty alias, whatever the map order")

	conflict := map[string]string{"Content-Type": "image/png", "content-type": "text/plain"}
	_, err = base64Body(ctx, "AAE=", conflict)
	require.ErrorContains(t, err, "two Content-Type values")

	_, err = base64Body(ctx, "not base64!", map[string]string{})
	require.ErrorContains(t, err, "is not standard base64")
}

func TestSendRequestWithBase64BodySendsTheExactBytes(t *testing.T) {
	type received struct {
		method, contentType string
		body                []byte
	}
	got := make(chan received, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		select {
		case got <- received{method: r.Method, contentType: r.Header.Get("Content-Type"), body: body}:
		case <-r.Context().Done():
			return
		}
		w.WriteHeader(http.StatusCreated)
	}))
	t.Cleanup(server.Close)

	const gatewayPort = 8080
	definition := &components.Definition{
		Name:      "platform-gateway",
		Alias:     "platform-gateway",
		Endpoints: []components.Endpoint{{Name: "http", Port: gatewayPort, Scheme: "http"}},
	}
	instance, err := components.NewInstance(definition, 0, 1, "127.0.0.1",
		map[int]int{gatewayPort: server.Listener.Addr().(*net.TCPAddr).Port})
	require.NoError(t, err)
	instances := components.NewSet()
	require.NoError(t, instances.Add(instance))
	base := &Base{
		topo:   &frameworkruntime.Topology{Instances: instances},
		funnel: httpx.NewFunnel(httpx.NewClient(httpx.Options{Timeout: 5 * time.Second}), 0, 0),
	}

	ctx := publishedContext(t, &httpx.Response{StatusCode: http.StatusTeapot})
	require.NoError(t, base.sendRequestWithBase64Body(ctx, "post", "/api/v1/orders", "AAH//kGA"))
	r := <-got
	require.Equal(t, http.MethodPost, r.method)
	require.Equal(t, "application/octet-stream", r.contentType)
	require.Equal(t, []byte{0x00, 0x01, 0xff, 0xfe, 'A', 0x80}, r.body)
	resp, err := httpx.Published(ctx)
	require.NoError(t, err)
	require.Equal(t, http.StatusCreated, resp.StatusCode, "the step must publish its own response")
}
