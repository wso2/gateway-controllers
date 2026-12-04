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
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cucumber/godog"

	"github.com/wso2/api-platform/tests/framework/core/util/tcontext"
)

// fakeBase stands in for the shared steps' base: every path goes to one test server.
type fakeBase struct {
	url     string
	headers map[string]string
}

func (f fakeBase) GatewayURL(path string) (string, error) { return f.url + path, nil }

func (f fakeBase) ScenarioHeaders(context.Context) map[string]string { return f.headers }

func (f fakeBase) RequestHost(context.Context) string { return "" }

// scenarioContext is a context with the scenario store that stepscommon.Expand reads.
func scenarioContext() context.Context {
	return tcontext.WithLocal(context.Background(), tcontext.NewLocal("test-runner"))
}

func docString(content string) *godog.DocString { return &godog.DocString{Content: content} }

// TestCheckSomeAndRest checks how the statuses of a burst are judged.
func TestCheckSomeAndRest(t *testing.T) {
	cases := []struct {
		name     string
		statuses []int
		ok       bool
	}{
		{"one passes and the rest are rejected", []int{429, 200, 429, 429, 429}, true},
		{"two pass when a window ends mid-burst", []int{200, 429, 200, 429, 429}, true},
		{"none is rejected", []int{200, 200, 200}, false},
		{"none passes", []int{429, 429, 429}, false},
		{"another status appears", []int{200, 429, 503}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := checkSomeAndRest(tc.statuses, 200, 429)
			if tc.ok && err != nil {
				t.Fatalf("checkSomeAndRest(%v) = %v, want nil", tc.statuses, err)
			}
			if !tc.ok && err == nil {
				t.Fatalf("checkSomeAndRest(%v) = nil, want an error", tc.statuses)
			}
		})
	}
	err := checkSomeAndRest([]int{200, 503, 503}, 200, 429)
	if err == nil || !strings.Contains(err.Error(), "1 x 200, 2 x 503") || !strings.Contains(err.Error(), "none returned 429") {
		t.Fatalf("the failure should list what came back and what is missing, got %v", err)
	}
}

// TestSendConcurrentSomeRest sends bursts to a server that lets a set number of requests through
// and rejects the rest, and checks what every request carried.
func TestSendConcurrentSomeRest(t *testing.T) {
	var served, allowed, inFlight, peak atomic.Int64
	var mu sync.Mutex
	var seen []string
	// overlap closes once two requests are inside the handler at the same time. A request waits
	// for it, at most two seconds, before it answers, so a step that sent the burst one request at
	// a time would leave peak at 1.
	overlap := make(chan struct{})
	var overlapOnce sync.Once
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		now := inFlight.Add(1)
		defer inFlight.Add(-1)
		for p := peak.Load(); now > p && !peak.CompareAndSwap(p, now); p = peak.Load() {
		}
		if now >= 2 {
			overlapOnce.Do(func() { close(overlap) })
		}
		select {
		case <-overlap:
		case <-time.After(2 * time.Second):
		}
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		seen = append(seen, r.Method+" "+r.URL.Path+" "+r.Header.Get("Accept")+" "+r.Header.Get("Content-Type")+" "+string(body))
		mu.Unlock()
		if served.Add(1) > allowed.Load() {
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()
	s := newSteps(fakeBase{url: server.URL, headers: map[string]string{"Accept": "application/json, text/event-stream"}})
	ctx := scenarioContext()
	body := `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"add"}}`

	allowed.Store(1)
	if err := s.sendConcurrentSomeRest(ctx, 5, "post", "/ctx/mcp", 200, 429, docString(body)); err != nil {
		t.Fatalf("one 200 and four 429s should pass: %v", err)
	}
	if got := peak.Load(); got < 2 {
		t.Fatalf("the requests of the burst did not overlap: at most %d was in flight at once", got)
	}
	want := "POST /ctx/mcp application/json, text/event-stream application/json " + body
	mu.Lock()
	if len(seen) != 5 {
		t.Fatalf("the server saw %d requests, want 5", len(seen))
	}
	for _, got := range seen {
		if got != want {
			t.Fatalf("a request was %q, want %q", got, want)
		}
	}
	mu.Unlock()

	served.Store(0)
	allowed.Store(5)
	if err := s.sendConcurrentSomeRest(ctx, 5, "POST", "/ctx/mcp", 200, 429, docString(body)); err == nil {
		t.Fatal("a burst with no 429 should fail the step")
	}
	served.Store(0)
	allowed.Store(0)
	if err := s.sendConcurrentSomeRest(ctx, 5, "POST", "/ctx/mcp", 200, 429, docString(body)); err == nil {
		t.Fatal("a burst with no 200 should fail the step")
	}
}

// TestSendConcurrentSomeRestRefusesBadInput checks the guards that run before anything is sent: each
// bad input is refused with its own reason, and no request reaches the server. The server answers
// every request, so a missing guard shows up as requests served or as another error.
func TestSendConcurrentSomeRestRefusesBadInput(t *testing.T) {
	var served atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		served.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()
	s := newSteps(fakeBase{url: server.URL})
	ctx := scenarioContext()
	cases := []struct {
		name       string
		n          int
		some, rest int
		body       *godog.DocString
		reason     string
	}{
		{"one request", 1, 200, 429, docString("{}"), "must be between 2 and"},
		{"too many requests", maxConcurrentRequests + 1, 200, 429, docString("{}"), "must be between 2 and"},
		{"the same status twice", 5, 200, 200, docString("{}"), "must differ"},
		{"no body", 5, 200, 429, nil, "body is required"},
	}
	for _, tc := range cases {
		served.Store(0)
		err := s.sendConcurrentSomeRest(ctx, tc.n, "POST", "/mcp", tc.some, tc.rest, tc.body)
		if err == nil || !strings.Contains(err.Error(), tc.reason) {
			t.Fatalf("%s: got %v, want an error saying %q", tc.name, err, tc.reason)
		}
		if got := served.Load(); got != 0 {
			t.Fatalf("%s: %d requests reached the server, want none", tc.name, got)
		}
	}
}

// TestSendConcurrentSomeRestReportsTransportErrors checks that a request that gets no answer fails
// the step with its own error. Ignoring it would also fail the step, because a missing status reads
// as 0, but for the wrong reason, so the test checks the request's error text.
func TestSendConcurrentSomeRestReportsTransportErrors(t *testing.T) {
	server := httptest.NewServer(http.NotFoundHandler())
	url := server.URL
	server.Close()

	s := newSteps(fakeBase{url: url})
	err := s.sendConcurrentSomeRest(scenarioContext(), 2, "POST", "/mcp", 200, 429, docString("{}"))
	if err == nil || !strings.Contains(err.Error(), "concurrent request") {
		t.Fatalf("an unreachable gateway should fail the step with the request's own error, got %v", err)
	}
}
