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
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cucumber/godog"

	"github.com/wso2/api-platform/tests/framework/core/util/httpx"
	"github.com/wso2/api-platform/tests/framework/core/util/tcontext"
)

type fakeBase struct {
	url     string
	headers map[string]string
	// replicas maps an ordinal word to the base URL of that gateway replica.
	replicas map[string]string
	// unaddressed, when set, is the error GatewayURL returns, as for a block with replicas.
	unaddressed error
}

func (f fakeBase) GatewayURLAt(ordinal, path string) (string, error) {
	base, ok := f.replicas[ordinal]
	if !ok {
		return "", fmt.Errorf("no gateway %q", ordinal)
	}
	return base + path, nil
}

func (f fakeBase) GatewayURL(path string) (string, error) {
	if f.unaddressed != nil {
		return "", f.unaddressed
	}
	return f.url + path, nil
}

func (f fakeBase) ScenarioHeaders(context.Context) map[string]string { return f.headers }

func (f fakeBase) RequestHost(context.Context) string { return "" }

func scenarioContext() context.Context {
	return tcontext.WithLocal(context.Background(), tcontext.NewLocal("test-runner"))
}

func TestCheckStatusSplit(t *testing.T) {
	tests := []struct {
		name     string
		statuses []int
		want     map[int]int
		wantErr  string
	}{
		{name: "exact split", statuses: []int{200, 429, 200, 429, 200}, want: map[int]int{200: 3, 429: 2}},
		{name: "all one status", statuses: []int{200, 200}, want: map[int]int{200: 2, 429: 0}},
		{name: "too many admitted", statuses: []int{200, 200, 200}, want: map[int]int{200: 2, 429: 1},
			wantErr: "status 200: want 2, got 3"},
		{name: "too many rejected", statuses: []int{200, 429, 429}, want: map[int]int{200: 2, 429: 1},
			wantErr: "status 429: want 1, got 2"},
		{name: "unexpected status", statuses: []int{200, 500}, want: map[int]int{200: 1, 429: 1},
			wantErr: "status 500: want 0, got 1"},
		{name: "no responses", statuses: nil, want: map[int]int{200: 0, 429: 0}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := checkStatusSplit(tc.statuses, tc.want)
			switch {
			case tc.wantErr == "" && err != nil:
				t.Fatalf("unexpected error: %v", err)
			case tc.wantErr != "" && err == nil:
				t.Fatalf("expected an error containing %q", tc.wantErr)
			case tc.wantErr != "" && !strings.Contains(err.Error(), tc.wantErr):
				t.Fatalf("error %q does not contain %q", err, tc.wantErr)
			}
		})
	}
}

func TestSendConcurrentSplit(t *testing.T) {
	var served atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Scenario") != "yes" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if served.Add(1) > 3 {
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	s := newSteps(fakeBase{url: server.URL, headers: map[string]string{"X-Scenario": "yes"}}, nil)

	if err := s.sendConcurrentSplit(scenarioContext(), 5, "get", "/limited", 3, 200, 2, 429); err != nil {
		t.Fatalf("a 3/2 split should match: %v", err)
	}
	if err := s.sendConcurrentSplit(scenarioContext(), 5, "GET", "/limited", 5, 200, 0, 429); err == nil {
		t.Fatal("a split that does not match should fail")
	}
	if err := s.sendConcurrentSplit(scenarioContext(), 0, "GET", "/limited", 0, 200, 0, 429); err == nil {
		t.Fatal("a zero request count should be rejected")
	}
}

func TestSendConcurrentSplitReportsTransportErrors(t *testing.T) {
	server := httptest.NewServer(http.NotFoundHandler())
	url := server.URL
	server.Close()

	s := newSteps(fakeBase{url: url}, nil)
	if err := s.sendConcurrentSplit(scenarioContext(), 2, "GET", "/x", 2, 200, 0, 429); err == nil {
		t.Fatal("an unreachable gateway should fail the step")
	}
}

func TestSendRepeatedAtTargetsReplicaAndPublishesLast(t *testing.T) {
	var firstHits, secondHits atomic.Int64
	first := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		firstHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer first.Close()
	second := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Scenario") != "yes" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if secondHits.Add(1) > 2 {
			w.Header().Set("X-RateLimit-Remaining", "0")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer second.Close()

	s := newSteps(fakeBase{
		headers:  map[string]string{"X-Scenario": "yes"},
		replicas: map[string]string{"first": first.URL, "second": second.URL},
	}, nil)

	ctx := scenarioContext()
	if err := s.sendRepeatedAt(ctx, 3, "get", "second", "/limited"); err != nil {
		t.Fatalf("sending to the second replica: %v", err)
	}
	if firstHits.Load() != 0 || secondHits.Load() != 3 {
		t.Fatalf("requests went to first=%d second=%d, want 0 and 3", firstHits.Load(), secondHits.Load())
	}
	published, err := httpx.Published(ctx)
	if err != nil {
		t.Fatalf("the last response should be published: %v", err)
	}
	if published.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("published status %d, want 429", published.StatusCode)
	}
	if got := published.Headers.Get("X-RateLimit-Remaining"); got != "0" {
		t.Fatalf("published X-RateLimit-Remaining %q, want 0", got)
	}

	ctx = scenarioContext()
	if err := s.sendRepeatedAt(ctx, 1, "GET", "first", "/limited"); err != nil {
		t.Fatalf("sending to the first replica: %v", err)
	}
	if firstHits.Load() != 1 {
		t.Fatalf("first replica served %d requests, want 1", firstHits.Load())
	}
}

func TestSendRepeatedAtRejectsBadInput(t *testing.T) {
	s := newSteps(fakeBase{replicas: map[string]string{"first": "http://127.0.0.1:1"}}, nil)
	if err := s.sendRepeatedAt(scenarioContext(), 0, "GET", "first", "/x"); err == nil {
		t.Fatal("a zero request count should be rejected")
	}
	if err := s.sendRepeatedAt(scenarioContext(), 1, "GET", "third", "/x"); err == nil {
		t.Fatal("an unknown replica should be rejected")
	}
}

func TestSendRepeatedAtReportsTransportErrors(t *testing.T) {
	server := httptest.NewServer(http.NotFoundHandler())
	url := server.URL
	server.Close()

	s := newSteps(fakeBase{replicas: map[string]string{"first": url}}, nil)
	if err := s.sendRepeatedAt(scenarioContext(), 2, "GET", "first", "/x"); err == nil {
		t.Fatal("an unreachable replica should fail the step")
	}
}

func TestWaitForWindowRoom(t *testing.T) {
	tests := []struct {
		name     string
		now      string
		duration string
		minLeft  int
		// overshoot is extra time the fake sleep lets pass beyond the requested wait.
		overshoot time.Duration
		wantWait  time.Duration
		wantErr   string
	}{
		{name: "plenty of the window left", now: "2026-11-26T10:30:00Z", duration: "1h", minLeft: 30},
		{name: "exactly the minimum left", now: "2026-11-26T10:59:30Z", duration: "1h", minLeft: 30},
		{name: "waits for the boundary", now: "2026-11-26T10:59:55Z", duration: "1h", minLeft: 30, wantWait: 5*time.Second + 100*time.Millisecond},
		{name: "just after a boundary", now: "2026-11-26T11:00:01Z", duration: "1h", minLeft: 30},
		{name: "short window", now: "2026-11-26T11:00:04Z", duration: "6s", minLeft: 3, wantWait: 2*time.Second + 100*time.Millisecond},
		{name: "bad duration", now: "2026-11-26T11:00:04Z", duration: "an hour", minLeft: 3, wantErr: "not a positive Go duration"},
		{name: "minimum not below the window", now: "2026-11-26T11:00:04Z", duration: "1m", minLeft: 60, wantErr: "cannot ask for"},
		{name: "minimum leaves no room for the margin", now: "2026-11-26T11:00:00.010Z", duration: "1050ms", minLeft: 1, wantErr: "cannot ask for"},
		{name: "wait overshoots into the next window", now: "2026-11-26T10:59:55Z", duration: "1h", minLeft: 30, overshoot: 59*time.Minute + 50*time.Second, wantWait: 5*time.Second + 100*time.Millisecond, wantErr: "is left after waiting"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			current, err := time.Parse(time.RFC3339, tt.now)
			if err != nil {
				t.Fatal(err)
			}
			var slept time.Duration
			s := &Steps{
				now: func() time.Time { return current },
				sleep: func(_ context.Context, d time.Duration) error {
					slept = d
					current = current.Add(d + tt.overshoot)
					return nil
				},
			}
			err = s.waitForWindowRoom(context.Background(), formCurrent, tt.duration, tt.minLeft)
			if slept != tt.wantWait {
				t.Fatalf("slept %s, want %s", slept, tt.wantWait)
			}
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("error = %v, want one containing %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if left := timeLeftInWindow(current, mustParseDuration(t, tt.duration)); left < time.Duration(tt.minLeft)*time.Second {
				t.Fatalf("step returned with %s left, want at least %ds", left, tt.minLeft)
			}
		})
	}
}

func mustParseDuration(t *testing.T, s string) time.Duration {
	t.Helper()
	d, err := time.ParseDuration(s)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func TestWaitForWindowRoomStopsWhenTheContextEnds(t *testing.T) {
	s := &Steps{now: func() time.Time { return time.Date(2026, 11, 26, 10, 59, 59, 0, time.UTC) }}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := s.waitForWindowRoom(ctx, formCurrent, "1h", 30); err == nil {
		t.Fatal("expected the cancelled context to end the wait")
	}
}

// fakeGateway is a host clock and a gateway whose clock runs offset ahead of it. Its Date header
// names the second of the gateway time minus lag, as Envoy's cached Date does. Each probe takes
// latency of host time, and the date is stamped halfway through.
type fakeGateway struct {
	host    time.Time
	offset  time.Duration
	lag     time.Duration
	latency time.Duration
	probes  int
}

func (g *fakeGateway) now() time.Time { return g.host }

func (g *fakeGateway) sleep(_ context.Context, d time.Duration) error {
	g.host = g.host.Add(d)
	return nil
}

func (g *fakeGateway) date(context.Context) (string, error) {
	g.probes++
	g.host = g.host.Add(g.latency / 2)
	stamped := g.host.Add(g.offset - g.lag).UTC().Truncate(time.Second)
	g.host = g.host.Add(g.latency / 2)
	return stamped.Format(http.TimeFormat), nil
}

func (g *fakeGateway) steps() *Steps {
	return &Steps{now: g.now, sleep: g.sleep, gatewayDate: g.date}
}

func mustTime(t *testing.T, value string) time.Time {
	t.Helper()
	parsed, err := time.Parse(time.RFC3339Nano, value)
	if err != nil {
		t.Fatal(err)
	}
	return parsed
}

func TestClockFromChange(t *testing.T) {
	prevSent := mustTime(t, "2026-11-26T10:00:00.990Z")
	received := mustTime(t, "2026-11-26T10:00:01.010Z")
	date := mustTime(t, "2026-11-26T10:00:04Z")
	clock := clockFromChange(prevSent, received, date)
	// The offset lies between date-received (2.99 s) and date+500ms-prevSent (3.51 s).
	if !clock.measured || clock.offset != 3250*time.Millisecond || clock.uncertainty != 260*time.Millisecond {
		t.Fatalf("clock = %+v, want offset 3.25s ±260ms", clock)
	}
}

func TestMeasureGatewayClockBracketsTheGatewayClock(t *testing.T) {
	for _, tc := range []struct {
		name   string
		offset time.Duration
		lag    time.Duration
	}{
		{name: "gateway ahead, Date refreshed at once", offset: 3*time.Second + 300*time.Millisecond},
		{name: "gateway behind, Date refreshed late", offset: -1*time.Second - 700*time.Millisecond, lag: 499 * time.Millisecond},
		{name: "same clock, Date refreshed midway", lag: 250 * time.Millisecond},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := &fakeGateway{host: mustTime(t, "2026-11-26T10:00:00.400Z"), offset: tc.offset, lag: tc.lag, latency: 4 * time.Millisecond}
			clock, reason, err := g.steps().measureGatewayClock(context.Background())
			if err != nil || !clock.measured {
				t.Fatalf("clock = %+v, reason %q, err %v; want a measured clock", clock, reason, err)
			}
			if clock.offset-clock.uncertainty > tc.offset || clock.offset+clock.uncertainty < tc.offset {
				t.Fatalf("offset %s ±%s does not contain the gateway's %s", clock.offset, clock.uncertainty, tc.offset)
			}
			if clock.uncertainty > 270*time.Millisecond {
				t.Fatalf("uncertainty %s, want at most 270ms with a 10ms poll", clock.uncertainty)
			}
		})
	}
}

func TestMeasureGatewayClockFallsBackToTheHostClock(t *testing.T) {
	frozen := func(context.Context) (string, error) { return "Thu, 26 Nov 2026 10:00:00 GMT", nil }
	for _, tc := range []struct {
		name       string
		probe      func(context.Context) (string, error)
		wantReason string
	}{
		{name: "no Date header", probe: func(context.Context) (string, error) { return "", nil }, wantReason: "no Date header"},
		{name: "transport error", probe: func(context.Context) (string, error) { return "", fmt.Errorf("connection refused") }, wantReason: "connection refused"},
		{name: "not an HTTP date", probe: func(context.Context) (string, error) { return "yesterday", nil }, wantReason: "not an HTTP date"},
		{name: "Date never changes", probe: frozen, wantReason: "stayed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := &fakeGateway{host: mustTime(t, "2026-11-26T10:00:00Z")}
			s := &Steps{now: g.now, sleep: g.sleep, gatewayDate: tc.probe}
			clock, reason, err := s.measureGatewayClock(context.Background())
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if clock != (gatewayClock{}) || !strings.Contains(reason, tc.wantReason) {
				t.Fatalf("clock %+v, reason %q; want the host clock and a reason containing %q", clock, reason, tc.wantReason)
			}
		})
	}
}

func TestMeasureGatewayClockStopsWhenTheContextEnds(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	g := &fakeGateway{host: mustTime(t, "2026-11-26T10:00:00Z")}
	if _, _, err := g.steps().measureGatewayClock(ctx); err == nil {
		t.Fatal("expected the cancelled context to end the measurement")
	}
}

func TestWindowWait(t *testing.T) {
	clock := gatewayClock{offset: 3 * time.Second, uncertainty: 250 * time.Millisecond, measured: true}
	for _, tc := range []struct {
		name     string
		host     string
		window   time.Duration
		minLeft  time.Duration
		fresh    bool
		wantOK   bool
		wantWait time.Duration
	}{
		// Gateway time is 10:59:23 ±250ms, so between 36.75 s and 37.25 s of the hour are left.
		{name: "room on the gateway clock", host: "2026-11-26T10:59:20Z", window: time.Hour, minLeft: 30 * time.Second, wantOK: true},
		{name: "room on the host clock only", host: "2026-11-26T10:59:20Z", window: time.Hour, minLeft: 37 * time.Second,
			wantWait: 37*time.Second + 250*time.Millisecond + boundaryMargin},
		// Readings 10:59:59.85 to 11:00:00.35 straddle the hour: the gateway may be at its very end.
		{name: "readings straddle a boundary", host: "2026-11-26T10:59:57.1Z", window: time.Hour, minLeft: 30 * time.Second,
			wantWait: 150*time.Millisecond + boundaryMargin},
		{name: "a new window although there is room", host: "2026-11-26T10:59:20Z", window: time.Hour, minLeft: 30 * time.Second, fresh: true,
			wantWait: 37*time.Second + 250*time.Millisecond + boundaryMargin},
		// The latest reading is already in the next window, which may have begun before the step:
		// "a new" waits for the one after it.
		{name: "a new window when the readings straddle", host: "2026-11-26T10:59:57.1Z", window: time.Hour, minLeft: 30 * time.Second, fresh: true,
			wantWait: time.Hour + 150*time.Millisecond + boundaryMargin},
		// Gateway time 11:00:03.25 to 11:00:03.75: the window ends at 11:00:04 on every reading.
		{name: "a new short window", host: "2026-11-26T11:00:00.5Z", window: 2 * time.Second, minLeft: time.Second, fresh: true,
			wantWait: 750*time.Millisecond + boundaryMargin},
	} {
		t.Run(tc.name, func(t *testing.T) {
			wait, ok := windowWait(mustTime(t, tc.host), clock, tc.window, tc.minLeft, tc.fresh)
			if ok != tc.wantOK || wait != tc.wantWait {
				t.Fatalf("windowWait = %s, %v; want %s, %v", wait, ok, tc.wantWait, tc.wantOK)
			}
		})
	}
}

func TestWaitForWindowRoomOnTheGatewayClock(t *testing.T) {
	// The gateway runs 2.3 s ahead of the host; on the host clock alone the 2 s window would look
	// fresh when it is nearly over.
	g := &fakeGateway{host: mustTime(t, "2026-11-26T11:00:00.050Z"), offset: 2300 * time.Millisecond, lag: 120 * time.Millisecond, latency: 4 * time.Millisecond}
	s := g.steps()
	gatewayStart := g.host.Add(g.offset).Truncate(2 * time.Second)
	if err := s.waitForWindowRoom(context.Background(), formNew, "2s", 1); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	gatewayNow := g.host.Add(g.offset)
	if gatewayNow.Truncate(2*time.Second).Equal(gatewayStart) || timeLeftInWindow(gatewayNow, 2*time.Second) < time.Second {
		t.Fatalf("returned at gateway time %s: want a later window than the one at %s, with at least 1s left", gatewayNow, gatewayStart)
	}

	// The clock is measured once per scenario.
	probes := g.probes
	if err := s.waitForWindowRoom(context.Background(), formCurrent, "1h", 1); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if g.probes != probes {
		t.Fatalf("the second call probed the gateway %d more times, want 0", g.probes-probes)
	}
}

func TestWaitForWindowRoomRefusesARoomTheClockCannotPromise(t *testing.T) {
	g := &fakeGateway{host: mustTime(t, "2026-11-26T11:00:00.050Z"), lag: 400 * time.Millisecond, latency: 4 * time.Millisecond}
	err := g.steps().waitForWindowRoom(context.Background(), formNew, "1500ms", 1)
	if err == nil || !strings.Contains(err.Error(), "known only to within") {
		t.Fatalf("error = %v, want one about the clock's uncertainty", err)
	}
}

func TestWaitForWindowRoomRejectsAnUnknownForm(t *testing.T) {
	if err := (&Steps{}).waitForWindowRoom(context.Background(), "the next", "1h", 1); err == nil {
		t.Fatal("expected an unknown form to be rejected")
	}
}

func TestRequestGatewayDateAsksTheRouterWithoutPublishing(t *testing.T) {
	var paths []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.URL.Path)
		w.Header().Set("Date", "Thu, 26 Nov 2026 10:00:00 GMT")
		w.WriteHeader(http.StatusNotFound)
	}))
	defer server.Close()

	s := newSteps(fakeBase{replicas: map[string]string{"first": server.URL}}, nil)
	ctx := scenarioContext()
	got, err := s.requestGatewayDate(ctx)
	if err != nil || got != "Thu, 26 Nov 2026 10:00:00 GMT" {
		t.Fatalf("requestGatewayDate = %q, %v", got, err)
	}
	if len(paths) != 1 || paths[0] != "/__rate-limit-window-clock" {
		t.Fatalf("paths = %v, want one request to the unrouted clock path", paths)
	}
	if published, err := httpx.Published(ctx); err == nil {
		t.Fatalf("the clock probe published its response: %s", published.Describe())
	}
}

// With gateway replicas the block refuses an address without an ordinal; the probe asks the first
// gateway and never the second.
func TestRequestGatewayDateAsksTheFirstReplica(t *testing.T) {
	var first, second int
	firstServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		first++
		w.Header().Set("Date", "Thu, 26 Nov 2026 10:00:00 GMT")
		w.WriteHeader(http.StatusNotFound)
	}))
	defer firstServer.Close()
	secondServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		second++
		w.Header().Set("Date", "Thu, 26 Nov 2026 11:00:00 GMT")
		w.WriteHeader(http.StatusNotFound)
	}))
	defer secondServer.Close()

	base := fakeBase{
		unaddressed: fmt.Errorf("component %q has 2 replicas in this block, so it must be addressed by ordinal", "platform-gateway"),
		replicas:    map[string]string{"first": firstServer.URL, "second": secondServer.URL},
	}
	s := newSteps(base, nil)
	got, err := s.requestGatewayDate(scenarioContext())
	if err != nil || got != "Thu, 26 Nov 2026 10:00:00 GMT" {
		t.Fatalf("requestGatewayDate = %q, %v; want the first replica's Date", got, err)
	}
	if first != 1 || second != 0 {
		t.Fatalf("requests: first %d, second %d; want only the first replica asked once", first, second)
	}
}

func TestAssignedHandle(t *testing.T) {
	for name, tc := range map[string]struct{ handle, id, uuid, want string }{
		"handle first": {"h", "i", "u", "h"},
		"id next":      {"", "i", "u", "i"},
		"uuid last":    {"", "", "u", "u"},
		"none":         {"", "", "", ""},
	} {
		if got := assignedHandle(tc.handle, tc.id, tc.uuid); got != tc.want {
			t.Errorf("%s: got %q, want %q", name, got, tc.want)
		}
	}
}

func TestCheckAssignedHandle(t *testing.T) {
	if err := checkAssignedHandle("", "api"); err != nil {
		t.Fatalf("a response without a handle should pass: %v", err)
	}
	if err := checkAssignedHandle("api", "api"); err != nil {
		t.Fatalf("a matching handle should pass: %v", err)
	}
	if err := checkAssignedHandle("uuid-1", "api"); err == nil {
		t.Fatal("a different identifier should fail")
	}
}

func TestGatewayHandleAt(t *testing.T) {
	for ordinal, want := range map[string]string{"first": "it-gateway-1", "second": "it-gateway-2"} {
		if got, err := gatewayHandleAt(ordinal); err != nil || got != want {
			t.Errorf("%s: got %q, %v", ordinal, got, err)
		}
	}
	if _, err := gatewayHandleAt("third"); err == nil {
		t.Fatal("an unknown ordinal should be rejected")
	}
}

func TestIsLastProjectValidation(t *testing.T) {
	body := `{"code":"VALIDATION_FAILED","message":"Organization must have at least one project"}`
	if !isLastProjectValidation(&httpx.Response{StatusCode: http.StatusBadRequest, Body: []byte(body)}) {
		t.Fatal("the last-project refusal should be recognised")
	}
	if isLastProjectValidation(&httpx.Response{StatusCode: http.StatusBadRequest, Body: []byte(`{"code":"OTHER"}`)}) {
		t.Fatal("another refusal must not be swallowed")
	}
	if isLastProjectValidation(&httpx.Response{StatusCode: http.StatusInternalServerError, Body: []byte(body)}) {
		t.Fatal("a non-400 status must not be swallowed")
	}
	if isLastProjectValidation(nil) {
		t.Fatal("a nil response is not the refusal")
	}
}

func TestParsePolicies(t *testing.T) {
	for _, tc := range []struct {
		name    string
		raw     string
		wantErr string
	}{
		{name: "one policy", raw: `[{"name":"basic-ratelimit","version":"v1","params":{"limits":[{"requests":2,"duration":"1h"}]}}]`},
		{name: "two policies", raw: `[{"name":"basic-auth","version":"v1"},{"name":"basic-ratelimit","version":"v1"}]`},
		{name: "not JSON", raw: `basic-ratelimit`, wantErr: "not a JSON array"},
		{name: "an object, not a list", raw: `{"name":"basic-ratelimit","version":"v1"}`, wantErr: "not a JSON array"},
		{name: "empty list", raw: `[]`, wantErr: "holds no policy"},
		{name: "entry not an object", raw: `["basic-ratelimit"]`, wantErr: "policy 1 of the policies DocString is not a JSON object"},
		{name: "no name", raw: `[{"version":"v1"}]`, wantErr: "policy 1 of the policies DocString has no name"},
		{name: "no version", raw: `[{"name":"basic-auth","version":"v1"},{"name":"basic-ratelimit"}]`, wantErr: "policy 2 of the policies DocString has no version"},
		{name: "version not a string", raw: `[{"name":"basic-ratelimit","version":1}]`, wantErr: "has no version"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := parsePolicies(tc.raw)
			switch {
			case tc.wantErr == "" && err != nil:
				t.Fatalf("unexpected error: %v", err)
			case tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)):
				t.Fatalf("error = %v, want one containing %q", err, tc.wantErr)
			}
		})
	}
}

func TestRestAPIPayloadKeepsThePoliciesInOrderOnTheLimitedOperation(t *testing.T) {
	policies, err := parsePolicies(`[{"name":"basic-auth","version":"v1"},{"name":"basic-ratelimit","version":"v1","params":{"limits":[{"requests":2,"duration":"1h"}]}}]`)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(restAPIPayload("api-1", "proj-1", "/ctx", policies))
	if err != nil {
		t.Fatal(err)
	}
	var got struct {
		Policies   []any `json:"policies"`
		Operations []struct {
			Request struct {
				Path     string `json:"path"`
				Policies []struct {
					Name string `json:"name"`
				} `json:"policies"`
			} `json:"request"`
		} `json:"operations"`
	}
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	if len(got.Policies) != 0 || len(got.Operations) != 2 || len(got.Operations[0].Request.Policies) != 0 {
		t.Fatalf("want no API-level policy and an unprotected /health: %s", raw)
	}
	limited := got.Operations[1].Request
	if limited.Path != "/limited" || len(limited.Policies) != 2 ||
		limited.Policies[0].Name != "basic-auth" || limited.Policies[1].Name != "basic-ratelimit" {
		t.Fatalf("/limited must carry basic-auth then basic-ratelimit: %s", raw)
	}
}

func TestCreateRestAPIWithPoliciesValidatesBeforeCallingTheControlPlane(t *testing.T) {
	s := newSteps(nil, nil)
	ctx := scenarioContext()
	if err := s.createRestAPIWithPolicies(ctx, "api", "proj", "/ctx", nil); err == nil {
		t.Fatal("a missing DocString should be rejected")
	}
	for _, content := range []string{"not json", "[]", `[{"name":"basic-ratelimit"}]`} {
		err := s.createRestAPIWithPolicies(ctx, "api", "proj", "/ctx", &godog.DocString{Content: content})
		if err == nil || !strings.Contains(err.Error(), "policies DocString") {
			t.Fatalf("DocString %q: error = %v, want a policies DocString error", content, err)
		}
	}
}
