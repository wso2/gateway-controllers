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
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cucumber/godog"

	"github.com/wso2/api-platform/tests/framework/core/util/httpx"
)

// testJWT builds a compact JWT with the given iat. marker makes two JWTs with the same iat
// differ, as two signings with an ES256 key do.
func testJWT(t *testing.T, iat int64, marker string) string {
	t.Helper()
	header, err := json.Marshal(map[string]any{"alg": "ES256", "typ": "JWT"})
	if err != nil {
		t.Fatal(err)
	}
	claims, err := json.Marshal(map[string]any{"sub": "test-user", "iat": iat, "exp": iat + 2, "marker": marker})
	if err != nil {
		t.Fatal(err)
	}
	return b64url.EncodeToString(header) + "." + b64url.EncodeToString(claims) + "." + b64url.EncodeToString([]byte(marker))
}

// echoResponse is the echo service's reflection of a request that carried the JWT in header.
func echoResponse(t *testing.T, status int, header string, value any) *httpx.Response {
	t.Helper()
	body, err := json.Marshal(map[string]any{"path": "/anything", "headers": map[string]any{header: value}})
	if err != nil {
		t.Fatal(err)
	}
	return &httpx.Response{StatusCode: status, Body: body, Method: http.MethodGet, URL: "http://gateway/anything"}
}

// fakeClock advances by step on every call to now, so the arrival times in a history are fixed.
type fakeClock struct {
	t    time.Time
	step time.Duration
}

func (c *fakeClock) now() time.Time {
	c.t = c.t.Add(c.step)
	return c.t
}

// scripted returns a send function that answers with the given JWTs in order, repeating the last.
func scripted(t *testing.T, jwts ...string) (func(context.Context) (*httpx.Response, error), *int) {
	t.Helper()
	calls := 0
	return func(context.Context) (*httpx.Response, error) {
		i := min(calls, len(jwts)-1)
		calls++
		return echoResponse(t, http.StatusOK, "X-Jwt-Assertion", jwts[i]), nil
	}, &calls
}

func TestRepeatUntilLaterStopsAtTheFirstLaterJWT(t *testing.T) {
	first := testJWT(t, 100, "first")
	later := testJWT(t, 101, "later")
	afterLater := testJWT(t, 102, "after")
	send, calls := scripted(t, first, first, first, later, afterLater)
	clock := &fakeClock{t: time.Unix(0, 0), step: 50 * time.Millisecond}

	h, err := repeatUntilLater(context.Background(), send, "x-jwt-assertion", first, 100, time.Millisecond, time.Hour, clock.now)
	if err != nil {
		t.Fatal(err)
	}
	if *calls != 4 || len(h.records) != 4 {
		t.Fatalf("sent %d requests and kept %d records, want 4 and 4", *calls, len(h.records))
	}
	if got := h.records[3].jwt; got != later {
		t.Fatalf("the last record holds %q, want the later JWT", got)
	}
	for i := 1; i < len(h.records); i++ {
		if h.records[i].arrived <= h.records[i-1].arrived {
			t.Fatalf("record %d arrived at %s, not after record %d at %s", i+1, h.records[i].arrived, i, h.records[i-1].arrived)
		}
	}
	if h.first != first {
		t.Fatal("the history does not name the first JWT")
	}
}

func TestRepeatUntilLaterIgnoresAnotherJWTOfTheSameSecond(t *testing.T) {
	first := testJWT(t, 100, "first")
	sameSecond := testJWT(t, 100, "same-second")
	later := testJWT(t, 101, "later")
	send, _ := scripted(t, sameSecond, later)
	clock := &fakeClock{t: time.Unix(0, 0), step: time.Millisecond}

	h, err := repeatUntilLater(context.Background(), send, "X-Jwt-Assertion", first, 100, time.Millisecond, time.Hour, clock.now)
	if err != nil {
		t.Fatal(err)
	}
	if len(h.records) != 2 || h.records[0].jwt != sameSecond {
		t.Fatalf("want the same-second JWT recorded before the later one, got %d records", len(h.records))
	}
}

func TestRepeatUntilLaterFailsWhenNoLaterJWTArrives(t *testing.T) {
	first := testJWT(t, 100, "first")
	send, calls := scripted(t, first)
	clock := &fakeClock{t: time.Unix(0, 0), step: 400 * time.Millisecond}

	_, err := repeatUntilLater(context.Background(), send, "X-Jwt-Assertion", first, 100, time.Millisecond, time.Second, clock.now)
	if err == nil || !strings.Contains(err.Error(), "no JWT issued after iat 100") {
		t.Fatalf("want a timeout naming the iat, got %v", err)
	}
	if !strings.Contains(err.Error(), "the first JWT") {
		t.Fatalf("the failure does not list the responses: %v", err)
	}
	if *calls < 2 {
		t.Fatalf("sent %d requests before giving up, want more than one", *calls)
	}
}

func TestRepeatUntilLaterFailsOnAResponseWithoutOneJWT(t *testing.T) {
	first := testJWT(t, 100, "first")
	clock := &fakeClock{t: time.Unix(0, 0), step: time.Millisecond}
	cases := []struct {
		name string
		resp *httpx.Response
		want string
	}{
		{"status 401", echoResponse(t, http.StatusUnauthorized, "X-Jwt-Assertion", first), "want status 200"},
		{"no such header", echoResponse(t, http.StatusOK, "X-Other", first), "shows no X-Jwt-Assertion header"},
		{"two values", echoResponse(t, http.StatusOK, "X-Jwt-Assertion", []any{first, first}), "2 values"},
		{"not a string", echoResponse(t, http.StatusOK, "X-Jwt-Assertion", 42), "as float64"},
		{"not a JWT", echoResponse(t, http.StatusOK, "X-Jwt-Assertion", "not-a-jwt"), "does not parse"},
		{"JWT without iat", echoResponse(t, http.StatusOK, "X-Jwt-Assertion", "e30.e30.c2ln"), "without iat"},
		{"not the echo JSON", &httpx.Response{StatusCode: http.StatusOK, Body: []byte("plain text")}, "not the echo service's JSON"},
	}
	for _, c := range cases {
		send := func(context.Context) (*httpx.Response, error) { return c.resp, nil }
		_, err := repeatUntilLater(context.Background(), send, "X-Jwt-Assertion", first, 100, time.Millisecond, time.Hour, clock.now)
		if err == nil || !strings.Contains(err.Error(), c.want) || !strings.Contains(err.Error(), "repeated request 1") {
			t.Errorf("%s: want a failure of the first request naming %q, got %v", c.name, c.want, err)
		}
	}
	sendErr := errors.New("connection refused")
	send := func(context.Context) (*httpx.Response, error) { return nil, sendErr }
	if _, err := repeatUntilLater(context.Background(), send, "X-Jwt-Assertion", first, 100, time.Millisecond, time.Hour, clock.now); !errors.Is(err, sendErr) {
		t.Errorf("a failed request: got %v", err)
	}
}

func TestRepeatUntilLaterAcceptsAOneItemList(t *testing.T) {
	first := testJWT(t, 100, "first")
	later := testJWT(t, 101, "later")
	send := func(context.Context) (*httpx.Response, error) {
		return echoResponse(t, http.StatusOK, "X-Jwt-Assertion", []any{later}), nil
	}
	clock := &fakeClock{t: time.Unix(0, 0), step: time.Millisecond}
	h, err := repeatUntilLater(context.Background(), send, "X-Jwt-Assertion", first, 100, time.Millisecond, time.Hour, clock.now)
	if err != nil || h.records[0].jwt != later {
		t.Fatalf("want the one listed JWT, got %v", err)
	}
}

func TestRepeatUntilLaterStopsWhenTheScenarioEnds(t *testing.T) {
	first := testJWT(t, 100, "first")
	send, calls := scripted(t, first)
	clock := &fakeClock{t: time.Unix(0, 0), step: time.Millisecond}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	_, err := repeatUntilLater(ctx, send, "X-Jwt-Assertion", first, 100, time.Hour, 2*time.Hour, clock.now)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("want the cancellation, got %v", err)
	}
	if *calls != 1 {
		t.Fatalf("sent %d requests after the scenario ended, want only the one before the wait", *calls)
	}
}

func TestRepeatUntilLaterFailsPastItsRecordBound(t *testing.T) {
	first := testJWT(t, 100, "first")
	send, calls := scripted(t, first)
	clock := &fakeClock{t: time.Unix(0, 0), step: time.Millisecond}

	_, err := repeatUntilLater(context.Background(), send, "X-Jwt-Assertion", first, 100, 0, 24*time.Hour, clock.now)
	if err == nil || !strings.Contains(err.Error(), "dropped") {
		t.Fatalf("want a failure naming the dropped responses, got %v", err)
	}
	if *calls != maxRepeatRecords+1 {
		t.Fatalf("sent %d requests, want %d", *calls, maxRepeatRecords+1)
	}
}

func history(first string, records ...repeatRecord) *repeatHistory {
	return &repeatHistory{first: first, records: records}
}

func TestJudgeEchoedUntilReplaced(t *testing.T) {
	first, other, later := "first", "other", "later"
	ms := time.Millisecond
	if err := judgeEchoedUntilReplaced(history(first, repeatRecord{jwt: first}, repeatRecord{jwt: first}, repeatRecord{jwt: later}), first); err != nil {
		t.Fatalf("the first JWT echoed until the later one: %v", err)
	}
	for name, h := range map[string]*repeatHistory{
		"no repeat of the first JWT":    history(first, repeatRecord{jwt: later, arrived: ms}),
		"another JWT before the later":  history(first, repeatRecord{jwt: first}, repeatRecord{jwt: other}, repeatRecord{jwt: later}),
		"another JWT as the first echo": history(first, repeatRecord{jwt: other}, repeatRecord{jwt: later}),
	} {
		if judgeEchoedUntilReplaced(h, first) == nil {
			t.Errorf("%s: passed", name)
		}
	}
}

func TestJudgeReplacedWithin(t *testing.T) {
	h := history("first", repeatRecord{jwt: "first", arrived: 100 * time.Millisecond}, repeatRecord{jwt: "later", arrived: 1200 * time.Millisecond})
	if err := judgeReplacedWithin(h, "first", 1500*time.Millisecond); err != nil {
		t.Fatalf("1200 ms within 1500 ms: %v", err)
	}
	if err := judgeReplacedWithin(h, "first", 1200*time.Millisecond); err != nil {
		t.Fatalf("1200 ms within 1200 ms: %v", err)
	}
	if err := judgeReplacedWithin(h, "first", 1199*time.Millisecond); err == nil || !strings.Contains(err.Error(), "1.2s") {
		t.Fatalf("1200 ms within 1199 ms: want a failure naming the time, got %v", err)
	}
}

func TestJudgeAllDiffer(t *testing.T) {
	if err := judgeAllDiffer(history("first", repeatRecord{jwt: "a"}, repeatRecord{jwt: "b"}, repeatRecord{jwt: "c"}), "first"); err != nil {
		t.Fatalf("all different: %v", err)
	}
	for name, h := range map[string]*repeatHistory{
		"the first JWT again":        history("first", repeatRecord{jwt: "a"}, repeatRecord{jwt: "first"}),
		"a repeated JWT":             history("first", repeatRecord{jwt: "a"}, repeatRecord{jwt: "b"}, repeatRecord{jwt: "a"}),
		"the later JWT repeated one": history("first", repeatRecord{jwt: "a"}, repeatRecord{jwt: "a"}),
	} {
		if judgeAllDiffer(h, "first") == nil {
			t.Errorf("%s: passed", name)
		}
	}
}

func TestJudgeIssuedAfter(t *testing.T) {
	parse := func(iat int64) *compactJWT {
		token, err := parseCompactJWT(testJWT(t, iat, "m"))
		if err != nil {
			t.Fatal(err)
		}
		return token
	}
	if err := judgeIssuedAfter(parse(101), parse(100)); err != nil {
		t.Fatalf("101 after 100: %v", err)
	}
	if judgeIssuedAfter(parse(100), parse(100)) == nil {
		t.Error("the same iat passed")
	}
	if judgeIssuedAfter(parse(99), parse(100)) == nil {
		t.Error("an earlier iat passed")
	}
	noIAT, err := parseCompactJWT("e30.e30.c2ln")
	if err != nil {
		t.Fatal(err)
	}
	if judgeIssuedAfter(noIAT, parse(100)) == nil {
		t.Error("a JWT without iat passed")
	}
}

func TestJudgeStepsReadOnlyTheHistoryOfTheirFirstJWT(t *testing.T) {
	s := newTokenCacheSteps(fakeBase{})
	recorded := history("first", repeatRecord{jwt: "other"}, repeatRecord{jwt: "later"})
	ctx := scenario(map[string]any{"firstJwt": "first", "otherJwt": "other", historyKey("laterJwt"): recorded})
	if err := s.firstEchoedUntilReplaced(ctx, "otherJwt", "laterJwt"); err == nil || !strings.Contains(err.Error(), "waited on another JWT") {
		t.Fatalf("a judge read the history recorded while waiting on another JWT: %v", err)
	}
	if err := s.echoedJWTsAllDiffer(ctx, "laterJwt", "otherJwt"); err == nil {
		t.Fatal("the all-differ judge read the history recorded while waiting on another JWT")
	}
	if err := s.echoedJWTsAllDiffer(ctx, "laterJwt", "firstJwt"); err != nil {
		t.Fatalf("the all-differ judge on its own history: %v", err)
	}
}

// fakeBase points the repeat step at a test server and adds the scenario's headers.
type fakeBase struct {
	url     string
	headers map[string]string
}

func (b fakeBase) GatewayURL(path string) (string, error)            { return b.url + path, nil }
func (b fakeBase) ScenarioHeaders(context.Context) map[string]string { return b.headers }
func (b fakeBase) RequestHost(context.Context) string                { return "" }

func TestRepeatStepSendsTheScenarioRequestAndStoresTheLaterJWT(t *testing.T) {
	first := testJWT(t, 100, "first")
	later := testJWT(t, 101, "later")
	var mu sync.Mutex
	var seen []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, r.Method+" "+r.URL.Path+" "+r.Header.Get("Authorization"))
		n := len(seen)
		mu.Unlock()
		token := first
		if n >= 3 {
			token = later
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"headers": map[string]any{"X-Jwt-Assertion": token}})
	}))
	defer server.Close()

	s := newTokenCacheSteps(fakeBase{url: server.URL, headers: map[string]string{"Authorization": "Bearer caller"}})
	s.interval = time.Millisecond
	ctx := scenario(map[string]any{"firstJwt": first, "apiContext": "/ctx"})
	if err := s.repeatUntilLaterJWT(ctx, "get", "${CTX:apiContext}/anything", "X-Jwt-Assertion", "firstJwt", "secondJwt"); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	got := append([]string(nil), seen...)
	mu.Unlock()
	if len(got) != 3 || got[0] != "GET /ctx/anything Bearer caller" {
		t.Fatalf("the server saw %q, want three GET /ctx/anything requests with the caller's token", got)
	}
	stored, err := (&policySteps{}).resolveJWT(ctx, "secondJwt")
	if err != nil || stored.raw != later {
		t.Fatalf("stored %v, %v; want the later JWT", stored, err)
	}
	resp, err := httpx.Published(ctx)
	if err != nil || !strings.Contains(resp.Text(), later) {
		t.Fatalf("the published response is not the last one: %v", err)
	}
	if err := s.firstEchoedUntilReplaced(ctx, "firstJwt", "secondJwt"); err != nil {
		t.Fatalf("the first JWT echoed until replaced: %v", err)
	}
	if err := s.replacedWithin(ctx, "secondJwt", "firstJwt", 60000); err != nil {
		t.Fatalf("replaced within a minute: %v", err)
	}
	if err := s.echoedJWTsAllDiffer(ctx, "secondJwt", "firstJwt"); err == nil {
		t.Fatal("repeats of the first JWT passed the all-differ judge")
	}
	if err := s.firstEchoedUntilReplaced(ctx, "secondJwt", "secondJwt"); err == nil {
		t.Fatal("a judge read a history recorded for another first JWT")
	}
	if err := s.firstEchoedUntilReplaced(ctx, "firstJwt", "noSuchJwt"); err == nil {
		t.Fatal("a judge passed without recorded requests")
	}
}

func TestRegisterWithBaseBindsTheTokenCacheSteps(t *testing.T) {
	// Each step text names a first JWT of its own, so each failure shows which step reached its
	// own code with the arguments it was given.
	steps := map[string]string{
		"firstForRepeat":  `When I repeat the "GET" request to "/anything" until the echoed "X-Jwt-Assertion" header holds a JWT issued after the JWT "firstForRepeat", and store that JWT as "later"`,
		"firstForEchoed":  `Then the JWT "firstForEchoed" should have been echoed on every repeated request until the JWT "later" replaced it`,
		"firstForWithin":  `Then the JWT "later" should have replaced the JWT "firstForWithin" within 1500 ms of the first repeated request`,
		"firstForDiffers": `Then the JWTs echoed while waiting for the JWT "later" should all differ from the JWT "firstForDiffers" and from each other`,
	}
	var feature strings.Builder
	feature.WriteString("Feature: the token cache steps\n")
	for key, text := range steps {
		feature.WriteString("  Scenario: " + key + "\n    " + text + "\n")
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "steps.feature"), []byte(feature.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	var out strings.Builder
	suite := godog.TestSuite{
		ScenarioInitializer: func(sc *godog.ScenarioContext) { RegisterWithBase(sc, nil, nil) },
		Options:             &godog.Options{Format: "pretty", Paths: []string{dir}, NoColors: true, Output: &out},
	}
	// Without Strict, godog exits 0 when a step is undefined and 1 when a step fails. A bound
	// step fails here too when its regex captures another number of arguments than its function
	// takes, so the status alone is not enough: each step must fail on its own first JWT.
	status := suite.Run()
	got := out.String()
	if status != 1 || !strings.Contains(got, "4 scenarios (4 failed)") {
		t.Fatalf("expected all four bound steps to fail on the missing value, status %d:\n%s", status, got)
	}
	for key := range steps {
		if want := `Error: no value in context for key "` + key + `"`; !strings.Contains(got, want) {
			t.Errorf("the step of %q did not fail with %q:\n%s", key, want, got)
		}
	}
}
