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
	"strings"
	"time"

	"github.com/cucumber/godog"

	"github.com/wso2/api-platform/tests/framework/core/util/httpx"
	"github.com/wso2/api-platform/tests/framework/core/util/tcontext"

	stepscommon "github.com/wso2/gateway-controllers/tests/it/common/steps/common"
)

// The token cache steps repeat one request until the backend JWT the echo service reflects is
// replaced by a later one, and then judge what the repeated requests received. Waiting and
// judging are separate, so a scenario states each claim as its own step and the judges are pure
// functions of the recorded responses.
const (
	// repeatInterval is the pause between two repeated requests. A cached 2s token lives about
	// 1 s (v1) or 0.5 to 1 s (v2), so a 100 ms pause gives several requests inside that window.
	repeatInterval = 100 * time.Millisecond
	// repeatTimeout bounds the wait for a later JWT. It is far above the longest cache life a
	// scenario expects, so a token that is never replaced fails the step instead of passing.
	repeatTimeout = 10 * time.Second
	// maxRepeatRecords bounds the responses kept. repeatTimeout/repeatInterval requests fit
	// with room to spare; reaching the bound fails the step rather than judging partial data.
	maxRepeatRecords = 200
	// repeatRequestTimeout bounds one repeated request.
	repeatRequestTimeout = 5 * time.Second
)

// repeatRecord is one response to a repeated request: the JWT it echoed, that JWT's iat, and
// when the response arrived, counted from the moment the first repeated request was sent.
type repeatRecord struct {
	jwt     string
	iat     int64
	arrived time.Duration
}

// repeatHistory is what one run of the repeat step saw. records holds every response in the
// order it arrived; the last one holds the later JWT.
type repeatHistory struct {
	first   string
	records []repeatRecord
}

// requestBase is the part of the shared steps' base the repeat step sends through: the gateway
// address and the headers and host the scenario set.
type requestBase interface {
	GatewayURL(path string) (string, error)
	ScenarioHeaders(ctx context.Context) map[string]string
	RequestHost(ctx context.Context) string
}

// tokenCacheSteps sends the repeated requests through a funnel of its own that never retries,
// so each recorded response is one request and its arrival time is its own.
type tokenCacheSteps struct {
	base     requestBase
	funnel   *httpx.Funnel
	interval time.Duration
	timeout  time.Duration
	now      func() time.Time
}

func newTokenCacheSteps(base requestBase) *tokenCacheSteps {
	client := httpx.NewClient(httpx.Options{Timeout: repeatRequestTimeout, MaxRetries: 0})
	return &tokenCacheSteps{
		base:     base,
		funnel:   httpx.NewFunnel(client, 0, repeatInterval),
		interval: repeatInterval,
		timeout:  repeatTimeout,
		now:      time.Now,
	}
}

func (s *tokenCacheSteps) register(sc *godog.ScenarioContext) {
	sc.Step(`^I repeat the "([^"]*)" request to "([^"]*)" until the echoed "([^"]*)" header holds a JWT issued after the JWT "([^"]*)", and store that JWT as "([^"]*)"$`,
		s.repeatUntilLaterJWT)
	sc.Step(`^the JWT "([^"]*)" should have been echoed on every repeated request until the JWT "([^"]*)" replaced it$`,
		s.firstEchoedUntilReplaced)
	sc.Step(`^the JWT "([^"]*)" should have replaced the JWT "([^"]*)" within (\d+) ms of the first repeated request$`,
		s.replacedWithin)
	sc.Step(`^the JWTs echoed while waiting for the JWT "([^"]*)" should all differ from the JWT "([^"]*)" and from each other$`,
		s.echoedJWTsAllDiffer)
}

// historyKey names the context value that holds the repeat history of the JWT stored as key.
func historyKey(key string) string { return "backendJwtRepeatHistory:" + strings.TrimSpace(key) }

// repeatUntilLaterJWT sends the request again and again, every interval, until a response
// echoes a JWT whose iat is later than the first JWT's. Every response must be a 200 that echoes
// exactly one JWT in the header. The later JWT is stored as key, the last response is the
// published one, and the history is kept for the judge steps.
func (s *tokenCacheSteps) repeatUntilLaterJWT(ctx context.Context, method, path, header, firstKey, key string) error {
	first, err := tcontext.ResolveString(ctx, strings.TrimSpace(firstKey))
	if err != nil {
		return err
	}
	firstToken, err := parseCompactJWT(first)
	if err != nil {
		return fmt.Errorf("JWT %q: %w", firstKey, err)
	}
	firstIAT, err := numericClaim(firstToken, "iat")
	if err != nil {
		return fmt.Errorf("JWT %q: %w", firstKey, err)
	}
	resolved, err := stepscommon.Expand(ctx, path)
	if err != nil {
		return err
	}
	target, err := s.base.GatewayURL(resolved)
	if err != nil {
		return err
	}
	req := httpx.Request{
		Method:  strings.ToUpper(method),
		URL:     target,
		Headers: s.base.ScenarioHeaders(ctx),
		Host:    s.base.RequestHost(ctx),
	}
	send := func(ctx context.Context) (*httpx.Response, error) {
		return s.funnel.Send(ctx, req)
	}
	history, err := repeatUntilLater(ctx, send, header, first, firstIAT, s.interval, s.timeout, s.now)
	if err != nil {
		return err
	}
	local, ok := tcontext.LocalOf(ctx)
	if !ok {
		return fmt.Errorf("no scenario context to store %q in", key)
	}
	local.Set(strings.TrimSpace(key), history.records[len(history.records)-1].jwt)
	local.Set(historyKey(key), history)
	return nil
}

// repeatUntilLater is the wait: it calls send every interval until a response echoes a JWT with
// an iat after firstIAT, and returns every response it recorded. It fails on a response that is
// not a 200 echoing exactly one JWT, on the timeout, on cancellation and past maxRepeatRecords.
func repeatUntilLater(
	ctx context.Context,
	send func(context.Context) (*httpx.Response, error),
	header, first string, firstIAT int64,
	interval, timeout time.Duration,
	now func() time.Time,
) (*repeatHistory, error) {
	history := &repeatHistory{first: first}
	start := now()
	deadline := start.Add(timeout)
	for {
		resp, err := send(ctx)
		if err != nil {
			return nil, fmt.Errorf("repeated request %d: %w", len(history.records)+1, err)
		}
		arrived := now().Sub(start)
		token, err := echoedJWT(resp, header)
		if err != nil {
			return nil, fmt.Errorf("repeated request %d, %s after the first: %w", len(history.records)+1, arrived.Round(time.Millisecond), err)
		}
		parsed, err := parseCompactJWT(token)
		if err != nil {
			return nil, fmt.Errorf("repeated request %d echoed a JWT that does not parse: %w", len(history.records)+1, err)
		}
		iat, err := numericClaim(parsed, "iat")
		if err != nil {
			return nil, fmt.Errorf("repeated request %d echoed a JWT without iat: %w", len(history.records)+1, err)
		}
		if len(history.records) == maxRepeatRecords {
			return nil, fmt.Errorf("kept %d responses and dropped the rest without seeing a JWT issued after iat %d", maxRepeatRecords, firstIAT)
		}
		history.records = append(history.records, repeatRecord{jwt: token, iat: iat, arrived: arrived})
		if iat > firstIAT {
			return history, nil
		}
		if !now().Before(deadline) {
			return nil, fmt.Errorf("no JWT issued after iat %d was echoed in %s: %s", firstIAT, timeout, describeRecords(history.records, first))
		}
		timer := time.NewTimer(interval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, fmt.Errorf("stopped waiting for a JWT issued after iat %d: %w", firstIAT, ctx.Err())
		case <-timer.C:
		}
	}
}

// echoedJWT reads the one value of header from the echo service's JSON reflection of the
// request: {"headers":{"<Name>":"<value>"}}, or a one-item list for a header sent once.
func echoedJWT(resp *httpx.Response, header string) (string, error) {
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("want status 200, got %s", resp.Describe())
	}
	var body struct {
		Headers map[string]any `json:"headers"`
	}
	if err := json.Unmarshal(resp.Body, &body); err != nil {
		return "", fmt.Errorf("the response is not the echo service's JSON: %w (%s)", err, resp.Describe())
	}
	name := http.CanonicalHeaderKey(header)
	value, ok := body.Headers[name]
	if !ok {
		return "", fmt.Errorf("the echo shows no %s header (%s)", name, resp.Describe())
	}
	switch v := value.(type) {
	case string:
		return v, nil
	case []any:
		if len(v) == 1 {
			if s, isString := v[0].(string); isString {
				return s, nil
			}
		}
		return "", fmt.Errorf("the echo shows %d values for the %s header, want exactly one JWT", len(v), name)
	default:
		return "", fmt.Errorf("the echo shows the %s header as %T, want a string", name, value)
	}
}

// describeRecords lists the recorded responses for a failure message: when each arrived, its iat
// and whether it repeated the first JWT.
func describeRecords(records []repeatRecord, first string) string {
	parts := make([]string, 0, len(records))
	for i, r := range records {
		same := ""
		if r.jwt == first {
			same = ", the first JWT"
		}
		parts = append(parts, fmt.Sprintf("#%d at %s iat %d%s", i+1, r.arrived.Round(time.Millisecond), r.iat, same))
	}
	return fmt.Sprintf("%d responses [%s]", len(records), strings.Join(parts, "; "))
}

func (s *tokenCacheSteps) history(ctx context.Context, firstKey, laterKey string) (*repeatHistory, string, error) {
	first, err := tcontext.ResolveString(ctx, strings.TrimSpace(firstKey))
	if err != nil {
		return nil, "", err
	}
	v, ok := tcontext.Get(ctx, historyKey(laterKey))
	if !ok {
		return nil, "", fmt.Errorf("no repeated requests were recorded for the JWT %q", laterKey)
	}
	history, ok := v.(*repeatHistory)
	if !ok {
		return nil, "", fmt.Errorf("the repeat history of %q is %T", laterKey, v)
	}
	if history.first != first {
		return nil, "", fmt.Errorf("the requests repeated for the JWT %q waited on another JWT than %q", laterKey, firstKey)
	}
	return history, first, nil
}

func (s *tokenCacheSteps) firstEchoedUntilReplaced(ctx context.Context, firstKey, laterKey string) error {
	history, first, err := s.history(ctx, firstKey, laterKey)
	if err != nil {
		return err
	}
	return judgeEchoedUntilReplaced(history, first)
}

// judgeEchoedUntilReplaced holds when at least one repeated request echoed the first JWT and
// every response before the later JWT echoed exactly the first JWT, so the first JWT was served
// again and nothing else came between.
func judgeEchoedUntilReplaced(h *repeatHistory, first string) error {
	before := h.records[:len(h.records)-1]
	if len(before) == 0 {
		return fmt.Errorf("the first repeated request already echoed a later JWT, so the first JWT was never echoed again: %s", describeRecords(h.records, first))
	}
	for i, r := range before {
		if r.jwt != first {
			return fmt.Errorf("repeated request %d echoed another JWT than the first before the later one: %s", i+1, describeRecords(h.records, first))
		}
	}
	return nil
}

func (s *tokenCacheSteps) replacedWithin(ctx context.Context, laterKey, firstKey string, ms int) error {
	history, first, err := s.history(ctx, firstKey, laterKey)
	if err != nil {
		return err
	}
	return judgeReplacedWithin(history, first, time.Duration(ms)*time.Millisecond)
}

// judgeReplacedWithin holds when the response that echoed the later JWT arrived no later than
// limit after the first repeated request was sent.
func judgeReplacedWithin(h *repeatHistory, first string, limit time.Duration) error {
	last := h.records[len(h.records)-1]
	if last.arrived > limit {
		return fmt.Errorf("the later JWT arrived %s after the first repeated request, want within %s: %s", last.arrived.Round(time.Millisecond), limit, describeRecords(h.records, first))
	}
	return nil
}

func (s *tokenCacheSteps) echoedJWTsAllDiffer(ctx context.Context, laterKey, firstKey string) error {
	history, first, err := s.history(ctx, firstKey, laterKey)
	if err != nil {
		return err
	}
	return judgeAllDiffer(history, first)
}

// judgeAllDiffer holds when no repeated request echoed the first JWT or a JWT an earlier
// repeated request echoed.
func judgeAllDiffer(h *repeatHistory, first string) error {
	seen := map[string]int{first: 0}
	for i, r := range h.records {
		if earlier, ok := seen[r.jwt]; ok {
			what := "the first JWT"
			if earlier > 0 {
				what = fmt.Sprintf("the JWT of repeated request %d", earlier)
			}
			return fmt.Errorf("repeated request %d echoed %s again: %s", i+1, what, describeRecords(h.records, first))
		}
		seen[r.jwt] = i + 1
	}
	return nil
}

func (s *policySteps) issuedAfter(ctx context.Context, laterKey, earlierKey string) error {
	later, err := s.resolveJWT(ctx, laterKey)
	if err != nil {
		return err
	}
	earlier, err := s.resolveJWT(ctx, earlierKey)
	if err != nil {
		return err
	}
	return judgeIssuedAfter(later, earlier)
}

// judgeIssuedAfter holds when later's iat is after earlier's.
func judgeIssuedAfter(later, earlier *compactJWT) error {
	laterIAT, err := numericClaim(later, "iat")
	if err != nil {
		return err
	}
	earlierIAT, err := numericClaim(earlier, "iat")
	if err != nil {
		return err
	}
	if laterIAT <= earlierIAT {
		return fmt.Errorf("JWT iat %d is not after iat %d", laterIAT, earlierIAT)
	}
	return nil
}
