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

package subscriptionrequestratelimit

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"strconv"
	"testing"
	"time"

	policy "github.com/wso2/api-platform/sdk/core/policy/v1alpha2"
)

const (
	requestsOneMinute = `{"id":"requests","type":"request-count","params":{"limits":[{"count":%d,"timeAmount":1,"timeUnit":"MINUTE"}],"onExceed":"%s"}}`
)

func newPolicy(t *testing.T, route string, params map[string]interface{}) *SubscriptionRequestRateLimitPolicy {
	t.Helper()
	p, err := GetPolicy(policy.PolicyMetadata{RouteName: route, APIName: t.Name(), AttachedTo: policy.LevelAPI}, params)
	if err != nil {
		t.Fatalf("GetPolicy: %v", err)
	}
	return p.(*SubscriptionRequestRateLimitPolicy)
}

// reqCtx builds a request that subscription-validation v2 has validated.
func reqCtx(t *testing.T, subID, planID, conditions string) *policy.RequestHeaderContext {
	md := map[string]interface{}{}
	if subID != "" {
		md[metadataKeySubscriptionID] = subID
		md[metadataKeyPlanID] = planID
		md[metadataKeyPlanConditions] = conditions
	}
	return &policy.RequestHeaderContext{
		SharedContext: &policy.SharedContext{
			APIId:    "api-1",
			APIName:  t.Name(),
			APIKind:  policy.APIKindRestApi,
			Metadata: md,
		},
		Headers: policy.NewHeaders(nil),
		Scheme:  "https",
		Method:  "GET",
	}
}

func cond(count int, onExceed string) string {
	return "[" + fmt.Sprintf(requestsOneMinute, count, onExceed) + "]"
}

func send(p *SubscriptionRequestRateLimitPolicy, ctx *policy.RequestHeaderContext) policy.RequestHeaderAction {
	return p.OnRequestHeaders(context.Background(), ctx, nil)
}

func assertAllowed(t *testing.T, action policy.RequestHeaderAction, i int) {
	t.Helper()
	if resp, blocked := action.(policy.ImmediateResponse); blocked {
		t.Fatalf("request %d: expected pass-through, got %d %s", i, resp.StatusCode, resp.Body)
	}
}

func assertThrottled(t *testing.T, action policy.RequestHeaderAction) policy.ImmediateResponse {
	t.Helper()
	resp, ok := action.(policy.ImmediateResponse)
	if !ok {
		t.Fatalf("expected a 429, got %#v", action)
	}
	if resp.StatusCode != 429 {
		t.Fatalf("status = %d, want 429", resp.StatusCode)
	}
	if !resp.IsFault || resp.Fault == nil || resp.Fault.Code != policy.FaultCodeThrottledSubscription ||
		resp.Fault.Type != policy.FaultTypeThrottling {
		t.Fatalf("unexpected fault %#v", resp.Fault)
	}
	return resp
}

func TestEnforcesRequestCountWindow(t *testing.T) {
	p := newPolicy(t, "r1", nil)
	conds := cond(3, "reject")
	for i := 1; i <= 3; i++ {
		assertAllowed(t, send(p, reqCtx(t, "sub-1", "plan-1", conds)), i)
	}
	throttled := reqCtx(t, "sub-1", "plan-1", conds)
	throttled.SharedContext.Metadata[metadataKeyPlanName] = "Gold"
	resp := assertThrottled(t, send(p, throttled))

	// The body names the plan and the condition whose limit was used up.
	if got, want := string(resp.Body), `{"condition":"requests","error":"rate_limit_exceeded","message":"Subscription plan \"Gold\" limit exceeded: 3 requests per 1 minute","plan":"Gold"}`; got != want {
		t.Fatalf("body = %s, want %s", got, want)
	}
	if resp.Fault.Message != "Subscription plan request limit exceeded" {
		t.Fatalf("fault message = %q", resp.Fault.Message)
	}
	for k, want := range map[string]string{
		"X-RateLimit-Limit":     "3",
		"X-RateLimit-Remaining": "0",
		"RateLimit-Limit":       "3",
		"RateLimit-Remaining":   "0",
		"RateLimit-Policy":      "3;w=60",
		"Content-Type":          "application/json",
	} {
		if resp.Headers[k] != want {
			t.Fatalf("header %s = %q, want %q", k, resp.Headers[k], want)
		}
	}
	for _, k := range []string{"X-RateLimit-Reset", "X-RateLimit-Full-Quota-Reset", "RateLimit-Reset", "RateLimit-Full-Quota-Reset", "Retry-After"} {
		if _, err := strconv.ParseInt(resp.Headers[k], 10, 64); err != nil {
			t.Fatalf("header %s = %q is not a number", k, resp.Headers[k])
		}
	}
	if ra, _ := strconv.Atoi(resp.Headers["Retry-After"]); ra < 1 {
		t.Fatalf("Retry-After = %d, want >= 1", ra)
	}
}

func TestStrictestWindowWins(t *testing.T) {
	p := newPolicy(t, "r1", nil)
	conds := `[{"id":"requests","type":"request-count","params":{"limits":[{"count":10,"timeAmount":1,"timeUnit":"MINUTE"},{"count":2,"timeAmount":5,"timeUnit":"HOUR"}]}}]`
	for i := 1; i <= 2; i++ {
		assertAllowed(t, send(p, reqCtx(t, "sub-1", "plan-1", conds)), i)
	}
	resp := assertThrottled(t, send(p, reqCtx(t, "sub-1", "plan-1", conds)))
	if resp.Headers["RateLimit-Policy"] != "2;w=18000" {
		t.Fatalf("RateLimit-Policy = %q, want the 5 hour window", resp.Headers["RateLimit-Policy"])
	}
	if want := `{"condition":"requests","error":"rate_limit_exceeded","message":"Subscription plan limit exceeded: 2 requests per 5 hours"}`; string(resp.Body) != want {
		t.Fatalf("body = %s", resp.Body)
	}
}

func TestOnExceedAllowLetsRequestsThrough(t *testing.T) {
	p := newPolicy(t, "r1", nil)
	conds := cond(1, "allow")
	for i := 1; i <= 5; i++ {
		assertAllowed(t, send(p, reqCtx(t, "sub-1", "plan-1", conds)), i)
	}
}

func TestMissingMetadataPassesThrough(t *testing.T) {
	p := newPolicy(t, "r1", nil)
	for i := 1; i <= 5; i++ {
		assertAllowed(t, send(p, reqCtx(t, "", "", "")), i)
	}
	if action := p.OnRequestHeaders(context.Background(), &policy.RequestHeaderContext{}, nil); action != nil {
		t.Fatalf("expected pass-through without a shared context, got %#v", action)
	}
}

func TestNoMatchingConditionPassesThrough(t *testing.T) {
	p := newPolicy(t, "r1", nil)
	for _, conds := range []string{
		`[]`,
		`[{"id":"tokens","type":"token-count","params":{"limits":[{"count":1,"timeUnit":"MINUTE"}]}}]`,
		`[{"id":"custom-1","type":"custom","params":{"anything":true}}]`,
	} {
		for i := 1; i <= 3; i++ {
			assertAllowed(t, send(p, reqCtx(t, "sub-1", "plan-1", conds)), i)
		}
	}
}

func TestInvalidConditionPassesThrough(t *testing.T) {
	p := newPolicy(t, "r1", nil)
	for _, conds := range []string{
		`not json`,
		`[{"id":"requests","type":"request-count","params":{"limits":[{"count":0,"timeUnit":"MINUTE"}]}}]`,
		`[{"id":"requests","type":"request-count","params":{"limits":[{"count":1,"timeUnit":"WEEK"}]}}]`,
	} {
		for i := 1; i <= 3; i++ {
			assertAllowed(t, send(p, reqCtx(t, "sub-1", "plan-1", conds)), i)
		}
	}
}

// A legacy throttle limit reaches this policy as the condition subscription-validation v2
// converts it to; timeAmount may be absent.
func TestLegacyConvertedCondition(t *testing.T) {
	p := newPolicy(t, "r1", nil)
	conds := `[{"id":"requests","type":"request-count","params":{"limits":[{"count":2,"timeUnit":"MINUTE"}],"onExceed":"reject"}}]`
	assertAllowed(t, send(p, reqCtx(t, "sub-1", "", conds)), 1)
	assertAllowed(t, send(p, reqCtx(t, "sub-1", "", conds)), 2)
	assertThrottled(t, send(p, reqCtx(t, "sub-1", "", conds)))
}

func TestCountersArePerSubscription(t *testing.T) {
	p := newPolicy(t, "r1", nil)
	conds := cond(1, "reject")
	assertAllowed(t, send(p, reqCtx(t, "sub-1", "plan-1", conds)), 1)
	assertThrottled(t, send(p, reqCtx(t, "sub-1", "plan-1", conds)))
	assertAllowed(t, send(p, reqCtx(t, "sub-2", "plan-1", conds)), 1)
	assertThrottled(t, send(p, reqCtx(t, "sub-2", "plan-1", conds)))
}

// The plan's limit applies to the whole API, so routes share the counter.
func TestCounterSharedAcrossRoutes(t *testing.T) {
	p1 := newPolicy(t, "route-a", nil)
	p2 := newPolicy(t, "route-b", nil)
	conds := cond(2, "reject")
	assertAllowed(t, send(p1, reqCtx(t, "sub-1", "plan-1", conds)), 1)
	assertAllowed(t, send(p2, reqCtx(t, "sub-1", "plan-1", conds)), 2)
	assertThrottled(t, send(p1, reqCtx(t, "sub-1", "plan-1", conds)))
	assertThrottled(t, send(p2, reqCtx(t, "sub-1", "plan-1", conds)))
}

func TestPlanChangeAppliesNewLimits(t *testing.T) {
	p := newPolicy(t, "r1", nil)
	assertAllowed(t, send(p, reqCtx(t, "sub-1", "plan-1", cond(1, "reject"))), 1)
	assertThrottled(t, send(p, reqCtx(t, "sub-1", "plan-1", cond(1, "reject"))))

	// The plan now allows 3 a minute.
	for i := 1; i <= 3; i++ {
		assertAllowed(t, send(p, reqCtx(t, "sub-1", "plan-1", cond(3, "reject"))), i)
	}
	assertThrottled(t, send(p, reqCtx(t, "sub-1", "plan-1", cond(3, "reject"))))

	// onExceed changed to allow: same limits, no longer blocking.
	assertAllowed(t, send(p, reqCtx(t, "sub-1", "plan-1", cond(3, "allow"))), 1)

	// Only the limiter of the newest limits is kept.
	if n := cachedDelegates(p); n != 1 {
		t.Fatalf("cached delegates after the plan change = %d, want 1", n)
	}
}

func cachedDelegates(p *SubscriptionRequestRateLimitPolicy) int {
	n := 0
	p.cache.delegates.Range(func(_, _ any) bool { n++; return true })
	return n
}

// Two plans on one route must not evict each other's limiter.
func TestTwoPlansOnOneRoute(t *testing.T) {
	p := newPolicy(t, "r1", nil)
	assertAllowed(t, send(p, reqCtx(t, "sub-1", "plan-1", cond(1, "reject"))), 1)
	assertAllowed(t, send(p, reqCtx(t, "sub-2", "plan-2", cond(5, "reject"))), 1)
	assertThrottled(t, send(p, reqCtx(t, "sub-1", "plan-1", cond(1, "reject"))))
	if n := cachedDelegates(p); n != 2 {
		t.Fatalf("cached delegates for two plans = %d, want 2", n)
	}
}

// An event-count condition (no longer a plan condition type) is not enforced; only
// request-count is, also when the chain runs in the event gateway.
func TestOnlyRequestCountIsEnforced(t *testing.T) {
	const conditions = `[
	{"id":"events","type":"event-count","params":{"limits":[{"count":1,"timeUnit":"MINUTE"}]}}
]`
	p := newPolicy(t, "r1", nil)
	for i := 1; i <= 3; i++ {
		c := reqCtx(t, "sub-1", "plan-1", conditions)
		c.Scheme = "event"
		c.APIKind = policy.APIKindWebSubApi
		assertAllowed(t, send(p, c), i)
	}

	event := func() *policy.RequestHeaderContext {
		c := reqCtx(t, "sub-2", "plan-2", cond(1, "reject"))
		c.Scheme = "event"
		c.APIKind = policy.APIKindWebSubApi
		return c
	}
	assertAllowed(t, send(p, event()), 1)
	resp := assertThrottled(t, send(p, event()))
	if resp.Fault.Message != "Subscription plan request limit exceeded" {
		t.Fatalf("fault message = %q", resp.Fault.Message)
	}
}

func TestWindowDuration(t *testing.T) {
	for _, tc := range []struct {
		amount int
		unit   string
		want   time.Duration
	}{
		{0, "MINUTE", time.Minute},
		{1, "minute", time.Minute},
		{15, "MINUTE", 15 * time.Minute},
		{2, "HOUR", 2 * time.Hour},
		{1, "DAY", 24 * time.Hour},
		{1, "MONTH", 30 * 24 * time.Hour},
		{3, "MONTH", 90 * 24 * time.Hour},
		{1, "WEEK", 0},
	} {
		if got := windowDuration(tc.amount, tc.unit); got != tc.want {
			t.Errorf("windowDuration(%d, %q) = %s, want %s", tc.amount, tc.unit, got, tc.want)
		}
	}
}

func TestResolveConditionDefaults(t *testing.T) {
	ec, err := resolveCondition(planCondition{ID: "tokens", Type: conditionTypeTokenCount,
		Params: json.RawMessage(`{"limits":[{"count":5,"timeUnit":"DAY"}]}`)})
	if err != nil {
		t.Fatal(err)
	}
	if !ec.Reject || ec.TokenType != "total" || len(ec.Windows) != 1 || ec.Windows[0].Duration != 24*time.Hour {
		t.Fatalf("unexpected %+v", ec)
	}
	other, _ := resolveCondition(planCondition{ID: "tokens", Type: conditionTypeTokenCount,
		Params: json.RawMessage(`{"limits":[{"count":6,"timeUnit":"DAY"}],"onExceed":"allow"}`)})
	if other.Signature == ec.Signature || other.Reject {
		t.Fatalf("expected a new signature for new limits and allow, got %+v", other)
	}
}

// A request within its limit gets the same X-RateLimit-* and RateLimit-* headers as a rejection, in
// v1's format, not the delegate's structured RateLimit field.
func TestEveryResponseCarriesXRateLimitHeaders(t *testing.T) {
	p := newPolicy(t, "r-headers", nil)
	rc := reqCtx(t, "sub-h", "plan-h", cond(5, "reject"))
	assertAllowed(t, send(p, rc), 1)

	action := p.OnResponseHeaders(context.Background(), &policy.ResponseHeaderContext{
		SharedContext:   rc.SharedContext,
		ResponseStatus:  200,
		ResponseHeaders: policy.NewHeaders(nil),
	}, nil)
	mods, ok := action.(policy.DownstreamResponseHeaderModifications)
	if !ok {
		t.Fatalf("response action = %#v, want header modifications", action)
	}
	h := mods.HeadersToSet
	for k, want := range map[string]string{
		"x-ratelimit-limit": "5", "x-ratelimit-remaining": "4",
		"ratelimit-limit": "5", "ratelimit-remaining": "4", "ratelimit-policy": "5;w=60",
	} {
		if h[k] != want {
			t.Fatalf("header %s = %q, want %q (%v)", k, h[k], want, h)
		}
	}
	for _, k := range []string{"x-ratelimit-reset", "ratelimit-reset"} {
		if _, err := strconv.ParseInt(h[k], 10, 64); err != nil {
			t.Fatalf("header %s = %q is not a number", k, h[k])
		}
	}
	if _, ok := h["ratelimit"]; ok || len(h) != 7 {
		t.Fatalf("headers = %v, want the seven v1 headers only", h)
	}

	// A request that wasn't counted (no subscription recorded) gets none.
	if got := p.OnResponseHeaders(context.Background(), &policy.ResponseHeaderContext{
		SharedContext: &policy.SharedContext{Metadata: map[string]interface{}{}}, ResponseStatus: 200,
		ResponseHeaders: policy.NewHeaders(nil),
	}, nil); got != nil {
		t.Fatalf("uncounted request: action = %#v, want none", got)
	}
}

// A request let through over its quota (onExceed: allow) still gets the rate-limit headers: the
// delegate keeps no results for it, so they are the ones kept when it was checked.
func TestOverQuotaAllowedRequestKeepsHeaders(t *testing.T) {
	p := newPolicy(t, "r-allow", nil)
	conds := cond(1, "allow")
	assertAllowed(t, send(p, reqCtx(t, "sub-a", "plan-a", conds)), 1)
	over := reqCtx(t, "sub-a", "plan-a", conds)
	assertAllowed(t, send(p, over), 2)

	action := p.OnResponseHeaders(context.Background(), &policy.ResponseHeaderContext{
		SharedContext: over.SharedContext, ResponseStatus: 200, ResponseHeaders: policy.NewHeaders(nil),
	}, nil)
	mods, ok := action.(policy.DownstreamResponseHeaderModifications)
	if !ok {
		t.Fatalf("response action = %#v, want header modifications", action)
	}
	if mods.HeadersToSet["x-ratelimit-limit"] != "1" || mods.HeadersToSet["x-ratelimit-remaining"] != "0" || mods.HeadersToSet["ratelimit-remaining"] != "0" {
		t.Fatalf("headers = %v, want limit 1 and remaining 0", mods.HeadersToSet)
	}
}

// The same windows listed in another order are the same limit: one signature, one order of windows
// for the delegate, so their counters carry on.
func TestWindowOrderDoesNotChangeTheLimit(t *testing.T) {
	a, err := resolveCondition(planCondition{ID: "requests", Type: conditionTypeRequestCount,
		Params: []byte(`{"limits":[{"count":10,"timeAmount":1,"timeUnit":"DAY"},{"count":1,"timeAmount":1,"timeUnit":"MINUTE"}]}`)})
	if err != nil {
		t.Fatal(err)
	}
	b, err := resolveCondition(planCondition{ID: "requests", Type: conditionTypeRequestCount,
		Params: []byte(`{"limits":[{"count":1,"timeAmount":1,"timeUnit":"MINUTE"},{"count":10,"timeAmount":1,"timeUnit":"DAY"}]}`)})
	if err != nil {
		t.Fatal(err)
	}
	if a.Signature != b.Signature || a.Windows[0].Duration != time.Minute || b.Windows[0].Duration != time.Minute {
		t.Fatalf("windows %v / %v, signatures %s / %s: want the minute first and one signature", a.Windows, b.Windows, a.Signature, b.Signature)
	}
}

// A window too long for a duration doesn't wrap around (to a negative window, skipped, or a short one):
// it is held to 1779 months, half the longest duration, so the GCRA limiter's expiry fits too.
func TestHugeWindowDoesNotWrap(t *testing.T) {
	for _, amount := range []int{1780, 3559, 7117, math.MaxInt32} {
		d := windowDuration(amount, "MONTH")
		if d != time.Duration(1779)*monthDuration {
			t.Fatalf("%d months = %v, want 1779 months", amount, d)
		}
		// The GCRA limiter keeps an entry for the window plus a burst allowance shorter than it.
		if d+d-1 <= 0 {
			t.Fatalf("%d months: window plus burst allowance wraps around", amount)
		}
	}
	if d := windowDuration(1779, "MONTH"); d != 1779*monthDuration {
		t.Fatalf("1779 months = %v", d)
	}
	if d := windowDuration(2, "MONTH"); d != 2*monthDuration {
		t.Fatalf("2 months = %v", d)
	}
}

// A GCRA limit over a window of thousands of months is still enforced: its entry expiry, the window
// plus a burst allowance, doesn't wrap around to an entry that has already expired.
func TestHugeGCRAWindowIsEnforced(t *testing.T) {
	p := newPolicy(t, "r1", map[string]interface{}{"algorithm": "gcra", "backend": "memory"})
	conds := `[{"type":"request-count","params":{"limits":[{"count":2,"timeAmount":3000,"timeUnit":"MONTH"}],"onExceed":"reject"}}]`
	for i := 1; i <= 2; i++ {
		assertAllowed(t, send(p, reqCtx(t, "sub-1", "plan-1", conds)), i)
	}
	assertThrottled(t, send(p, reqCtx(t, "sub-1", "plan-1", conds)))
}

// A response context without a shared context gets no headers, and no panic.
func TestResponseHeadersWithoutSharedContext(t *testing.T) {
	p := newPolicy(t, "r-nil", nil)
	if got := p.OnResponseHeaders(context.Background(), &policy.ResponseHeaderContext{ResponseStatus: 200}, nil); got != nil {
		t.Fatalf("action = %#v, want none", got)
	}
}
