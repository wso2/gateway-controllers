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
	"bufio"
	"context"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	policy "github.com/wso2/api-platform/sdk/core/policy/v1alpha2"
	ratelimit "github.com/wso2/gateway-controllers/policies/advanced-ratelimit"
)

// unreachableRedis is a Redis that answers only PING, so the rate-limit delegate can be created on
// it, and then goes away (down), so every limit check fails.
type unreachableRedis struct {
	ln    net.Listener
	mu    sync.Mutex
	conns []net.Conn
}

func startUnreachableRedis(t *testing.T) *unreachableRedis {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	r := &unreachableRedis{ln: ln}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			r.mu.Lock()
			r.conns = append(r.conns, c)
			r.mu.Unlock()
			go serveRESP(c)
		}
	}()
	t.Cleanup(r.down)
	return r
}

// serveRESP reads RESP commands and answers PING with PONG and anything else with an error.
func serveRESP(c net.Conn) {
	in := bufio.NewReader(c)
	for {
		line, err := in.ReadString('\n')
		if err != nil {
			return
		}
		n, _ := strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(line, "*")))
		var cmd string
		for i := 0; i < n; i++ {
			if _, err := in.ReadString('\n'); err != nil { // $<length>
				return
			}
			arg, err := in.ReadString('\n')
			if err != nil {
				return
			}
			if i == 0 {
				cmd = strings.ToUpper(strings.TrimSpace(arg))
			}
		}
		reply := "-ERR unavailable\r\n"
		if cmd == "PING" {
			reply = "+PONG\r\n"
		}
		if _, err := c.Write([]byte(reply)); err != nil {
			return
		}
	}
}

// down closes the listener and every open connection.
func (r *unreachableRedis) down() {
	_ = r.ln.Close()
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, c := range r.conns {
		_ = c.Close()
	}
	r.conns = nil
}

// TestFailClosedLimiterIsNotOverage runs the real rate-limit delegate on a Redis that goes away,
// with failureMode closed. The delegate then answers 429 as it does for a used-up quota, but the
// request must not be recorded as over the quota, and with onExceed allow it is not overage.
func TestFailClosedLimiterIsNotOverage(t *testing.T) {
	delegate, reqCtx, ec := delegateOnFailedRedis(t, "closed")
	check := func(ec enforcedCondition) (*policy.ImmediateResponse, map[string]any) {
		return checkLimit(context.Background(), reqCtx, delegate, ec, "sub-1", "requests", "")
	}

	// Reject: the limiter's own 429 is kept, with no quota status.
	resp, md := check(ec)
	if resp == nil || resp.StatusCode != 429 || len(resp.AnalyticsMetadata) != 0 || md != nil {
		t.Fatalf("reject, Redis down: got %#v, %#v; want the limiter's 429 without quota metadata", resp, md)
	}
	// Allow: the request passes and is not recorded as overage.
	allow := ec
	allow.Reject = false
	if resp, md := check(allow); resp != nil || md != nil {
		t.Fatalf("allow, Redis down: got %#v, %#v; want nil, nil", resp, md)
	}
}

// TestFailOpenLimiterRecordsNoStatus runs the real rate-limit delegate on a Redis that goes away,
// with failureMode open. The delegate skips the quota and lets the request through; the request
// must pass without being recorded as within (or over) the quota, since nothing was checked.
func TestFailOpenLimiterRecordsNoStatus(t *testing.T) {
	delegate, reqCtx, ec := delegateOnFailedRedis(t, "open")
	for _, reject := range []bool{true, false} {
		c := ec
		c.Reject = reject
		if resp, md := checkLimit(context.Background(), reqCtx, delegate, c, "sub-1", "requests", ""); resp != nil || md != nil {
			t.Fatalf("reject=%v, Redis down, fail-open: got %#v, %#v; want nil, nil", reject, resp, md)
		}
	}
}

// delegateOnFailedRedis builds the real rate-limit delegate on a Redis that then goes away, with the
// given failureMode, and a request carrying a subscription.
func delegateOnFailedRedis(t *testing.T, failureMode string) (policy.Policy, *policy.RequestHeaderContext, enforcedCondition) {
	t.Helper()
	redis := startUnreachableRedis(t)
	host, portText, err := net.SplitHostPort(redis.ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		t.Fatal(err)
	}
	system := map[string]interface{}{
		"backend": "redis",
		"redis": map[string]interface{}{
			"host": host, "port": float64(port), "failureMode": failureMode,
			"connectionTimeout": "200ms", "readTimeout": "200ms", "writeTimeout": "200ms",
		},
	}
	ec := enforcedCondition{ID: "c1", Windows: []window{{Count: 1, Duration: time.Minute}}, Reject: true, Signature: t.Name()}
	delegate, err := ratelimit.GetPolicy(policy.PolicyMetadata{RouteName: t.Name(), APIName: t.Name(), AttachedTo: policy.LevelAPI},
		delegateParams(ec, nil, system))
	if err != nil {
		t.Fatalf("delegate: %v", err)
	}
	redis.down()

	reqCtx := &policy.RequestHeaderContext{
		SharedContext: &policy.SharedContext{APIId: "api-1", APIName: t.Name(),
			Metadata: map[string]interface{}{metadataKeySubscriptionID: "sub-1"}},
		Headers: policy.NewHeaders(nil),
		Method:  "GET",
	}
	return delegate, reqCtx, ec
}

// TestDelegateCacheKeyNamesTheCondition: two conditions of one type with the same limits are kept
// apart, because each delegate's quota and counter keys are named after its condition.
func TestDelegateCacheKeyNamesTheCondition(t *testing.T) {
	a := enforcedCondition{ID: "requests", Type: "request-count", Signature: "same"}
	b := a
	b.ID = "requests-2"
	if delegateCacheKey("plan-1", a, "") == delegateCacheKey("plan-1", b, "") {
		t.Fatalf("conditions %q and %q share a delegate cache key", a.ID, b.ID)
	}
}

// redisAt returns system params for a Redis at a port nothing listens on, so building a limiter
// fails to reach it.
func redisAt(t *testing.T, failureMode string) map[string]interface{} {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	host, portText, _ := net.SplitHostPort(ln.Addr().String())
	_ = ln.Close()
	port, _ := strconv.Atoi(portText)
	return map[string]interface{}{
		"backend": "redis",
		"redis": map[string]interface{}{
			"host": host, "port": float64(port), "failureMode": failureMode,
			"connectionTimeout": "200ms", "readTimeout": "200ms", "writeTimeout": "200ms",
		},
	}
}

// TestLimiterBuildFailureFollowsFailureMode: when the limiter can't be built because Redis is
// unreachable, failureMode closed rejects a request whose condition rejects, without a quota status,
// and lets it through with onExceed allow. failureMode open lets it through either way.
func TestLimiterBuildFailureFollowsFailureMode(t *testing.T) {
	closed := newPolicy(t, "build-closed", redisAt(t, "closed"))
	resp := assertThrottled(t, send(closed, reqCtx(t, "sub-1", "plan-1", cond(5, "reject"))))
	if got := string(resp.Body); got != `{"error":"rate_limit_unavailable","message":"Subscription limit could not be checked"}` {
		t.Fatalf("body = %s", got)
	}
	if len(resp.AnalyticsMetadata) != 0 || resp.Headers["X-RateLimit-Limit"] != "" {
		t.Fatalf("a limiter that couldn't be built must not report a quota: %#v", resp)
	}
	assertAllowed(t, send(closed, reqCtx(t, "sub-1", "plan-2", cond(5, "allow"))), 1)

	open := newPolicy(t, "build-open", redisAt(t, "open"))
	assertAllowed(t, send(open, reqCtx(t, "sub-1", "plan-1", cond(5, "reject"))), 1)
}

func TestFailsClosed(t *testing.T) {
	for _, tc := range []struct {
		params map[string]interface{}
		want   bool
	}{
		{nil, false},
		{map[string]interface{}{"backend": "memory", "redis": map[string]interface{}{"failureMode": "closed"}}, false},
		{map[string]interface{}{"backend": "redis", "redis": map[string]interface{}{"failureMode": "open"}}, false},
		{map[string]interface{}{"backend": "redis"}, false},
		{map[string]interface{}{"backend": "redis", "redis": map[string]interface{}{"failureMode": "closed"}}, true},
		{map[string]interface{}{"backend": "redis-local-async", "redis": map[string]interface{}{"failureMode": "closed"}}, true},
		{map[string]interface{}{"backend": "redis-local-async", "redis": map[string]interface{}{"failureMode": "open"}}, false},
	} {
		if got := failsClosed(tc.params); got != tc.want {
			t.Errorf("failsClosed(%v) = %v, want %v", tc.params, got, tc.want)
		}
	}
}
