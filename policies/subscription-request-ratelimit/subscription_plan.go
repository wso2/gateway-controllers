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
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"math"
	"net/http"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	policy "github.com/wso2/api-platform/sdk/core/policy/v1alpha2"
)

// This file is copied into each subscription limit policy (subscription-request-ratelimit,
// subscription-tool-ratelimit, subscription-token-ratelimit); every copy is identical apart from
// the package clause. Fix a bug in all of them.

// Metadata subscription-validation v2 writes on a validated request.
const (
	metadataKeySubscriptionID = "x-wso2-subscription-id"
	metadataKeyPlanID         = "x-wso2-subscription-plan-id"
	metadataKeyPlanName       = "x-wso2-subscription-plan-name"
	metadataKeyPlanConditions = "x-wso2-subscription-plan-conditions"
)

// Plan condition types.
const (
	conditionTypeRequestCount  = "request-count"
	conditionTypeToolCallCount = "tool-call-count"
	conditionTypeTokenCount    = "token-count"
)

const (
	onExceedReject = "reject"
	onExceedAllow  = "allow"

	// A month window is 30 days, as subscription-validation v1 counted it.
	monthDuration = 30 * 24 * time.Hour
)

// systemParamKeys are the advanced-ratelimit system parameters passed to every delegate.
var systemParamKeys = []string{"algorithm", "backend", "redis", "memory", "local"}

// planCondition is one condition of the subscription's plan, as recorded in the metadata.
type planCondition struct {
	ID     string          `json:"id"`
	Type   string          `json:"type"`
	Params json.RawMessage `json:"params,omitempty"`
}

// subscriptionPlan is the subscription and plan subscription-validation v2 recorded.
type subscriptionPlan struct {
	SubscriptionID string
	PlanID         string
	Conditions     []planCondition
}

// readSubscriptionPlan reads the subscription recorded by subscription-validation v2. False when
// no subscription was recorded, meaning v2 did not run before this policy.
func readSubscriptionPlan(shared *policy.SharedContext) (subscriptionPlan, bool) {
	if shared == nil || shared.Metadata == nil {
		return subscriptionPlan{}, false
	}
	subID, _ := shared.Metadata[metadataKeySubscriptionID].(string)
	if subID == "" {
		return subscriptionPlan{}, false
	}
	plan := subscriptionPlan{SubscriptionID: subID}
	plan.PlanID, _ = shared.Metadata[metadataKeyPlanID].(string)
	if raw, _ := shared.Metadata[metadataKeyPlanConditions].(string); raw != "" {
		if err := json.Unmarshal([]byte(raw), &plan.Conditions); err != nil {
			slog.Warn("subscription limit: plan conditions in metadata are not valid JSON; not limiting",
				"error", err)
			plan.Conditions = nil
		}
	}
	return plan, true
}

// condition returns the plan's first condition of the given type.
func (s subscriptionPlan) condition(conditionType string) (planCondition, bool) {
	for _, c := range s.Conditions {
		if c.Type == conditionType {
			return c, true
		}
	}
	return planCondition{}, false
}

// limitWindow is one window of a limit condition as the plan states it.
type limitWindow struct {
	Count      int64  `json:"count"`
	TimeAmount int    `json:"timeAmount"`
	TimeUnit   string `json:"timeUnit"`
}

// conditionParams are the params of a limit condition.
type conditionParams struct {
	Limits    []limitWindow `json:"limits"`
	OnExceed  string        `json:"onExceed"`
	TokenType string        `json:"tokenType"`
}

// window is a limit with its resolved duration.
type window struct {
	Count    int64
	Duration time.Duration
}

// enforcedCondition is a limit condition ready to enforce.
type enforcedCondition struct {
	ID        string
	Type      string
	Windows   []window
	Reject    bool
	TokenType string
	// Signature identifies the limits (and token type); it changes when the plan's limits do.
	Signature string
}

// resolveCondition parses a limit condition. Invalid windows are skipped; an error means
// nothing is left to enforce.
func resolveCondition(c planCondition) (enforcedCondition, error) {
	var params conditionParams
	if len(c.Params) > 0 {
		if err := json.Unmarshal(c.Params, &params); err != nil {
			return enforcedCondition{}, fmt.Errorf("invalid params of condition %q: %w", c.ID, err)
		}
	}

	ec := enforcedCondition{ID: c.ID, Type: c.Type, Reject: true}
	if ec.ID == "" {
		ec.ID = c.Type
	}
	switch strings.ToLower(strings.TrimSpace(params.OnExceed)) {
	case "", onExceedReject:
	case onExceedAllow:
		ec.Reject = false
	default:
		slog.Warn("subscription limit: unknown onExceed; rejecting", "condition", ec.ID, "onExceed", params.OnExceed)
	}
	if c.Type == conditionTypeTokenCount {
		ec.TokenType = strings.ToLower(strings.TrimSpace(params.TokenType))
		if ec.TokenType == "" {
			ec.TokenType = "total"
		}
	}

	for _, l := range params.Limits {
		d := windowDuration(l.TimeAmount, l.TimeUnit)
		if l.Count <= 0 || d <= 0 {
			slog.Warn("subscription limit: skipping invalid window",
				"condition", ec.ID, "count", l.Count, "timeAmount", l.TimeAmount, "timeUnit", l.TimeUnit)
			continue
		}
		ec.Windows = append(ec.Windows, window{Count: l.Count, Duration: d})
	}
	if len(ec.Windows) == 0 {
		return enforcedCondition{}, fmt.Errorf("condition %q has no valid limit", ec.ID)
	}
	// One order for the windows, shortest first, for the signature and the delegate alike: the
	// delegate tracks windows by position, so the same windows listed in another order keep their
	// counters.
	sort.SliceStable(ec.Windows, func(i, j int) bool {
		if ec.Windows[i].Duration != ec.Windows[j].Duration {
			return ec.Windows[i].Duration < ec.Windows[j].Duration
		}
		return ec.Windows[i].Count < ec.Windows[j].Count
	})
	var sig strings.Builder
	sig.WriteString(ec.Type + "|" + ec.TokenType)
	for _, w := range ec.Windows {
		fmt.Fprintf(&sig, "|%d/%s", w.Count, w.Duration)
	}
	sum := sha256.Sum256([]byte(sig.String()))
	ec.Signature = hex.EncodeToString(sum[:])[:16]
	return ec, nil
}

// windowDuration converts a plan window to a duration. A missing or zero amount is 1.
func windowDuration(amount int, unit string) time.Duration {
	if amount <= 0 {
		amount = 1
	}
	var base time.Duration
	switch strings.ToUpper(strings.TrimSpace(unit)) {
	case "MINUTE":
		base = time.Minute
	case "HOUR":
		base = time.Hour
	case "DAY":
		base = 24 * time.Hour
	case "MONTH":
		base = monthDuration
	default:
		return 0
	}
	// A window is held to half of the longest duration (1779 months, about 146 years), which is as
	// good as never resetting. A longer one would wrap around, and so would the GCRA limiter's entry
	// expiry, the window plus a burst allowance shorter than the window, which made every request
	// find its entry expired.
	if limit := int64(math.MaxInt64/2) / int64(base); int64(amount) > limit {
		return time.Duration(limit) * base
	}
	return time.Duration(amount) * base
}

// pickSystemParams keeps the advanced-ratelimit system parameters from the policy params.
func pickSystemParams(params map[string]interface{}) map[string]interface{} {
	out := make(map[string]interface{})
	for _, k := range systemParamKeys {
		if v, ok := params[k]; ok {
			out[k] = v
		}
	}
	return out
}

// delegateParams builds the advanced-ratelimit params for a condition: one quota whose windows are
// the condition's, counted per subscription. costExtraction is optional.
func delegateParams(ec enforcedCondition, costExtraction map[string]interface{}, systemParams map[string]interface{}) map[string]interface{} {
	limits := make([]interface{}, 0, len(ec.Windows))
	for _, w := range ec.Windows {
		limits = append(limits, map[string]interface{}{
			"limit":    float64(w.Count),
			"duration": w.Duration.String(),
		})
	}
	quota := map[string]interface{}{
		"name":   ec.ID,
		"limits": limits,
		// apiname shares the in-memory counter across the API's routes; the constant keeps the
		// condition's keys apart from other limits in a shared Redis.
		"keyExtraction": []interface{}{
			map[string]interface{}{"type": "apiname"},
			map[string]interface{}{"type": "constant", "key": "subscription:" + ec.ID + ":" + ec.Signature},
			map[string]interface{}{"type": "metadata", "key": metadataKeySubscriptionID},
		},
	}
	if costExtraction != nil {
		quota["costExtraction"] = costExtraction
	}
	out := map[string]interface{}{"quotas": []interface{}{quota}}
	for k, v := range systemParams {
		out[k] = v
	}
	return out
}

// delegateCacheKey identifies a delegate: a plan's condition with given limits. The condition ID is
// part of it because the delegate's quota and counter keys are named after it.
func delegateCacheKey(planID string, ec enforcedCondition, extra string) string {
	key := ec.Type + "|" + planID + "|" + ec.ID + "|" + ec.Signature
	if extra != "" {
		key += "|" + extra
	}
	return key
}

// delegateSlot names a plan's condition without its limits. All delegates of a slot share one
// route name, so when the plan's limits change advanced-ratelimit closes the old limiters.
func delegateSlot(planID string, ec enforcedCondition, extra string) string {
	slot := ec.Type + "|" + planID + "|" + ec.ID
	if extra != "" {
		slot += "|" + extra
	}
	return slot
}

// delegateMetadata gives each slot its own route name, so advanced-ratelimit does not treat
// another plan's limiter on the same route as stale and close it.
func delegateMetadata(m policy.PolicyMetadata, slot string) policy.PolicyMetadata {
	m.RouteName = m.RouteName + "#subscription:" + slot
	return m
}

// delegateCache holds one advanced-ratelimit delegate per cache key, and only the newest one of
// each slot: a plan whose limits changed drops the delegate of its old limits.
type delegateCache struct {
	delegates sync.Map          // cache key -> policy.Policy
	mu        sync.Mutex        // serializes building, so each key is built once
	current   map[string]string // slot -> cache key of its newest delegate; guarded by mu
}

// get returns the cached delegate for key, building it once. Building one for a slot that had
// another key drops that key's delegate. A request that chose the dropped delegate no longer finds it
// in its response phase, so its tokens are not counted. When the plan's limits changed, they would
// have gone to the old limits' counters, which nothing reads any more. When only the provider
// template changed, the tokens of the responses in flight at that moment go uncounted.
func (c *delegateCache) get(slot, key string, build func() (policy.Policy, error)) (policy.Policy, error) {
	if d, ok := c.delegates.Load(key); ok {
		return d.(policy.Policy), nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if d, ok := c.delegates.Load(key); ok {
		return d.(policy.Policy), nil
	}
	d, err := build()
	if err != nil {
		return nil, err
	}
	if d == nil {
		return nil, errors.New("delegate is nil")
	}
	c.delegates.Store(key, d)
	if c.current == nil {
		c.current = map[string]string{}
	}
	if prev, ok := c.current[slot]; ok && prev != key {
		c.delegates.Delete(prev)
	}
	c.current[slot] = key
	return d, nil
}

// load returns a delegate built earlier.
func (c *delegateCache) load(key string) (policy.Policy, bool) {
	d, ok := c.delegates.Load(key)
	if !ok {
		return nil, false
	}
	return d.(policy.Policy), true
}

type requestHeaderPolicer interface {
	OnRequestHeaders(context.Context, *policy.RequestHeaderContext, map[string]interface{}) policy.RequestHeaderAction
}

// checkLimit runs the delegate's header-phase check. It returns the 429 to send, or nil to let
// the request through; with onExceed allow an exceeded limit is logged and let through.
func checkLimit(ctx context.Context, reqCtx *policy.RequestHeaderContext, delegate policy.Policy,
	ec enforcedCondition, subscriptionID, unit, faultMessage string) (*policy.ImmediateResponse, map[string]any) {
	rl, ok := delegate.(requestHeaderPolicer)
	if !ok {
		return nil, nil
	}
	action, checked := checkQuota(ctx, reqCtx, rl, ec.ID)
	immediate, blocked := action.(policy.ImmediateResponse)
	if !blocked {
		// With failureMode open, a limiter that couldn't reach its store skips the quota and lets the
		// request through: its status is unknown, so none is recorded.
		if !checked {
			slog.Warn("subscription limit could not be checked; letting the request through",
				"condition", ec.ID, "subscriptionId", subscriptionID)
			return nil, nil
		}
		return nil, quotaMetadata(ec.ID, quotaWithin, "", "")
	}
	// Only a quota rejection means the quota is used up. The limiter failing (its store unreachable,
	// fail-closed) leaves the quota status unknown, so no analytics status is recorded. The limiter's
	// own response is kept when the condition rejects; with allow, the request passes.
	if !quotaRejection(immediate) {
		slog.Warn("subscription limit could not be checked", "condition", ec.ID,
			"subscriptionId", subscriptionID, "status", immediate.StatusCode)
		if !ec.Reject {
			return nil, nil
		}
		return &immediate, nil
	}
	limit := exceededLimit(immediate.Headers, unit)
	if !ec.Reject {
		slog.Warn("subscription limit exceeded; onExceed is allow, letting it through",
			"condition", ec.ID, "subscriptionId", subscriptionID, "apiId", reqCtx.APIId)
		if reqCtx.SharedContext != nil {
			if reqCtx.SharedContext.Metadata == nil {
				reqCtx.SharedContext.Metadata = map[string]interface{}{}
			}
			reqCtx.SharedContext.Metadata[overQuotaHeadersKey(ec.ID)] = maps.Clone(immediate.Headers)
		}
		return nil, quotaMetadata(ec.ID, quotaOver, quotaAllowed, limit)
	}
	slog.Debug("subscription limit exceeded", "condition", ec.ID, "subscriptionId", subscriptionID)
	resp := throttledResponse(immediate, unit, faultMessage, planName(reqCtx.SharedContext), ec.ID)
	metadata := quotaMetadata(ec.ID, quotaOver, quotaRejected, limit)
	resp.AnalyticsMetadata = metadata
	return &resp, metadata
}

// rateLimitResultKey is the request metadata key, before its per-instance suffix, under which
// advanced-ratelimit lists the quotas it checked in the header phase (a []quotaResult, each with a
// QuotaName). A quota it skipped because its store failed open is not listed.
const rateLimitResultKey = "ratelimit:result"

// checkQuota runs the delegate's header-phase check and reports whether it checked the quota
// named quotaName. The delegate writes its metadata to a copy, which is then merged back, so the
// keys it set in this call can be told apart from those already there.
func checkQuota(ctx context.Context, reqCtx *policy.RequestHeaderContext, rl requestHeaderPolicer,
	quotaName string) (policy.RequestHeaderAction, bool) {
	if reqCtx.SharedContext == nil {
		return rl.OnRequestHeaders(ctx, reqCtx, nil), true
	}
	shared := reqCtx.SharedContext
	before := shared.Metadata
	sc := *shared
	sc.Metadata = maps.Clone(before)
	if sc.Metadata == nil {
		sc.Metadata = map[string]interface{}{}
	}
	scoped := *reqCtx
	scoped.SharedContext = &sc
	action := rl.OnRequestHeaders(ctx, &scoped, nil)

	checked := false
	for k, v := range sc.Metadata {
		if _, existed := before[k]; !existed && strings.HasPrefix(k, rateLimitResultKey) && listsQuota(v, quotaName) {
			checked = true
		}
	}
	if shared.Metadata == nil {
		shared.Metadata = map[string]interface{}{}
	}
	maps.Copy(shared.Metadata, sc.Metadata)
	return action, checked
}

// listsQuota reports whether results, a slice of structs with a QuotaName field, names quotaName.
func listsQuota(results any, quotaName string) bool {
	v := reflect.ValueOf(results)
	if v.Kind() != reflect.Slice {
		return false
	}
	for i := 0; i < v.Len(); i++ {
		item := reflect.Indirect(v.Index(i))
		if item.Kind() != reflect.Struct {
			continue
		}
		if name := item.FieldByName("QuotaName"); name.IsValid() && name.Kind() == reflect.String && name.String() == quotaName {
			return true
		}
	}
	return false
}

// quotaRejection reports whether the delegate's response rejects a request that went over the
// quota, rather than the limiter failing. Both are 429s: a fail-closed limiter error carries no
// limit headers, because no quota result was read; a quota rejection carries the limit of its
// one quota (the delegate always sends the X-RateLimit and RateLimit headers).
func quotaRejection(r policy.ImmediateResponse) bool {
	if r.StatusCode != http.StatusTooManyRequests {
		return false
	}
	_, hasLimit := headerInt(r.Headers, "x-ratelimit-limit")
	return hasLimit || r.Headers["ratelimit-policy"] != ""
}

// Analytics metadata on every counted request, so overage can be charged apart from the quota:
// per condition (a request can be counted by several of these policies), whether it was within the
// quota or over it, whether it was let through or rejected, and the limit it went over.
const (
	quotaStatusKeyPrefix = "x-wso2-subscription-quota-status-"
	quotaActionKeyPrefix = "x-wso2-subscription-quota-action-"
	quotaLimitKeyPrefix  = "x-wso2-subscription-quota-limit-"

	quotaWithin   = "within"
	quotaOver     = "over"
	quotaAllowed  = "allowed"
	quotaRejected = "rejected"
)

// quotaMetadata is the analytics metadata for one counted request: its quota status for the
// condition, and when over, what happened to it and the limit it went over (when known).
func quotaMetadata(conditionID, status, action, limit string) map[string]any {
	metadata := map[string]any{quotaStatusKeyPrefix + conditionID: status}
	if action != "" {
		metadata[quotaActionKeyPrefix+conditionID] = action
	}
	if limit != "" {
		metadata[quotaLimitKeyPrefix+conditionID] = limit
	}
	return metadata
}

// exceededLimit describes the window the delegate refused, e.g. "5 requests per 1 minute", from
// its RateLimit headers; empty when they don't say.
func exceededLimit(h map[string]string, unit string) string {
	limit, hasLimit := headerInt(h, "x-ratelimit-limit")
	var windowSeconds int64
	if m := windowParamPattern.FindStringSubmatch(h["ratelimit-policy"]); m != nil {
		windowSeconds, _ = strconv.ParseInt(m[1], 10, 64)
	}
	if !hasLimit || windowSeconds <= 0 {
		return ""
	}
	return fmt.Sprintf("%d %s per %s", limit, unit, describeWindow(time.Duration(windowSeconds)*time.Second))
}

var windowParamPattern = regexp.MustCompile(`;w=(\d+)`)

// planName is the name of the subscription's plan, as subscription-validation v2 recorded it; empty
// when it recorded none.
func planName(shared *policy.SharedContext) string {
	if shared == nil || shared.Metadata == nil {
		return ""
	}
	name, _ := shared.Metadata[metadataKeyPlanName].(string)
	return strings.TrimSpace(name)
}

// throttledResponse renders the delegate's rejection with the fault code and the X-RateLimit-*,
// RateLimit-* and Retry-After headers subscription-validation v1 used. The body says which plan's
// limit was used up, and which condition: "error" and "message" as v1 had them, plus "plan" and
// "condition".
func throttledResponse(delegated policy.ImmediateResponse, unit, faultMessage, plan, conditionID string) policy.ImmediateResponse {
	h := delegated.Headers
	limit, hasLimit := headerInt(h, "x-ratelimit-limit")
	remaining, _ := headerInt(h, "x-ratelimit-remaining")
	resetUnix, hasReset := headerInt(h, "x-ratelimit-reset")
	var windowSeconds int64
	if m := windowParamPattern.FindStringSubmatch(h["ratelimit-policy"]); m != nil {
		windowSeconds, _ = strconv.ParseInt(m[1], 10, 64)
	}

	message := "Subscription plan limit exceeded"
	if plan != "" {
		message = fmt.Sprintf("Subscription plan %q limit exceeded", plan)
	}
	if described := exceededLimit(h, unit); described != "" {
		message += ": " + described
	}
	payload := map[string]string{
		"error":   "rate_limit_exceeded",
		"message": message,
	}
	if plan != "" {
		payload["plan"] = plan
	}
	if conditionID != "" {
		payload["condition"] = conditionID
	}
	body, err := json.Marshal(payload)
	if err != nil {
		body = []byte(`{"error":"rate_limit_exceeded","message":"subscription quota exceeded"}`)
	}

	headers := map[string]string{"Content-Type": "application/json"}
	if hasLimit {
		if remaining < 0 {
			remaining = 0
		}
		headers["X-RateLimit-Limit"] = strconv.FormatInt(limit, 10)
		headers["X-RateLimit-Remaining"] = strconv.FormatInt(remaining, 10)
		headers["RateLimit-Limit"] = strconv.FormatInt(limit, 10)
		headers["RateLimit-Remaining"] = strconv.FormatInt(remaining, 10)
		if windowSeconds > 0 {
			headers["RateLimit-Policy"] = fmt.Sprintf("%d;w=%d", limit, windowSeconds)
		}
	}
	var resetSeconds int64
	if hasReset {
		resetSeconds = resetUnix - time.Now().Unix()
		if resetSeconds < 0 {
			resetSeconds = 0
		}
		headers["X-RateLimit-Reset"] = strconv.FormatInt(resetUnix, 10)
		headers["X-RateLimit-Full-Quota-Reset"] = strconv.FormatInt(resetUnix, 10)
		headers["RateLimit-Reset"] = strconv.FormatInt(resetSeconds, 10)
		headers["RateLimit-Full-Quota-Reset"] = strconv.FormatInt(resetSeconds, 10)
	}
	retryAfter, hasRetry := headerInt(h, "retry-after")
	if !hasRetry {
		retryAfter = resetSeconds
	}
	if retryAfter < 1 {
		retryAfter = 1
	}
	headers["Retry-After"] = strconv.FormatInt(retryAfter, 10)

	return policy.ImmediateResponse{
		StatusCode: 429,
		Headers:    headers,
		Body:       body,
		IsFault:    true,
		Fault: &policy.FaultDetails{
			Code:      policy.FaultCodeThrottledSubscription,
			Type:      policy.FaultTypeThrottling,
			Direction: policy.DirectionRequest,
			Message:   faultMessage,
		},
	}
}

// v1RateLimitHeaders turns the delegate's rate-limit headers into the ones subscription-validation
// v1 used on a rejection, so every response gets the same headers: X-RateLimit-Limit, -Remaining and
// -Reset (Unix time), and RateLimit-Limit, -Remaining, -Reset (seconds) and -Policy (<limit>;w=<window
// seconds>). The delegate's own RateLimit and RateLimit-Policy structured fields, in a later draft's
// format, are replaced by these. Other headers are dropped.
func v1RateLimitHeaders(headers map[string]string) map[string]string {
	in := map[string]string{}
	for name, value := range headers {
		in[strings.ToLower(name)] = value
	}
	out := map[string]string{}
	limit, hasLimit := headerInt(in, "x-ratelimit-limit")
	remaining, hasRemaining := headerInt(in, "x-ratelimit-remaining")
	resetUnix, hasReset := headerInt(in, "x-ratelimit-reset")
	if hasLimit {
		out["x-ratelimit-limit"] = strconv.FormatInt(limit, 10)
		out["ratelimit-limit"] = strconv.FormatInt(limit, 10)
		if m := windowParamPattern.FindStringSubmatch(in["ratelimit-policy"]); m != nil {
			out["ratelimit-policy"] = fmt.Sprintf("%d;w=%s", limit, m[1])
		}
	}
	if hasRemaining {
		if remaining < 0 {
			remaining = 0
		}
		out["x-ratelimit-remaining"] = strconv.FormatInt(remaining, 10)
		out["ratelimit-remaining"] = strconv.FormatInt(remaining, 10)
	}
	if hasReset {
		seconds := resetUnix - time.Now().Unix()
		if seconds < 0 {
			seconds = 0
		}
		out["x-ratelimit-reset"] = strconv.FormatInt(resetUnix, 10)
		out["ratelimit-reset"] = strconv.FormatInt(seconds, 10)
	}
	return out
}

// withEveryResponseHeaders applies v1RateLimitHeaders to the delegate's response header action; its
// other effects are kept as they are.
func withEveryResponseHeaders(action policy.ResponseHeaderAction) policy.ResponseHeaderAction {
	mods, ok := action.(policy.DownstreamResponseHeaderModifications)
	if !ok {
		return action
	}
	mods.HeadersToSet = v1RateLimitHeaders(mods.HeadersToSet)
	mods.HeadersToAppend = nil
	return mods
}

// withEveryResponseBodyHeaders does the same for a buffered response, whose delegate sets the
// headers with the body; the body and its other effects are kept as they are.
func withEveryResponseBodyHeaders(action policy.ResponseAction) policy.ResponseAction {
	mods, ok := action.(policy.DownstreamResponseModifications)
	if !ok {
		return action
	}
	mods.HeadersToSet = v1RateLimitHeaders(mods.HeadersToSet)
	mods.HeadersToAppend = nil
	return mods
}

// overQuotaHeadersKey is the request metadata key under which a request let through over its
// quota (onExceed: allow) keeps the delegate's rate-limit headers for its response: the delegate
// records no results for such a request, so its response hook has none to report.
func overQuotaHeadersKey(conditionID string) string {
	return "subscription-limit:over-quota-headers:" + conditionID
}

// overQuotaResponseHeaders is the response header action for a request let through over its quota,
// or nil when the request wasn't.
func overQuotaResponseHeaders(shared *policy.SharedContext, conditionID string) policy.ResponseHeaderAction {
	if shared == nil || shared.Metadata == nil || conditionID == "" {
		return nil
	}
	headers, _ := shared.Metadata[overQuotaHeadersKey(conditionID)].(map[string]string)
	if len(headers) == 0 {
		return nil
	}
	return policy.DownstreamResponseHeaderModifications{HeadersToSet: v1RateLimitHeaders(headers)}
}

// headerInt reads an integer header the delegate set; its keys are lower case.
func headerInt(h map[string]string, key string) (int64, bool) {
	v, ok := h[key]
	if !ok {
		return 0, false
	}
	n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
	if err != nil {
		return 0, false
	}
	return n, true
}

// describeWindow renders a window as "1 minute", "6 hours", "1 month" and so on.
func describeWindow(d time.Duration) string {
	plural := func(n int64, unit string) string {
		if n == 1 {
			return "1 " + unit
		}
		return fmt.Sprintf("%d %ss", n, unit)
	}
	switch {
	case d >= monthDuration && d%monthDuration == 0:
		return plural(int64(d/monthDuration), "month")
	case d >= 24*time.Hour && d%(24*time.Hour) == 0:
		return plural(int64(d/(24*time.Hour)), "day")
	case d >= time.Hour && d%time.Hour == 0:
		return plural(int64(d/time.Hour), "hour")
	case d >= time.Minute && d%time.Minute == 0:
		return plural(int64(d/time.Minute), "minute")
	default:
		return d.String()
	}
}

// failsClosed reports whether a limiter that can't be built must reject the request: its store is
// Redis (backend redis or redis-local-async, which both connect to Redis when the limiter is built)
// and redis.failureMode is closed, as advanced-ratelimit treats Redis being unavailable.
func failsClosed(systemParams map[string]interface{}) bool {
	if backend, _ := systemParams["backend"].(string); backend != "redis" && backend != "redis-local-async" {
		return false
	}
	redis, _ := systemParams["redis"].(map[string]interface{})
	mode, _ := redis["failureMode"].(string)
	return mode == "closed"
}

// unavailableResponse is the rejection when the limiter can't be built and failureMode is closed.
// It answers as advanced-ratelimit does when Redis fails in closed mode: 429, without rate-limit
// headers, as the quota's status is unknown.
func unavailableResponse() policy.ImmediateResponse {
	return policy.ImmediateResponse{
		StatusCode: http.StatusTooManyRequests,
		Headers:    map[string]string{"Content-Type": "application/json"},
		Body:       []byte(`{"error":"rate_limit_unavailable","message":"Subscription limit could not be checked"}`),
		IsFault:    true,
		Fault: &policy.FaultDetails{
			Code:      policy.FaultCodeThrottledSubscription,
			Type:      policy.FaultTypeThrottling,
			Direction: policy.DirectionRequest,
			Message:   "Subscription limit could not be checked",
		},
	}
}
