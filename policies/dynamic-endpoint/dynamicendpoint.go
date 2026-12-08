// Package dynamicendpoint routes requests to an upstream chosen at runtime: one of the API's own
// upstream definitions, a fixed gateway-wide Backend, or the gateway-wide Backend a CEL
// expression names from the request context.
package dynamicendpoint

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"regexp"
	"strings"

	policy "github.com/wso2/api-platform/sdk/core/policy/v1alpha2"
)

const (
	onNoMatchReject   = "reject"
	onNoMatchFallback = "fallback"

	// rejectionMessage is the one response for every request the policy cannot route — no value,
	// a malformed value, an unknown Backend, one outside the allowlist, or a templated Backend
	// without a valid key or whose key expands to a host the network access control refuses — so
	// the response never says why, and a caller can't tell a Backend that doesn't exist from one
	// the API may not reach.
	rejectionMessage = "The request could not be processed."
)

// lookupBackend resolves a gateway-wide Backend. A variable so tests can substitute it.
var lookupBackend = policy.LookupBackend

// DynamicEndpointPolicy routes requests to a dynamically chosen upstream.
type DynamicEndpointPolicy struct {
	targetUpstream string
	expression     *backendExpression
	// allowed is availableBackends: the Backends backendExpression may choose, by exact name or
	// by name pattern. It is set exactly when backendExpression is.
	allowed allowlist
	// fallbackOnNoMatch routes a request whose expression names no allowed Backend to
	// targetUpstream, else the route's own upstream, instead of rejecting it.
	fallbackOnNoMatch bool
	routeName         string
	// keyExpression computes the value that fills a templated Backend's placeholder.
	keyExpression *backendExpression
}

// GetPolicy is the v1alpha2 factory entry point (loaded by v1alpha2 kernels). It repeats the
// definition's parameter rules and compiles backendExpression, so a configuration that bypassed
// schema validation, or an expression that does not compile, fails here rather than at request
// time.
func GetPolicy(
	metadata policy.PolicyMetadata,
	params map[string]interface{},
) (policy.Policy, error) {
	p := &DynamicEndpointPolicy{routeName: metadata.RouteName}

	// targetUpstream is taken as written, as in v1.0: names match exactly, and a present but
	// empty value leaves the route's own upstream in place.
	rawTarget, hasTarget := params["targetUpstream"]
	if rawTarget != nil {
		target, ok := rawTarget.(string)
		if !ok {
			return nil, fmt.Errorf("dynamic-endpoint: targetUpstream must be a string")
		}
		p.targetUpstream = target
	}
	var err error
	expression, err := optionalString(params, "backendExpression")
	if err != nil {
		return nil, err
	}
	onNoMatch, err := optionalString(params, "onNoMatch")
	if err != nil {
		return nil, err
	}
	keyExpression, err := optionalString(params, "backendKeyExpression")
	if err != nil {
		return nil, err
	}
	_, hasAvailable := params["availableBackends"]
	if hasAvailable {
		if p.allowed, err = parseAvailableBackends(params["availableBackends"]); err != nil {
			return nil, err
		}
	}

	switch {
	case !hasTarget && expression == "":
		return nil, fmt.Errorf("dynamic-endpoint: set targetUpstream, backendExpression or both")
	case expression != "" && !hasAvailable:
		return nil, fmt.Errorf("dynamic-endpoint: backendExpression requires availableBackends, the Backends it can choose: names, or name patterns such as orders-*")
	case expression == "" && hasAvailable:
		return nil, fmt.Errorf("dynamic-endpoint: availableBackends is only valid with backendExpression")
	case expression == "" && onNoMatch != "":
		return nil, fmt.Errorf("dynamic-endpoint: onNoMatch is only valid with backendExpression")
	case keyExpression != "" && expression == "" && p.targetUpstream == "":
		return nil, fmt.Errorf("dynamic-endpoint: backendKeyExpression needs a targetUpstream or a backendExpression that names a templated Backend")
	}
	if keyExpression != "" {
		if p.keyExpression, err = compileExpression("backendKeyExpression", keyExpression); err != nil {
			return nil, err
		}
	}
	if expression != "" {
		if p.expression, err = compileBackendExpression(expression); err != nil {
			return nil, err
		}
	}
	switch onNoMatch {
	case "", onNoMatchReject:
	case onNoMatchFallback:
		p.fallbackOnNoMatch = true
	default:
		return nil, fmt.Errorf("dynamic-endpoint: onNoMatch must be reject or fallback, got %q", onNoMatch)
	}

	slog.Debug("[Dynamic Endpoint]: policy created",
		"targetUpstream", p.targetUpstream, "backendExpression", expression, "backendKeyExpression", keyExpression)
	return p, nil
}

// Mode processes request headers only.
func (p *DynamicEndpointPolicy) Mode() policy.ProcessingMode {
	return policy.ProcessingMode{
		RequestHeaderMode:  policy.HeaderModeProcess,
		RequestBodyMode:    policy.BodyModeSkip,
		ResponseHeaderMode: policy.HeaderModeSkip,
		ResponseBodyMode:   policy.BodyModeSkip,
	}
}

// OnRequestHeaders picks the request's upstream.
func (p *DynamicEndpointPolicy) OnRequestHeaders(ctx context.Context, reqCtx *policy.RequestHeaderContext, params map[string]interface{}) policy.RequestHeaderAction {
	if p.expression == nil {
		return p.staticTarget(ctx, reqCtx)
	}

	result := p.expression.evaluate(ctx, reqCtx, p.routeName)
	if result.malformed {
		// An evaluation error other than a missing input, or a result that isn't a string, is
		// never a reason to fall back: the expression or the request is broken.
		return reject()
	}
	name := result.value
	if name == "" {
		return p.noMatch(ctx, reqCtx, "no_value")
	}
	if !policy.IsValidBackendName(name) {
		return p.noMatch(ctx, reqCtx, "invalid_name")
	}
	if !p.allowed.allows(name) {
		slog.Debug("[Dynamic Endpoint]: backendExpression names a Backend outside availableBackends", "backend", name)
		return p.noMatch(ctx, reqCtx, "not_available")
	}
	backend, ok := lookupBackend(name)
	if !ok {
		slog.Debug("[Dynamic Endpoint]: backendExpression names no Backend on the gateway", "backend", name)
		return p.noMatch(ctx, reqCtx, "not_found")
	}
	mods := policy.UpstreamRequestHeaderModifications{BackendName: &backend.Name, BackendClusterName: &backend.ClusterName}
	if backend.Templated() {
		// The Backend matched, so a missing or invalid key is not a no-match: it never falls back.
		key, ok := p.backendKey(ctx, reqCtx, backend)
		if !ok {
			return reject()
		}
		// The host the key expands to is checked here, exactly as the policy engine would check
		// it, so a host the network access control refuses gets this policy's answer: the same
		// 503 as every other request the policy can't route, rather than the engine's own.
		if _, host, _ := backend.URLTemplate.Expand(key); !backend.AllowsHost(host) {
			slog.Debug("[Dynamic Endpoint]: the network access control refuses the host the key expands to", "backend", name)
			return reject()
		}
		mods.BackendKey = &key
	}
	// Only a validated, allowed Backend name is logged at info level; values that are not
	// routed come from the caller and stay at debug.
	slog.Info("[Dynamic Endpoint]: routing to Backend", "backend", name, "templated", backend.Templated())
	// The revision the policy saw goes with the name, so the policy engine routes the request only
	// while the Backend is still on it: a Backend that changed since this check gets a 503 instead
	// of a revision the policy never looked at.
	return mods
}

// noMatch answers a request whose backendExpression names no allowed Backend: no value, a value
// that isn't a valid Backend name, an unknown Backend, or one outside the allowlist. onNoMatch
// decides: reject (the default) or fall back to targetUpstream, else the route's own upstream.
func (p *DynamicEndpointPolicy) noMatch(ctx context.Context, reqCtx *policy.RequestHeaderContext, reason string) policy.RequestHeaderAction {
	if !p.fallbackOnNoMatch {
		slog.Debug("[Dynamic Endpoint]: no allowed Backend for the request, rejecting", "reason", reason)
		return reject()
	}
	slog.Debug("[Dynamic Endpoint]: no allowed Backend for the request, falling back", "reason", reason)
	return p.staticTarget(ctx, reqCtx)
}

// backendKey evaluates backendKeyExpression for a templated Backend. A Backend that takes a key
// can't be reached without one, so no backendKeyExpression, no value, a value that isn't a
// string, and a key that isn't one DNS label or makes the host too long all reject the request.
// The key is never logged: it comes from the request.
func (p *DynamicEndpointPolicy) backendKey(ctx context.Context, reqCtx *policy.RequestHeaderContext, backend policy.BackendInfo) (string, bool) {
	if p.keyExpression == nil {
		slog.Debug("[Dynamic Endpoint]: a templated Backend needs backendKeyExpression", "backend", backend.Name)
		return "", false
	}
	result := p.keyExpression.evaluate(ctx, reqCtx, p.routeName)
	if result.malformed || result.value == "" {
		return "", false
	}
	if _, _, ok := backend.URLTemplate.Expand(result.value); !ok {
		slog.Debug("[Dynamic Endpoint]: backendKeyExpression yielded a value that can't fill the host", "backend", backend.Name)
		return "", false
	}
	return result.value, true
}

// staticTarget routes to targetUpstream, or leaves the route's own upstream in place when it is
// not set. The policy cannot see the API's upstream definitions, so it names the target both
// ways: the policy engine routes to the API's upstream definition of that name when the API has
// one, and otherwise to the gateway-wide Backend of that name. When that Backend is templated and
// backendKeyExpression yields a valid key, the key goes with it. A request without one is not
// rejected here: the policy can't see the API's upstream definitions, and one of that name, which
// needs no key, takes precedence. The policy engine rejects the request with the same 503 when it
// routes to the templated Backend without a key.
func (p *DynamicEndpointPolicy) staticTarget(ctx context.Context, reqCtx *policy.RequestHeaderContext) policy.RequestHeaderAction {
	if p.targetUpstream == "" {
		slog.Info("[Dynamic Endpoint]: no target, keeping the route's own upstream")
		return policy.UpstreamRequestHeaderModifications{}
	}
	target := p.targetUpstream
	mods := policy.UpstreamRequestHeaderModifications{UpstreamName: &target, BackendName: &target}
	if p.keyExpression != nil {
		if backend, found := lookupBackend(target); found && backend.Templated() {
			if key, ok := p.backendKey(ctx, reqCtx, backend); ok {
				mods.BackendKey = &key
			}
		}
	}
	// One info line per routed request, as in v1.0. It names only the configured target.
	slog.Info("[Dynamic Endpoint]: routing to targetUpstream", "targetUpstream", target)
	return mods
}

// reject is the one answer for every request the policy cannot route: 503 with a generic body,
// recorded as the shared policy fault for no usable Backend, 960006. The reason stays in the
// debug log.
func reject() policy.ImmediateResponse {
	body, _ := json.Marshal(map[string]string{"error": "Service Unavailable", "message": rejectionMessage})
	return policy.ImmediateResponse{
		StatusCode: 503,
		Headers:    map[string]string{"Content-Type": "application/json"},
		Body:       body,
		IsFault:    true,
		Fault: &policy.FaultDetails{
			Code:      policy.FaultCodeNoBackendAvailable,
			Type:      policy.FaultTypeMediation,
			Direction: policy.DirectionRequest,
			Message:   rejectionMessage,
		},
	}
}

func optionalString(params map[string]interface{}, key string) (string, error) {
	raw, ok := params[key]
	if !ok || raw == nil {
		return "", nil
	}
	s, ok := raw.(string)
	if !ok {
		return "", fmt.Errorf("dynamic-endpoint: %s must be a string", key)
	}
	return strings.TrimSpace(s), nil
}

// maxAvailableBackendLength bounds an availableBackends entry, as the Backend name rule bounds a
// name.
const maxAvailableBackendLength = 40

// availableBackendPattern is the shape of a name pattern: a Backend name in which * may stand for
// part of the name, so lowercase letters, digits, * and single hyphens between them.
var availableBackendPattern = regexp.MustCompile(`^[a-z0-9*]+(-[a-z0-9*]+)*$`)

// allowlist is availableBackends compiled: the exact names, and each name pattern as an anchored
// expression in which * matches any run of Backend-name characters, possibly empty.
type allowlist struct {
	names    map[string]struct{}
	patterns []*regexp.Regexp
}

// allows reports whether a Backend of this name may be chosen. name has already passed the
// Backend name rule.
func (a allowlist) allows(name string) bool {
	if _, ok := a.names[name]; ok {
		return true
	}
	for _, pattern := range a.patterns {
		if pattern.MatchString(name) {
			return true
		}
	}
	return false
}

// parseAvailableBackends reads availableBackends: at least one entry, each listed once. An entry
// with no * is a Backend name. An entry with * is a name pattern: * stands for any run of
// lowercase letters, digits and hyphens, so orders-* allows orders-eu and any orders- Backend
// created later. A pattern must keep at least one letter or digit fixed: * alone, or *-*, would
// allow every Backend on the gateway.
func parseAvailableBackends(raw interface{}) (allowlist, error) {
	var entries []string
	switch list := raw.(type) {
	case []interface{}:
		for i, item := range list {
			entry, ok := item.(string)
			if !ok {
				return allowlist{}, fmt.Errorf("dynamic-endpoint: availableBackends[%d] must be a string", i)
			}
			entries = append(entries, entry)
		}
	case []string:
		entries = list
	default:
		return allowlist{}, fmt.Errorf("dynamic-endpoint: availableBackends must be a list of Backend names or name patterns")
	}
	if len(entries) == 0 {
		return allowlist{}, fmt.Errorf("dynamic-endpoint: availableBackends must list at least one Backend name or name pattern")
	}
	allowed := allowlist{names: map[string]struct{}{}}
	seen := make(map[string]struct{}, len(entries))
	for i, entry := range entries {
		if _, dup := seen[entry]; dup {
			return allowlist{}, fmt.Errorf("dynamic-endpoint: availableBackends lists %q more than once", entry)
		}
		seen[entry] = struct{}{}
		if !strings.Contains(entry, "*") {
			if !policy.IsValidBackendName(entry) {
				return allowlist{}, fmt.Errorf("dynamic-endpoint: availableBackends[%d] %q is not a valid Backend name", i, entry)
			}
			allowed.names[entry] = struct{}{}
			continue
		}
		pattern, err := compileAvailableBackendPattern(entry)
		if err != nil {
			return allowlist{}, fmt.Errorf("dynamic-endpoint: availableBackends[%d] %q %w", i, entry, err)
		}
		allowed.patterns = append(allowed.patterns, pattern)
	}
	return allowed, nil
}

// compileAvailableBackendPattern turns a name pattern into an anchored expression: the fixed parts
// are matched literally, and each * matches any run of Backend-name characters.
func compileAvailableBackendPattern(entry string) (*regexp.Regexp, error) {
	switch {
	case len(entry) > maxAvailableBackendLength || !availableBackendPattern.MatchString(entry):
		return nil, fmt.Errorf("is not a valid name pattern: use lowercase letters, digits, * and single hyphens, at most %d characters", maxAvailableBackendLength)
	case strings.Contains(entry, "**"):
		return nil, fmt.Errorf("is not a valid name pattern: use a single * for any run of characters")
	case strings.Trim(entry, "*-") == "":
		return nil, fmt.Errorf("would allow every Backend: a name pattern must keep at least one letter or digit, as in orders-*")
	}
	parts := strings.Split(entry, "*")
	for i, part := range parts {
		parts[i] = regexp.QuoteMeta(part)
	}
	return regexp.MustCompile("^" + strings.Join(parts, "[a-z0-9-]*") + "$"), nil
}
