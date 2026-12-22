// Package dynamicendpoint provides a policy for dynamic upstream routing: it routes a request to
// one of the API's own upstream definitions, or to a gateway-wide Backend, by name.
package dynamicendpoint

import (
	"context"
	"fmt"
	"log/slog"
	"strings"

	policy "github.com/wso2/api-platform/sdk/core/policy/v1alpha2"
)

// DynamicEndpointPolicy routes requests to a dynamically specified upstream.
type DynamicEndpointPolicy struct {
	targetUpstream string
}

// GetPolicy is the v1alpha2 factory entry point (loaded by v1alpha2 kernels). Space around
// targetUpstream is dropped, as the gateway controller drops it when it works out which Backend
// an API names; otherwise names match exactly. A present but empty value leaves the route's own
// upstream in place. A value that isn't a string fails here: the parameter schema refuses one
// at deploy time, so it can only come from a configuration that was never validated.
func GetPolicy(
	metadata policy.PolicyMetadata,
	params map[string]interface{},
) (policy.Policy, error) {
	slog.Debug("[Dynamic Endpoint]: GetPolicy called")

	p := &DynamicEndpointPolicy{}
	if raw := params["targetUpstream"]; raw != nil {
		target, ok := raw.(string)
		if !ok {
			return nil, fmt.Errorf("dynamic-endpoint: targetUpstream must be a string")
		}
		p.targetUpstream = strings.TrimSpace(target)
	}
	return p, nil
}

func (p *DynamicEndpointPolicy) Mode() policy.ProcessingMode {
	return policy.ProcessingMode{
		RequestHeaderMode:  policy.HeaderModeProcess,
		RequestBodyMode:    policy.BodyModeSkip,
		ResponseHeaderMode: policy.HeaderModeSkip,
		ResponseBodyMode:   policy.BodyModeSkip,
	}
}

// OnRequestHeaders routes the request to the configured upstream.
//
// The policy cannot see the API's upstream definitions, so it names the target both ways: the
// policy engine routes to the API's upstream definition of that name when the API has one, and
// otherwise to the gateway-wide Backend of that name. A name that is neither gets 503 from the
// policy engine.
func (p *DynamicEndpointPolicy) OnRequestHeaders(ctx context.Context, reqCtx *policy.RequestHeaderContext, params map[string]interface{}) policy.RequestHeaderAction {
	slog.Info("[Dynamic Endpoint]: OnRequestHeaders called", "targetUpstream", p.targetUpstream)

	if p.targetUpstream == "" {
		slog.Warn("[Dynamic Endpoint]: No target upstream configured, passing through")
		return policy.UpstreamRequestHeaderModifications{}
	}

	target := p.targetUpstream
	return policy.UpstreamRequestHeaderModifications{
		UpstreamName: &target,
		BackendName:  &target,
	}
}
