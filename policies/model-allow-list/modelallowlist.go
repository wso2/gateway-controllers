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

// Package modelallowlist limits an LLM route to a list of models.
//
// The policy reads the top-level "model" field of an OpenAI-format JSON request body,
// the field every openai-to-* transformer reads, so it must run before any of them. A
// listed model is forwarded unchanged. A model that is not listed is rejected with
// 404 model_not_found, or replaced with the fallback model. A request with no model is
// sent with the fallback model, or rejected with 400 invalid_model when there is none.
//
// The policy checks one value, and the next reader must use exactly that value. So a
// body that two parsers could read differently is rejected rather than forwarded:
// anything that is not a single JSON object in valid UTF-8, a "model" key given more
// than once or in another letter case, and a model that is not a string. The gateway
// decompresses a compressed request body before body policies run, so the policy sees
// the same bytes the upstream will. Responses are never modified.
package modelallowlist

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"regexp"
	"strings"
	"unicode/utf8"

	policy "github.com/wso2/api-platform/sdk/core/policy/v1alpha2"
)

const policyName = "model-allow-list"

// Shared metadata keys, for later policies in the chain.
const (
	MetadataRequestedModel = "model_allow_list.requested_model"
	MetadataEffectiveModel = "model_allow_list.effective_model"
	MetadataDecision       = "model_allow_list.decision"
)

// Analytics metadata keys.
const (
	analyticsDecision       = "model_allow_list_decision"
	analyticsRequestedModel = "requested_model"
	analyticsEffectiveModel = "effective_model"
)

// Decisions recorded in metadata and analytics.
const (
	decisionAllowed         = "allowed"
	decisionFallback        = "fallback"
	decisionNoModelFallback = "no_model_fallback"
	decisionRejected        = "rejected"
	decisionInvalid         = "invalid"
	decisionMisconfigured   = "misconfigured"
)

// Settings of onNotAllowed.
const (
	onNotAllowedReject   = "reject"
	onNotAllowedFallback = "fallback"
)

const (
	modelKey             = "model"
	maxModels            = 100
	maxModelLength       = 1024
	maxLoggedModelLength = 128
)

// Client-facing bodies, in the OpenAI error shape. None of them names the requested
// model or a configured model, so a caller cannot enumerate the configuration. Every
// response gets its own copy.
var (
	bodyModelNotFound = []byte(`{"error":{"message":"The model does not exist or you do not have access to it.","type":"invalid_request_error","param":"model","code":"model_not_found"}}`)
	bodyInvalidModel  = []byte(`{"error":{"message":"The request must specify exactly one valid model.","type":"invalid_request_error","param":"model","code":"invalid_model"}}`)
	bodyMisconfigured = []byte(`{"error":{"message":"The request could not be processed.","type":"server_error","code":"configuration_error"}}`)
)

// namePattern is the policy definition's pattern for a model name, so a name the
// gateway accepts at deploy time is never refused when the route is built.
var namePattern = regexp.MustCompile(`^\S(.*\S)?$`)

// Transformers that move the model out of the request body record the model they
// used under "openai_to_<provider>_effective_model". Seeing one means a transformer
// already ran, so the body no longer carries the client's model.
const (
	transformerKeyPrefix = "openai_to_"
	transformerKeySuffix = "_effective_model"
)

// Compile-time proof that the policy implements the request body phase.
var (
	_ policy.Policy        = (*Policy)(nil)
	_ policy.RequestPolicy = (*Policy)(nil)
)

// Policy holds one parsed, validated configuration. It keeps no per-request state, so
// one instance serves concurrent requests.
type Policy struct {
	allowed      map[string]struct{}
	fallback     string
	onNotAllowed string
}

// GetPolicy parses and validates the configuration, so a bad configuration fails when
// the route is built rather than on the first request. Keys it does not know are
// ignored: the gateway merges provider template values into an LLM route's params.
func GetPolicy(metadata policy.PolicyMetadata, params map[string]any) (policy.Policy, error) {
	p, err := parseParams(params)
	if err != nil {
		slog.Error(policyName+": invalid configuration",
			"apiId", metadata.APIId, "route", metadata.RouteName, "error", err)
		return nil, fmt.Errorf("%s: %w", policyName, err)
	}
	return p, nil
}

func parseParams(params map[string]any) (*Policy, error) {
	rawList, ok := params["allowedModels"]
	if !ok || rawList == nil {
		return nil, errors.New("'allowedModels' is required")
	}
	list, ok := rawList.([]any)
	if !ok {
		return nil, errors.New("'allowedModels' must be an array of strings")
	}
	if len(list) == 0 || len(list) > maxModels {
		return nil, fmt.Errorf("'allowedModels' must have 1 to %d models", maxModels)
	}
	allowed := make(map[string]struct{}, len(list))
	for i, raw := range list {
		name, err := modelName(raw, fmt.Sprintf("allowedModels[%d]", i))
		if err != nil {
			return nil, err
		}
		if _, dup := allowed[name]; dup {
			return nil, fmt.Errorf("'allowedModels' lists %q more than once", name)
		}
		allowed[name] = struct{}{}
	}

	p := &Policy{allowed: allowed, onNotAllowed: onNotAllowedReject}

	if raw, ok := params["fallbackModel"]; ok && raw != nil {
		name, err := modelName(raw, "fallbackModel")
		if err != nil {
			return nil, err
		}
		p.fallback = name
	}

	if raw, ok := params["onNotAllowed"]; ok && raw != nil {
		action, isString := raw.(string)
		if !isString || (action != onNotAllowedReject && action != onNotAllowedFallback) {
			return nil, errors.New("'onNotAllowed' must be 'reject' or 'fallback'")
		}
		p.onNotAllowed = action
	}
	if p.onNotAllowed == onNotAllowedFallback && p.fallback == "" {
		return nil, errors.New("'onNotAllowed: fallback' requires 'fallbackModel'")
	}
	return p, nil
}

// modelName validates one configured model name with the same rules as the policy
// definition (maxLength counts characters, as JSON Schema does). Names are matched
// exactly, so a name with spaces at either end could never match what a client sends.
func modelName(raw any, field string) (string, error) {
	name, ok := raw.(string)
	if !ok {
		return "", fmt.Errorf("'%s' must be a string", field)
	}
	switch {
	case name == "":
		return "", fmt.Errorf("'%s' must not be empty", field)
	case !utf8.ValidString(name):
		return "", fmt.Errorf("'%s' must be valid UTF-8", field)
	case utf8.RuneCountInString(name) > maxModelLength:
		return "", fmt.Errorf("'%s' must be at most %d characters", field, maxModelLength)
	case !namePattern.MatchString(name):
		return "", fmt.Errorf("'%s' must not start or end with whitespace, or contain a line break", field)
	}
	return name, nil
}

// Mode buffers the request body, which carries the model. Headers and the response
// are not processed.
func (p *Policy) Mode() policy.ProcessingMode {
	return policy.ProcessingMode{
		RequestHeaderMode:  policy.HeaderModeSkip,
		RequestBodyMode:    policy.BodyModeBuffer,
		ResponseHeaderMode: policy.HeaderModeSkip,
		ResponseBodyMode:   policy.BodyModeSkip,
	}
}

// OnRequestBody checks the request's model against the allow list.
func (p *Policy) OnRequestBody(_ context.Context, reqCtx *policy.RequestContext, _ map[string]any) policy.RequestAction {
	if reqCtx == nil || reqCtx.Body == nil || !reqCtx.Body.Present || len(reqCtx.Body.Content) == 0 {
		// No body, so no model to choose: nothing to check.
		return policy.UpstreamRequestModifications{}
	}
	if transformer, ran := transformerRan(reqCtx.SharedContext); ran {
		return p.misconfigured(reqCtx, transformer)
	}

	body := reqCtx.Body.Content
	if !utf8.Valid(body) {
		// JSON must be UTF-8. A decoder that replaces or drops invalid bytes could
		// read a key or a model differently from this one.
		return p.invalid(reqCtx, "", "the request body is not valid UTF-8")
	}
	found, err := readModel(body)
	if err != nil {
		return p.invalid(reqCtx, "", err.Error())
	}

	if !found.present {
		if p.fallback == "" {
			return p.invalid(reqCtx, "", "the request does not name a model and no fallbackModel is set")
		}
		return p.rewrite(reqCtx, body, found, "", decisionNoModelFallback)
	}

	if _, ok := p.allowed[found.model]; ok || found.model == p.fallback {
		p.record(reqCtx, found.model, found.model, decisionAllowed)
		return policy.UpstreamRequestModifications{
			AnalyticsMetadata: analytics(found.model, found.model, decisionAllowed),
		}
	}

	if p.onNotAllowed == onNotAllowedFallback {
		return p.rewrite(reqCtx, body, found, found.model, decisionFallback)
	}
	return p.rejected(reqCtx, found.model)
}

// rewrite sends the fallback model. Only the model's bytes change: the value is
// replaced in place, or a "model" member is added after the object's opening brace.
func (p *Policy) rewrite(reqCtx *policy.RequestContext, body []byte, found modelField, requested, decision string) policy.RequestAction {
	value, err := encodeString(p.fallback)
	if err != nil {
		// Not reachable for a validated configuration; fail closed all the same.
		return p.invalid(reqCtx, requested, "the fallback model could not be encoded: "+err.Error())
	}

	var out []byte
	if found.keyPresent {
		out = make([]byte, 0, len(body)-(found.valueEnd-found.valueStart)+len(value))
		out = append(out, body[:found.valueStart]...)
		out = append(out, value...)
		out = append(out, body[found.valueEnd:]...)
	} else {
		member := append([]byte(`"`+modelKey+`":`), value...)
		if !found.empty {
			member = append(member, ',')
		}
		at := found.objectStart + 1
		out = make([]byte, 0, len(body)+len(member))
		out = append(out, body[:at]...)
		out = append(out, member...)
		out = append(out, body[at:]...)
	}

	p.record(reqCtx, requested, p.fallback, decision)
	slog.Debug(policyName+": sending the fallback model",
		"route", routeOf(reqCtx), "decision", decision, "requestedModel", bound(requested))
	return policy.UpstreamRequestModifications{
		Body:              out,
		AnalyticsMetadata: analytics(requested, p.fallback, decision),
	}
}

// rejected answers 404 model_not_found for a model that is not listed.
func (p *Policy) rejected(reqCtx *policy.RequestContext, requested string) policy.RequestAction {
	p.record(reqCtx, requested, "", decisionRejected)
	slog.Debug(policyName+": rejected a model that is not allowed",
		"route", routeOf(reqCtx), "requestedModel", bound(requested))
	return policy.ImmediateResponse{
		StatusCode:        404,
		Headers:           jsonHeaders(),
		Body:              bytes.Clone(bodyModelNotFound),
		AnalyticsMetadata: analytics(requested, "", decisionRejected),
		IsFault:           true,
		Fault: &policy.FaultDetails{
			Code:        policy.FaultCodeAuthForbidden,
			Type:        policy.FaultTypeAuthorization,
			Direction:   policy.DirectionRequest,
			Message:     "The requested model is not permitted.",
			Description: "the requested model is not in allowedModels",
		},
	}
}

// invalid answers 400 invalid_model for a request without a usable model.
func (p *Policy) invalid(reqCtx *policy.RequestContext, requested, reason string) policy.RequestAction {
	p.record(reqCtx, requested, "", decisionInvalid)
	slog.Debug(policyName+": rejected a request without a usable model",
		"route", routeOf(reqCtx), "reason", reason)
	return policy.ImmediateResponse{
		StatusCode:        400,
		Headers:           jsonHeaders(),
		Body:              bytes.Clone(bodyInvalidModel),
		AnalyticsMetadata: analytics(requested, "", decisionInvalid),
		IsFault:           true,
		Fault: &policy.FaultDetails{
			Code:        policy.FaultCodeInvalidRequestBody,
			Type:        policy.FaultTypeValidation,
			Direction:   policy.DirectionRequest,
			Message:     "The request does not specify a usable model.",
			Description: reason,
		},
	}
}

// misconfigured answers 500 when a transformer ran before this policy. The body then
// no longer carries the client's model, so checking it would let any model through
// (or reject every request). The fix is in the configuration: list this policy before
// the transformer.
func (p *Policy) misconfigured(reqCtx *policy.RequestContext, transformerKey string) policy.RequestAction {
	p.record(reqCtx, "", "", decisionMisconfigured)
	slog.Error(policyName+": attached after a transformer; list it before the transformer",
		"route", routeOf(reqCtx), "transformerMetadata", transformerKey)
	return policy.ImmediateResponse{
		StatusCode:        500,
		Headers:           jsonHeaders(),
		Body:              bytes.Clone(bodyMisconfigured),
		AnalyticsMetadata: analytics("", "", decisionMisconfigured),
		IsFault:           true,
		Fault: &policy.FaultDetails{
			Code:        policy.FaultCodeMediationFailed,
			Type:        policy.FaultTypeMediation,
			Direction:   policy.DirectionRequest,
			Message:     "The request could not be processed.",
			Description: "model-allow-list runs after a transformer (" + transformerKey + " is set); list it before the transformer",
		},
	}
}

// transformerRan reports whether an openai-to-* transformer already handled this
// request, by the effective-model key every such transformer records.
func transformerRan(shared *policy.SharedContext) (string, bool) {
	if shared == nil {
		return "", false
	}
	for key := range shared.Metadata {
		if strings.HasPrefix(key, transformerKeyPrefix) && strings.HasSuffix(key, transformerKeySuffix) {
			return key, true
		}
	}
	return "", false
}

// modelField is what readModel found in a body.
type modelField struct {
	model       string // the requested model; empty when not present
	present     bool   // a non-empty model was given
	keyPresent  bool   // the "model" key exists (its value may be null or "")
	valueStart  int    // byte offset of the model's value, when keyPresent
	valueEnd    int    // byte offset just past the model's value, when keyPresent
	objectStart int    // byte offset of the object's opening brace
	empty       bool   // the object has no members
}

// readModel reads the top-level "model" of a JSON object body. It rejects any body
// another parser could read as a different model: not exactly one JSON object, a
// "model" key given twice or in another letter case, or a model that is not a string
// or null. A missing key, null and "" all mean that no model was given.
func readModel(body []byte) (modelField, error) {
	var found modelField
	dec := json.NewDecoder(bytes.NewReader(body))

	tok, err := dec.Token()
	if err != nil {
		return found, errors.New("the request body is not valid JSON")
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '{' {
		return found, errors.New("the request body is not a JSON object")
	}
	found.objectStart = int(dec.InputOffset()) - 1
	found.empty = !dec.More()

	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return found, errors.New("the request body is not valid JSON")
		}
		key, ok := tok.(string)
		if !ok {
			return found, errors.New("the request body is not valid JSON")
		}
		var value json.RawMessage
		if err := dec.Decode(&value); err != nil {
			return found, errors.New("the request body is not valid JSON")
		}
		if !strings.EqualFold(key, modelKey) {
			continue
		}
		if key != modelKey {
			return found, errors.New("the request body has a model key in another letter case")
		}
		if found.keyPresent {
			return found, errors.New("the request body gives the model more than once")
		}
		found.keyPresent = true
		found.valueEnd = int(dec.InputOffset())
		found.valueStart = found.valueEnd - len(value)

		if bytes.Equal(value, []byte("null")) {
			continue
		}
		var model string
		if err := json.Unmarshal(value, &model); err != nil {
			return found, errors.New("the request model is not a string")
		}
		if model != "" {
			found.model = model
			found.present = true
		}
	}

	if tok, err := dec.Token(); err != nil || tok != json.Delim('}') {
		return found, errors.New("the request body is not valid JSON")
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return found, errors.New("the request body has data after the JSON object")
	}
	return found, nil
}

// encodeString returns s as a JSON string, without HTML escaping.
func encodeString(s string) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(s); err != nil {
		return nil, err
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), nil
}

// record publishes the decision for later policies.
func (p *Policy) record(reqCtx *policy.RequestContext, requested, effective, decision string) {
	if reqCtx == nil || reqCtx.SharedContext == nil {
		return
	}
	if reqCtx.SharedContext.Metadata == nil {
		reqCtx.SharedContext.Metadata = map[string]interface{}{}
	}
	reqCtx.SharedContext.Metadata[MetadataRequestedModel] = bound(requested)
	reqCtx.SharedContext.Metadata[MetadataEffectiveModel] = effective
	reqCtx.SharedContext.Metadata[MetadataDecision] = decision
}

func analytics(requested, effective, decision string) map[string]any {
	return map[string]any{
		analyticsDecision:       decision,
		analyticsRequestedModel: bound(requested),
		analyticsEffectiveModel: bound(effective),
	}
}

// jsonHeaders returns a new map for every response; the kernel owns what it is given.
func jsonHeaders() map[string]string {
	return map[string]string{"content-type": "application/json"}
}

func routeOf(reqCtx *policy.RequestContext) string {
	if reqCtx == nil || reqCtx.SharedContext == nil {
		return ""
	}
	return reqCtx.SharedContext.OperationPath
}

// bound truncates a client-supplied model name for logs and analytics.
func bound(model string) string {
	if len(model) <= maxLoggedModelLength {
		return model
	}
	cut := maxLoggedModelLength
	for cut > 0 && !utf8.ValidString(model[:cut]) {
		cut--
	}
	return model[:cut] + "...(truncated)"
}
