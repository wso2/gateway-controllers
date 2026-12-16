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

// Package modelaccesscontrol checks the model a request asks for against an allow or
// deny rule, and sends a denied model to an administrator-approved fallback when one
// is configured.
//
// The policy runs in the request body phase, after any router and transformer, so it
// sees the request in the provider's own format. It finds the model where the
// provider's template says (requestModel, or a resource mapping's override), looked up
// at request time from the provider the request goes to. Every check runs before the
// request is modified, so a rejection never leaves a partly rewritten request behind.
// Responses are never modified.
package modelaccesscontrol

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"sync"
	"unicode/utf8"

	policy "github.com/wso2/api-platform/sdk/core/policy/v1alpha2"
)

// Shared metadata keys this policy writes.
const (
	MetadataRequestedModel = "model_access_control.requested_model"
	MetadataEffectiveModel = "model_access_control.effective_model"
	MetadataDecision       = "model_access_control.decision"
	MetadataMappingMatched = "model_access_control.mapping_matched"
)

// Analytics metadata keys.
const (
	analyticsDecision       = "model_access_decision"
	analyticsRequestedModel = "requested_model"
	analyticsEffectiveModel = "effective_model"
	analyticsMappingMatched = "mapping_matched"
)

// Decisions recorded in metadata and analytics.
const (
	decisionPermitted = "permitted"
	decisionMapped    = "mapped"
	decisionDenied    = "denied"
	decisionInvalid   = "invalid"
	decisionSkipped   = "skipped"
	decisionError     = "error"
)

// Statuses follow what OpenAI and Anthropic return themselves: 404 for a model the
// caller cannot use (unknown and restricted look the same, so the response does not
// confirm that a restricted model exists), 400 for a request without a usable model.
// deniedStatusCode can replace the 404 with another client error; the body stays the
// same.
const (
	statusModelNotFound      = 404
	statusInvalidModel       = 400
	statusConfigurationError = 500
)

// Client-facing bodies. None of them names the requested model, a fallback, a
// provider or a listed model, so a caller cannot enumerate the configuration.
var (
	bodyModelNotFound      = []byte(`{"error":{"message":"The model does not exist or you do not have access to it.","type":"invalid_request_error","param":"model","code":"model_not_found"}}`)
	bodyInvalidModel       = []byte(`{"error":{"message":"The request must specify exactly one valid model.","type":"invalid_request_error","param":"model","code":"invalid_model"}}`)
	bodyConfigurationError = []byte(`{"error":{"message":"The request could not be processed.","type":"server_error","code":"configuration_error"}}`)
)

// maxLoggedModelLength bounds client-supplied model names in logs and analytics.
const maxLoggedModelLength = 128

// maxModelLength bounds a model name, in characters as the schema's maxLength counts
// them. Real model IDs, Bedrock ARNs included, are far shorter; a longer requested
// model is rejected as invalid.
const maxModelLength = 1024

// tooLong reports whether a model name has more than maxModelLength characters.
func tooLong(model string) bool {
	return utf8.RuneCountInString(model) > maxModelLength
}

// Causes of a configuration fault, logged at ERROR once per route, cause and provider.
const (
	causeTemplate   = "template"
	causeWrongOrder = "wrong_order"
	causeExpansion  = "expansion"
	causeRewrite    = "rewrite"
)

// Policy holds the compiled settings and the template resolver; every per-request value
// lives in the request context, so one instance serves concurrent requests.
type Policy struct {
	cfg       *config
	route     string
	templates *templateResolver
	// loggedFaults holds the configuration-fault causes and providers already logged at ERROR.
	loggedFaults sync.Map
}

var (
	_ policy.Policy        = (*Policy)(nil)
	_ policy.RequestPolicy = (*Policy)(nil)
)

// GetPolicy parses, validates and compiles the configuration once, when the gateway
// builds the route's policy chain. The gateway checks only the schema at deploy time,
// so a configuration refused here is still deployed: the route then has no policy
// chain, and the gateway answers 500 to every request on it. The reason is logged at
// ERROR below.
func GetPolicy(metadata policy.PolicyMetadata, params map[string]any) (policy.Policy, error) {
	return newPolicy(metadata, params, policy.GetLazyResourceStoreInstance())
}

func newPolicy(metadata policy.PolicyMetadata, params map[string]any, store templateStore) (*Policy, error) {
	cfg, err := parseConfig(params)
	if err != nil {
		slog.Error("model-access-control: invalid configuration",
			"apiId", metadata.APIId, "route", metadata.RouteName, "error", err)
		return nil, fmt.Errorf("model-access-control: %w", err)
	}
	return &Policy{cfg: cfg, route: metadata.RouteName, templates: newTemplateResolver(store)}, nil
}

// Mode buffers the request body: every location is read in the body phase, after the
// earlier policies have changed the path, headers and body. The response is never
// processed.
func (p *Policy) Mode() policy.ProcessingMode {
	return policy.ProcessingMode{
		RequestHeaderMode:  policy.HeaderModeSkip,
		RequestBodyMode:    policy.BodyModeBuffer,
		ResponseHeaderMode: policy.HeaderModeSkip,
		ResponseBodyMode:   policy.BodyModeSkip,
	}
}

// request is one request being checked.
type request struct {
	ctx  *policy.RequestContext
	meta map[string]any
	// body is the buffered body, nil when the request has none.
	body []byte
	// contextLength is the length of the API context at the start of ctx.Path.
	contextLength int
}

func newRequest(reqCtx *policy.RequestContext) request {
	req := request{ctx: reqCtx, meta: map[string]any{}}
	if reqCtx.SharedContext != nil {
		if reqCtx.Metadata == nil {
			reqCtx.Metadata = map[string]any{}
		}
		req.meta = reqCtx.Metadata
	}
	if reqCtx.Body != nil && reqCtx.Body.Present {
		req.body = reqCtx.Body.Content
	}
	req.contextLength = apiContextLength(reqCtx.SharedContext, reqCtx.Path)
	return req
}

func (r request) logAttrs() []any {
	if r.ctx.SharedContext == nil {
		return nil
	}
	return []any{"apiId", r.ctx.APIId, "operation", r.ctx.OperationPath}
}

// OnRequestBody finds the model where the provider's template says, applies the
// access rule, and forwards, rewrites or rejects the request.
func (p *Policy) OnRequestBody(_ context.Context, reqCtx *policy.RequestContext, _ map[string]any) policy.RequestAction {
	req := newRequest(reqCtx)

	loc, err := p.templates.locationFor(requestProvider(req.meta), resourcePath(reqCtx.Path, req.contextLength))
	if errors.Is(err, errAmbiguousResource) {
		return *p.invalidModel(req, locationPath, err.Error())
	}
	if err != nil {
		return *p.configurationError(req, causeTemplate, outcome{}, err.Error())
	}

	// The request says it has a body, but none reached the policy (a GET with a body
	// on a gateway that treats GET as bodyless, for example). What the upstream gets
	// could not be checked.
	if req.body == nil && declaresBody(reqCtx.Headers) {
		return *p.invalidModel(req, locationPayload, "the request declares a body, but the policy received none")
	}

	if loc.kind == locationPayload {
		return p.onPayload(req, loc)
	}
	return p.onRequestLine(req, loc)
}

// onPayload checks a model in the body. A JSON body is read at the JSONPath; a form or
// multipart body is read from the field of the same name, so endpoints that upload
// files are checked too.
func (p *Policy) onPayload(req request, loc modelLocation) policy.RequestAction {
	content := req.body
	if len(bytes.TrimSpace(content)) == 0 {
		return p.missing(req, locationPayload, req.skippable(false, true), nil)
	}

	// The body decides how it is read, not the Content-Type a client chose: anything
	// that looks like JSON is read as JSON, so labelling a JSON body as a form or as
	// binary cannot hide its model from this policy while an upstream reads it.
	if !looksLikeJSON(content) {
		kind, boundary, err := requestForm(req.ctx.Headers)
		if err != nil {
			return p.missing(req, locationPayload, false, err)
		}
		if kind != formNone {
			return p.onFormBody(req, loc, kind, boundary)
		}
		// Neither JSON nor a form, so the body was not searched for a model.
		return p.missing(req, locationPayload, req.skippable(false, false), nil)
	}

	value, err := readPayload(content, loc.segments)
	if err != nil {
		// A body that looks like JSON but does not parse strictly may still parse
		// upstream, so it is never skipped.
		return p.missing(req, locationPayload, false, err)
	}
	requested, present, isString := value.stringValue()
	if !isString {
		return p.missing(req, locationPayload, false, errMalformedModel)
	}
	if !present || strings.TrimSpace(requested) == "" {
		return p.missing(req, locationPayload, req.skippable(true, true), nil)
	}
	return p.apply(req, locationPayload, requested, func(model string) (policy.UpstreamRequestModifications, error) {
		body, err := value.splice(content, model)
		return policy.UpstreamRequestModifications{Body: body}, err
	})
}

// onFormBody checks the model field of a URL-encoded or multipart body. A form
// without the field (a file upload, for example) is a request without a model.
func (p *Policy) onFormBody(req request, loc modelLocation, kind formKind, boundary string) policy.RequestAction {
	key := loc.formKey()
	if key == "" {
		return p.missing(req, locationPayload, false, errMalformedModel)
	}
	requested, found, err := extractFromForm(kind, boundary, req.body, key)
	if err != nil {
		return p.missing(req, locationPayload, false, err)
	}
	if !found {
		return p.missing(req, locationPayload, req.skippable(false, true), nil)
	}
	return p.apply(req, locationPayload, requested, func(model string) (policy.UpstreamRequestModifications, error) {
		body, err := rewriteForm(kind, boundary, req.body, key, model)
		return policy.UpstreamRequestModifications{Body: body}, err
	})
}

// onRequestLine checks a model in a header, the query string or the path.
//
// A transformer that runs after this policy builds the path from the body's model,
// not from the path this policy checked. So when the body has a top-level model, it
// must be the same model; and a model only in the body, with none in the path, means
// that transformer has not run yet (the policy is in the wrong place).
func (p *Policy) onRequestLine(req request, loc modelLocation) policy.RequestAction {
	requested, found, err := loc.extractFromRequestLine(req.ctx.Headers, req.ctx.Path, req.contextLength)
	if err != nil {
		return p.missing(req, loc.kind, false, err)
	}

	bodyIsJSON := len(req.body) > 0 && looksLikeJSON(req.body)
	var bodyModel bodyModelValue
	if bodyIsJSON {
		if bodyModel, err = readBodyModel(req.body); err != nil {
			return *p.invalidModel(req, locationPayload, "the body's model cannot be read: "+err.Error())
		}
	}

	if !found {
		if loc.kind == locationPath && bodyModel.found {
			return *p.configurationError(req, causeWrongOrder, outcome{},
				"the path has no model but the body names one: the transformer has not run yet, or the endpoint does not carry its model where the template says")
		}
		// The body is not where the template puts the model, so it was not searched.
		return p.missing(req, loc.kind, req.skippable(bodyIsJSON, false), nil)
	}
	if bodyModel.found && bodyModel.model != strings.TrimSpace(requested) {
		// A header that contradicts the body has its own fault code. A path or query
		// model is usable, so there it is the body that does not fit.
		kind := locationPayload
		if loc.kind == locationHeader {
			kind = locationHeader
		}
		return *p.invalidModel(req, kind, "the body's model differs from the model in the "+string(loc.kind))
	}

	return p.apply(req, loc.kind, requested, func(model string) (policy.UpstreamRequestModifications, error) {
		headers, path, err := loc.rewriteRequestLine(req.ctx.Path, req.contextLength, model)
		if err != nil {
			return policy.UpstreamRequestModifications{}, err
		}
		mods := policy.UpstreamRequestModifications{HeadersToSet: headers, Path: path}
		if bodyModel.found {
			if mods.Body, err = bodyModel.value.splice(req.body, model); err != nil {
				return policy.UpstreamRequestModifications{}, err
			}
		}
		return mods, nil
	})
}

// bodyModelValue is the top-level model of a JSON body, read the way the transformers
// read it: a missing, null or empty model is none.
type bodyModelValue struct {
	model string
	found bool
	value payloadValue
}

var topLevelModel = []pathSegment{{key: "model"}}

// readBodyModel reads the body's top-level model strictly. A body that does not parse
// strictly, a repeated model key (also in another case), a model that is not a string
// and a model of only spaces are errors: a transformer would read another model, or
// reject the request.
func readBodyModel(body []byte) (bodyModelValue, error) {
	value, err := readPayload(body, topLevelModel)
	if err != nil {
		return bodyModelValue{}, err
	}
	model, present, isString := value.stringValue()
	if !isString {
		return bodyModelValue{}, errMalformedModel
	}
	if !present || model == "" {
		return bodyModelValue{}, nil
	}
	trimmed := strings.TrimSpace(model)
	if trimmed == "" {
		return bodyModelValue{}, errMalformedModel
	}
	return bodyModelValue{model: trimmed, found: true, value: value}, nil
}

// outcome is the result of evaluating one request, computed before anything in the
// request changes.
type outcome struct {
	requested string // trimmed client-requested model
	effective string // model to forward
	// rewritten is true when a fallback replaced a denied model.
	rewritten   bool
	fromMapping bool
}

func (o outcome) decision() string {
	if o.rewritten {
		return decisionMapped
	}
	return decisionPermitted
}

// apply evaluates the requested model and builds the modifications. A permitted model
// keeps the client's bytes exactly.
func (p *Policy) apply(req request, kind locationKind, requested string,
	rewrite func(string) (policy.UpstreamRequestModifications, error)) policy.RequestAction {
	out, immediate := p.evaluate(req, kind, requested)
	if immediate != nil {
		return *immediate
	}
	mods := policy.UpstreamRequestModifications{}
	if out.rewritten && out.effective != requested {
		var err error
		if mods, err = rewrite(out.effective); err != nil {
			return *p.configurationError(req, causeRewrite, out, "the fallback model could not be written to the request: "+err.Error())
		}
		updateEffectiveModelKeys(req.meta, out.effective)
	}
	mods.AnalyticsMetadata = decide(req.meta, out, out.decision())
	return mods
}

// evaluate applies the access rule and, on denial, the fallback. It returns a response
// to send instead of forwarding, or nil with the outcome to apply.
func (p *Policy) evaluate(req request, kind locationKind, rawRequested string) (outcome, *policy.ImmediateResponse) {
	requested := strings.TrimSpace(rawRequested)
	out := outcome{requested: requested, effective: requested}

	if tooLong(requested) {
		return out, p.invalidModel(req, kind, fmt.Sprintf("the requested model is longer than %d characters", maxModelLength))
	}
	// No model name holds a control or invisible character or invalid UTF-8 (which a
	// JSON decoder turns into U+FFFD). Such a name is not on any list, so a deny rule
	// would let it through, while an upstream that strips or truncates it could read a
	// denied model.
	if hasControlOrInvisible(requested) || !utf8.ValidString(requested) || strings.ContainsRune(requested, utf8.RuneError) {
		return out, p.invalidModel(req, kind, "the requested model contains control or invisible characters or invalid UTF-8")
	}

	if p.cfg.access.permits(requested) {
		return out, nil
	}

	result := p.cfg.fallback.resolve(requested)
	if result.unusable {
		return out, p.configurationError(req, causeExpansion, out, "a fallback mapping expanded to a blank or invalid model name")
	}
	if !result.found {
		return out, p.denied(req, out, fmt.Sprintf("model %q is denied by the access rule (mode %s) and no fallback is configured for it",
			bound(requested), p.cfg.access.mode))
	}
	// A fixed target is an administrator-approved destination. A target built from
	// capture groups is partly chosen by the client, so it must pass the access rule
	// too; otherwise "legacy-(.*)" -> "$1" would forward any model the client names.
	if result.dynamic && !p.cfg.access.permits(result.model) {
		return out, p.denied(req, out, fmt.Sprintf("model %q is denied, and its fallback %q, built from capture groups, is not permitted either",
			bound(requested), bound(result.model)))
	}

	out.effective, out.rewritten, out.fromMapping = result.model, true, result.fromMapping
	return out, nil
}

// missing handles a request whose model cannot be established. skippable is true only
// for a request that carries no model where this policy can see it (see skippable);
// an ambiguous or unreadable model is never skippable.
func (p *Policy) missing(req request, kind locationKind, skippable bool, reason error) policy.RequestAction {
	if reason == nil && skippable && p.cfg.access.onMissingModel == missingModelSkip {
		return policy.UpstreamRequestModifications{AnalyticsMetadata: decide(req.meta, outcome{}, decisionSkipped)}
	}
	description := "the request does not carry a model"
	if reason != nil {
		description = reason.Error()
	}
	return *p.invalidModel(req, kind, description)
}

// reject records the decision and builds the response sent instead of forwarding.
func reject(req request, out outcome, decision string, status int, body []byte, fault policy.FaultDetails) *policy.ImmediateResponse {
	fault.Direction = policy.DirectionRequest
	return &policy.ImmediateResponse{
		StatusCode: status,
		// A new map for every response: the kernel owns what it is given.
		Headers:           map[string]string{"content-type": "application/json"},
		Body:              body,
		AnalyticsMetadata: decide(req.meta, out, decision),
		IsFault:           true,
		Fault:             &fault,
	}
}

// invalidModel rejects a request whose model is missing, unreadable, ambiguous or too
// long with 400 invalid_model. The fault code names where the model should have been.
func (p *Policy) invalidModel(req request, kind locationKind, description string) *policy.ImmediateResponse {
	slog.Debug("model-access-control: request rejected without a usable model",
		append(req.logAttrs(), "reason", description)...)
	return reject(req, outcome{}, decisionInvalid, statusInvalidModel, bodyInvalidModel, policy.FaultDetails{
		Code:        invalidModelFaultCode(kind),
		Type:        policy.FaultTypeValidation,
		Message:     "The request does not specify a usable model.",
		Description: description,
	})
}

func invalidModelFaultCode(kind locationKind) string {
	switch kind {
	case locationHeader:
		return policy.FaultCodeInvalidRequestHeader
	case locationQuery, locationPath:
		return policy.FaultCodeInvalidRequestURI
	default:
		return policy.FaultCodeInvalidRequestBody
	}
}

func (p *Policy) denied(req request, out outcome, description string) *policy.ImmediateResponse {
	slog.Debug("model-access-control: requested model denied",
		append(req.logAttrs(), "requestedModel", bound(out.requested), "mode", string(p.cfg.access.mode))...)
	return reject(req, out, decisionDenied, p.cfg.deniedStatus, bodyModelNotFound, policy.FaultDetails{
		Code:        policy.FaultCodeAuthForbidden,
		Type:        policy.FaultTypeAuthorization,
		Message:     "The requested model is not permitted.",
		Description: description,
	})
}

// configurationError rejects a request the policy cannot check or rewrite because of
// how the gateway is set up. It is logged at ERROR once per route, cause and provider, then at
// DEBUG, so a client cannot flood the log.
func (p *Policy) configurationError(req request, cause string, out outcome, description string) *policy.ImmediateResponse {
	provider := requestProvider(req.meta)
	attrs := append(req.logAttrs(), "route", p.route, "provider", provider, "cause", cause, "reason", description)
	if _, logged := p.loggedFaults.LoadOrStore(cause+"\x00"+provider, struct{}{}); logged {
		slog.Debug("model-access-control: request could not be processed", attrs...)
	} else {
		slog.Error("model-access-control: request could not be processed", attrs...)
	}
	return reject(req, out, decisionError, statusConfigurationError, bodyConfigurationError, policy.FaultDetails{
		Code:        policy.FaultCodeMediationFailed,
		Type:        policy.FaultTypeMediation,
		Message:     "The request could not be processed.",
		Description: description,
	})
}

// decide publishes the per-request result for later policies and returns its
// analytics metadata, with client-supplied names cut to maxLoggedModelLength. Only a
// forwarded request has an effective model.
func decide(meta map[string]any, out outcome, decision string) map[string]any {
	effective := ""
	if decision == decisionPermitted || decision == decisionMapped {
		effective = out.effective
	}
	meta[MetadataRequestedModel] = out.requested
	meta[MetadataEffectiveModel] = effective
	meta[MetadataDecision] = decision
	meta[MetadataMappingMatched] = out.fromMapping
	return map[string]any{
		analyticsDecision:       decision,
		analyticsRequestedModel: bound(out.requested),
		analyticsEffectiveModel: bound(effective),
		analyticsMappingMatched: out.fromMapping,
	}
}

// updateEffectiveModelKeys sets the model a transformer stored before this policy ran
// (openai_to_<provider>_effective_model) to the fallback, so the transformer's reply
// names the model that was actually called.
func updateEffectiveModelKeys(meta map[string]any, model string) {
	for key := range meta {
		if strings.HasPrefix(key, "openai_to_") && strings.HasSuffix(key, "_effective_model") {
			meta[key] = model
		}
	}
}

// bound cuts a client-supplied model name to maxLoggedModelLength bytes on a UTF-8
// boundary, for logs and analytics.
func bound(model string) string {
	if len(model) <= maxLoggedModelLength {
		return model
	}
	cut := maxLoggedModelLength
	for cut > 0 && !utf8.RuneStart(model[cut]) {
		cut--
	}
	return model[:cut]
}

// declaresBody reports whether the request headers announce a body: a Content-Length
// above zero, or a Transfer-Encoding.
func declaresBody(headers *policy.Headers) bool {
	if headers == nil {
		return false
	}
	if len(headers.Get("transfer-encoding")) > 0 {
		return true
	}
	for _, value := range headers.Get("content-length") {
		if n, err := strconv.ParseInt(strings.TrimSpace(value), 10, 64); err != nil || n > 0 {
			return true
		}
	}
	return false
}

// skippable reports whether onMissingModel: skip may forward this request, which has
// no model. It qualifies only in the cases below. The provider may still apply its
// default model to a skipped request (a form without a model field, for example), as
// the docs say:
//   - the method carries no inference body (GET, HEAD, DELETE, OPTIONS), or the one
//     Content-Type is not JSON;
//   - a JSON body (bodyIsJSON) qualifies only with such a method;
//   - a body the policy did not search for the model in full (searched is false) must
//     not be text, or in an encoding the gateway left undecoded (1.2.0 decodes only
//     gzip and br): an upstream could still find a model in it.
func (r request) skippable(bodyIsJSON, searched bool) bool {
	bodyless := isBodylessMethod(r.ctx.Method)
	mediaType := singleMediaType(r.ctx.Headers)
	if bodyIsJSON && !bodyless {
		return false
	}
	if !searched && len(r.body) > 0 && (strings.HasPrefix(mediaType, "text/") || undecodedEncoding(r.ctx.Headers)) {
		return false
	}
	return bodyless || (mediaType != "" && mediaType != "application/json" && !strings.HasSuffix(mediaType, "+json"))
}

// undecodedEncoding reports a Content-Encoding other than identity.
func undecodedEncoding(headers *policy.Headers) bool {
	if headers == nil {
		return false
	}
	for _, value := range headers.Get("content-encoding") {
		if enc := strings.ToLower(strings.TrimSpace(value)); enc != "" && enc != "identity" {
			return true
		}
	}
	return false
}

func isBodylessMethod(method string) bool {
	switch strings.ToUpper(strings.TrimSpace(method)) {
	case "GET", "HEAD", "DELETE", "OPTIONS":
		return true
	}
	return false
}

// looksLikeJSON reports whether the body's first character opens a JSON object or
// array, skipping whitespace, NUL bytes and UTF-8, UTF-16 or UTF-32 byte order marks.
// Parsers such as Python's json.loads detect UTF-16 and UTF-32 by those bytes, so a
// body in either encoding counts as JSON here; it then fails the strict decode and is
// rejected instead of skipped.
func looksLikeJSON(body []byte) bool {
	for i := 0; i < len(body); i++ {
		switch {
		case body[i] == ' ' || body[i] == '\t' || body[i] == '\r' || body[i] == '\n' || body[i] == 0:
		case bytes.HasPrefix(body[i:], utf8BOM):
			i += len(utf8BOM) - 1
		case bytes.HasPrefix(body[i:], []byte{0xfe, 0xff}) || bytes.HasPrefix(body[i:], []byte{0xff, 0xfe}):
			i++
		default:
			return body[i] == '{' || body[i] == '['
		}
	}
	return false
}

var utf8BOM = []byte("\xef\xbb\xbf")

// singleMediaType returns the lower-cased media type of a single Content-Type header,
// or "" when there is none or more than one.
func singleMediaType(headers *policy.Headers) string {
	if headers == nil {
		return ""
	}
	values := headers.Get("content-type")
	if len(values) != 1 {
		return ""
	}
	return strings.ToLower(strings.TrimSpace(strings.SplitN(values[0], ";", 2)[0]))
}
