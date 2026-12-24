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

package consentenforcement

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"

	policy "github.com/wso2/api-platform/sdk/core/policy/v1alpha2"
)

// ConsentEnforcementPolicy holds only caches, which are concurrency-safe.
// GetPolicy returns one instance per attachment and the gateway runs it on
// every goroutine serving that route, so no per-request state may live here.
type ConsentEnforcementPolicy struct {
	keys   *signingKeys
	client *consentClient
}

var (
	_ policy.Policy        = (*ConsentEnforcementPolicy)(nil)
	_ policy.RequestPolicy = (*ConsentEnforcementPolicy)(nil)
)

// GetPolicy is the required exported factory, called once per attachment at
// configuration time. Returning an error rejects the deployment, which is where
// a missing consent service URL or an unreadable signing key is caught --
// Both would otherwise surface only on a live request.
func GetPolicy(metadata policy.PolicyMetadata, params map[string]interface{}) (policy.Policy, error) {
	cfg, err := parseConfig(params)
	if err != nil {
		return nil, err
	}

	inst := &ConsentEnforcementPolicy{keys: newSigningKeys(), client: newConsentClient()}

	// Fail the deployment, not the first request, if the key is unusable.
	if _, err := inst.keys.load(cfg.signingKeyPath); err != nil {
		return nil, fmt.Errorf("consent-enforcement: %w", err)
	}
	if _, err := inst.client.httpClient(cfg); err != nil {
		return nil, fmt.Errorf("consent-enforcement: %w", err)
	}

	slog.Debug("[consent-enforcement]: policy attached",
		"api", metadata.APIName,
		"apiVersion", metadata.APIVersion,
		"route", metadata.RouteName,
		"consentIdClaimName", cfg.consentIdClaimName,
		"consentService", cfg.consentServiceBaseUrl+cfg.consentValidateEndpoint)

	return inst, nil
}

func parseConfig(params map[string]interface{}) (config, error) {
	cfg := config{
		consentIdClaimName:                 stringParam(params, "consentIdClaimName", ""),
		consentServiceBaseUrl:              stringParam(params, "consentServiceBaseUrl", ""),
		consentValidateEndpoint:            stringParam(params, "consentValidateEndpoint", defaultValidateEndpoint),
		consentServiceBasicAuthCredentials: stringParam(params, "consentServiceBasicAuthCredentials", ""),
		consentServiceCACertPath:           stringParam(params, "consentServiceCACertPath", ""),
		consentServiceVerifyHostName:       boolParam(params, "consentServiceVerifyHostName", true),
		timeoutMS:                          intParam(params, "timeoutMs", 15000),
		signingKeyPath:                     stringParam(params, "signingKeyPath", ""),
		signingAlgorithm:                   stringParam(params, "signingAlgorithm", "RS512"),
		apiContext:                         stringParam(params, "apiContext", ""),
		tokenHeaders:                       stringsParam(params, "tokenHeaders", []string{"authorization", "x-forwarded-authorization"}),
		userIdClaim:                        stringParam(params, "userIdClaim", "sub"),
		clientIdClaims:                     stringsParam(params, "clientIdClaims", []string{"client_id", "azp", "sub"}),
		clientIdHeader:                     stringParam(params, "clientIdHeader", "x-wso2-client-id"),
		infoHeaderName:                     stringParam(params, "infoHeaderName", defaultInfoHeader),
	}

	for name, value := range map[string]string{
		"consentIdClaimName":                 cfg.consentIdClaimName,
		"consentServiceBaseUrl":              cfg.consentServiceBaseUrl,
		"consentServiceBasicAuthCredentials": cfg.consentServiceBasicAuthCredentials,
		"signingKeyPath":                     cfg.signingKeyPath,
	} {
		if strings.TrimSpace(value) == "" {
			return cfg, fmt.Errorf("consent-enforcement: %s is required", name)
		}
	}
	if !strings.HasPrefix(cfg.consentServiceBaseUrl, "http://") &&
		!strings.HasPrefix(cfg.consentServiceBaseUrl, "https://") {
		return cfg, fmt.Errorf("consent-enforcement: consentServiceBaseUrl must be an absolute "+
			"http(s) URL, got %q", cfg.consentServiceBaseUrl)
	}
	if !strings.HasPrefix(cfg.consentValidateEndpoint, "/") {
		return cfg, fmt.Errorf("consent-enforcement: consentValidateEndpoint must start with '/', got %q",
			cfg.consentValidateEndpoint)
	}
	if _, ok := signingAlgorithm(cfg.signingAlgorithm); !ok {
		return cfg, fmt.Errorf("consent-enforcement: unsupported signingAlgorithm %q",
			cfg.signingAlgorithm)
	}
	if cfg.timeoutMS <= 0 {
		return cfg, fmt.Errorf("consent-enforcement: timeoutMs must be positive, got %d", cfg.timeoutMS)
	}
	return cfg, nil
}

// Mode asks for the request body BUFFERED: the validation request embeds the
// body, and a modified body may come back to replace it. Buffering is
// chain-wide, so attaching this makes every policy on the route buffer.
func (p *ConsentEnforcementPolicy) Mode() policy.ProcessingMode {
	return policy.ProcessingMode{
		RequestHeaderMode:  policy.HeaderModeSkip,
		RequestBodyMode:    policy.BodyModeBuffer,
		ResponseHeaderMode: policy.HeaderModeSkip,
		ResponseBodyMode:   policy.BodyModeSkip,
	}
}

// OnRequestBody is the whole policy: build the validation request, sign it,
// call the consent service, and act on the verdict.
func (p *ConsentEnforcementPolicy) OnRequestBody(
	ctx context.Context,
	reqCtx *policy.RequestContext,
	params map[string]interface{},
) policy.RequestAction {

	slog.Info("[consent-enforcement]: policy executed", "phase", "requestBody",
		"method", reqCtx.Method, "path", reqCtx.Path)

	cfg, err := parseConfig(params)
	if err != nil {
		slog.Error("[consent-enforcement]: configuration unusable at request time", "error", err)
		return respond(failMisconfigured.raise())
	}

	action, cerr := p.enforce(ctx, reqCtx, cfg)
	if cerr != nil {
		slog.Info("[consent-enforcement]: rejecting request",
			"method", reqCtx.Method, "path", reqCtx.Path,
			"status", cerr.status, "code", cerr.code, "reason", cerr.description)
		return respond(cerr)
	}
	return action
}

func (p *ConsentEnforcementPolicy) enforce(
	ctx context.Context, reqCtx *policy.RequestContext, cfg config,
) (policy.RequestAction, *consentError) {

	// The token is taken from the DOWNSTREAM SNAPSHOT, not the live headers.
	//
	// This matters and is easy to get wrong: EVERY header-phase policy on the
	// route runs before ANY body-phase policy, so by the time this executes a
	// set-headers policy may already have replaced Authorization with the
	// gateway's own Basic credential, and jwt-auth may have moved the token to
	// x-forwarded-authorization and removed the inbound one. Reading the live
	// headers would then yield the wrong value, or none, and every request would
	// be rejected for a missing consent id. The snapshot is the client request
	// as it arrived.
	authHeader := firstTokenHeader(reqCtx, cfg)

	consentID, cerr := extractConsentID(authHeader, cfg.consentIdClaimName)
	if cerr != nil {
		return nil, cerr
	}

	body, cerr := requestBodyObject(reqCtx)
	if cerr != nil {
		return nil, cerr
	}

	claims, _ := decodeBearerClaims(authHeader)

	vr := validationRequest{
		headers:         allHeaders(reqCtx.Headers),
		body:            body,
		consentID:       consentID,
		electedResource: electedResource(reqCtx.Path, cfg.apiContext),
		resource:        reqCtx.Path,
		httpMethod:      strings.ToUpper(reqCtx.Method),
		context:         cfg.apiContext,
		userID:          claimString(claims, cfg.userIdClaim),
		clientID:        resolveClientID(reqCtx, claims, cfg),
	}

	key, err := p.keys.load(cfg.signingKeyPath)
	if err != nil {
		slog.Error("[consent-enforcement]: signing key unavailable", "error", err)
		return nil, failSigningKeyUnavailable.raise()
	}

	signed, err := signValidationRequest(vr.toClaims(), key, cfg.signingAlgorithm)
	if err != nil {
		slog.Error("[consent-enforcement]: failed to sign the validation request", "error", err)
		return nil, failRequestUnsignable.raise()
	}

	verdict, cerr := p.client.validate(ctx, cfg, signed)
	if cerr != nil {
		return nil, cerr
	}

	// A missing isValid is a service FAULT, not a denial: the service failed
	// to answer, so 500 rather than turning the caller away.
	if !verdict.isValidPresent {
		return nil, failVerdictMissing.raise()
	}

	if !verdict.isValid {
		return nil, denial(verdict)
	}

	mods := policy.UpstreamRequestModifications{}

	// modifiedPayload replaces the body when the service supplies one;
	// otherwise the inbound body is forwarded untouched (nil Body here means
	// exactly that -- passthrough).
	if len(verdict.modifiedPayload) > 0 {
		mods.Body = normalizeModifiedPayload(verdict.modifiedPayload)
		slog.Debug("[consent-enforcement]: body replaced by the consent service",
			"bytes", len(mods.Body))
	}

	if verdict.consentInfo != "" {
		mods.HeadersToSet = map[string]string{cfg.infoHeaderName: verdict.consentInfo}
	}

	slog.Debug("[consent-enforcement]: consent valid",
		"consentId", consentID, "bodyReplaced", len(verdict.modifiedPayload) > 0,
		"consentInfoAttached", verdict.consentInfo != "")

	return mods, nil
}

// denial converts a negative verdict into the client-facing error, using the
// service's own errorCode / errorMessage / httpCode.
func denial(v *validationVerdict) *consentError {
	status := v.httpCode
	if status < 400 || status > 599 {
		// httpCode is passed through as the service sends it. One that omits
		// it, or sends something unusable, would make a broken response;
		// 401 is the sane floor for "consent not valid".
		status = 401
	}
	// The code and message are the SERVICE's own, relayed as it sent them.
	// Only errorCode is this policy's, saying that the rejection came from the
	// verdict rather than from a failure to reach the service.
	code := v.errorCode
	if code == "" {
		code = failConsentDenied.code
	}
	message := v.errorMessage
	if message == "" {
		message = failConsentDenied.description
	}
	return &consentError{errorCode: failConsentDenied.errorCode,
		status: status, code: code, description: message,
		// The fault stays this policy's, not the service's: a denied consent
		// is an authorization failure whatever code the service chose for its
		// own body.
		faultCode: failConsentDenied.faultCode, faultType: failConsentDenied.faultType}
}

// normalizeModifiedPayload accepts either a JSON value or a JSON STRING holding
// JSON. Both forms mean the same thing, and without this the string form is
// forwarded upstream still quoted.
func normalizeModifiedPayload(raw json.RawMessage) []byte {
	var asString string
	if err := json.Unmarshal(raw, &asString); err == nil {
		if json.Valid([]byte(asString)) {
			return []byte(asString)
		}
	}
	return []byte(raw)
}

// requestBodyObject returns the request body as a JSON object. A bodyless
// request (GET, DELETE) yields an empty object, which is what the consent
// service expects for one.
func requestBodyObject(reqCtx *policy.RequestContext) (map[string]any, *consentError) {
	if reqCtx.Body == nil || !reqCtx.Body.Present || len(reqCtx.Body.Content) == 0 {
		return map[string]any{}, nil
	}
	var obj map[string]any
	if err := json.Unmarshal(reqCtx.Body.Content, &obj); err != nil {
		return nil, failInvalidJSONPayload.raise()
	}
	if obj == nil {
		return map[string]any{}, nil
	}
	return obj, nil
}

// resolveClientID prefers the header extract-client-id sets, falling back to
// reading the token's own claims, so this policy works with or without that
// one in front of it.
func resolveClientID(reqCtx *policy.RequestContext, claims map[string]any, cfg config) string {
	if cfg.clientIdHeader != "" {
		if v := firstHeader(reqCtx.Headers, cfg.clientIdHeader); v != "" {
			return v
		}
	}
	for _, name := range cfg.clientIdClaims {
		if s := claimString(claims, name); s != "" {
			return s
		}
	}
	return ""
}

func decodeBearerClaims(authHeader string) (map[string]any, error) {
	token := strings.TrimSpace(strings.Replace(authHeader, "Bearer ", "", 1))
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, fmt.Errorf("not a JWT")
	}
	return decodeJWTSegment(parts[1])
}

func claimString(claims map[string]any, name string) string {
	if claims == nil || name == "" {
		return ""
	}
	if v, ok := claims[name]; ok {
		if s, ok := v.(string); ok {
			return strings.TrimSpace(s)
		}
	}
	return ""
}

// firstTokenHeader returns the first configured header carrying a value,
// preferring the downstream snapshot and falling back to the live headers when
// the gateway supplied no snapshot.
func firstTokenHeader(reqCtx *policy.RequestContext, cfg config) string {
	for _, source := range []*policy.Headers{reqCtx.DownstreamHeaders(), reqCtx.Headers} {
		for _, name := range cfg.tokenHeaders {
			if v := firstHeader(source, name); v != "" {
				return v
			}
		}
	}
	return ""
}

func firstHeader(h *policy.Headers, name string) string {
	v := h.Get(name)
	if len(v) == 0 {
		return ""
	}
	return v[0]
}

// allHeaders flattens the request headers for the validation request's
// "headers" object sent to the consent service.
func allHeaders(h *policy.Headers) map[string]string {
	out := map[string]string{}
	h.Iterate(func(name string, values []string) {
		if len(values) > 0 {
			out[name] = values[0]
		}
	})
	return out
}

// respond renders the rejection and declares it to the gateway.
//
// Without the declaration the analytics event carries a bare status code and
// the API's fault policies never run for the rejection. Code is the SDK
// constant the catalogue entry chose, so the rejection lands in the category
// the failure actually belongs to; Message is the same client-safe sentence
// the body already carries, and the CSE code goes to Description, which
// reaches fault policies and analytics but never the client. Policy is left
// unset: the gateway fills it in.
func respond(e *consentError) policy.ImmediateResponse {
	return policy.ImmediateResponse{
		StatusCode: e.status,
		Headers:    map[string]string{"content-type": "application/json"},
		Body:       e.errorBody(),
		IsFault:    true,
		Fault: &policy.FaultDetails{
			Code:        e.faultCode,
			Type:        e.faultType,
			Direction:   policy.DirectionRequest,
			Message:     e.description,
			Description: e.errorCode,
		},
	}
}
