/*
 * Copyright (c) 2026, WSO2 LLC. (http://www.wso2.com) All Rights Reserved.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

/*
 * hmac-validator policy — inbound HMAC signature validation for WSO2 API Platform.
 *
 * Validates an HMAC-SHA256 (or SHA-512) signature supplied by the client on each
 * request. The client computes HMAC over a canonical string and sends the base64-
 * (or hex-) encoded digest in a configurable request header. The gateway recomputes
 * the same HMAC using the secondary key resolved from the configured key map and
 * rejects the request (HTTP 401) when the signatures do not match.
 *
 * Key lookup follows a two-level indirection pattern: the client names its primary
 * key in a header (keyHeader); the gateway maps that name to a secondary (signing)
 * key from the configured keys array. Multiple keys can be active simultaneously,
 * enabling an overlap period where old and new secrets are both accepted while
 * clients migrate — once complete, remove the old entry and redeploy.
 *
 * Canonical string construction is controlled by the signedContent parameter — an
 * ordered list of tokens whose resolved values are joined with delimiter (default ""
 * — direct concatenation, no separator) to form the message passed to HMAC:
 *
 *   body             raw request body bytes (empty string for bodyless requests)
 *   body-length      decimal byte-length of the body ("0" when body is absent)
 *   method           uppercase HTTP method (GET, POST, …)
 *   path             request path without query string
 *   query            raw query string (empty string when absent)
 *   header:<name>    first value of a named request header (empty string if absent)
 *   request-id       gateway-generated per-request correlation ID
 *
 * All security-critical values — the key name, signature, Content-Type (for the
 * allowedContentTypes check), nonce, and all header:<name> tokens — are read
 * from the downstream (pre-mutation) request snapshot. An earlier policy (e.g.
 * set-headers adding Content-Type: application/json) cannot bypass the CT
 * whitelist or forge a signing input by mutating live headers. method, path,
 * and query are also read from the same snapshot.
 *
 * IMPORTANT — policy ordering:
 *   • hmac-validator must run BEFORE any policy that modifies the request body,
 *     because body bytes are signed and body-length is derived from them.
 *   • hmac-validator must run BEFORE any policy that modifies signed headers.
 *     All inputs are read from the downstream snapshot, so post-validator
 *     header changes do not affect validation, but pre-validator changes are
 *     already committed to the downstream snapshot and will cause mismatches.
 *
 * Default signedContent:
 *   ["body", "header:Content-Type", "body-length", "header:X-Request-Id"]
 *
 * The body-length token computes the byte length of the body from the buffered
 * content (len(body) in Go), NOT from the Content-Length header. This matches
 * how other HMAC implementations compute body length (e.g. Buffer.byteLength
 * in Node.js). JavaScript body.length and bash ${#body} count characters, not
 * bytes, and produce wrong results for non-ASCII bodies.
 *
 * Example canonical string with default signedContent and an empty delimiter:
 *
 *   {"amount":100}application/json14abcdef-1234-5678-90ab-cdef01234567
 *
 * The client must construct the identical string in the same order and encode
 * the HMAC digest as base64 (default) or hex before placing it in signatureHeader.
 *
 * Optional replay-window enforcement (nonceHeader + replayWindow): after HMAC
 * passes, the gateway checks whether the nonce header value was already seen within
 * replayWindow seconds (default 300s). The gateway's own clock manages the window —
 * the client sends no timestamp. The nonce header must appear in signedContent so
 * that an attacker cannot substitute a fresh nonce on a captured request. The check
 * is enforced at deploy time and an error is returned if the nonce header is missing
 * from signedContent.
 *
 * NOTE: the nonce cache is per-pod. In a horizontally scaled gateway (multiple
 * replicas), a captured request replayed on a different pod within the window is
 * not detected. For complete replay prevention across replicas, also deduplicate
 * nonces at the backend.
 */

package hmacvalidator

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"hash"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	policy "github.com/wso2/api-platform/sdk/core/policy/v1alpha2"
)

const (
	defaultSignatureHeader = "x-signature"
	defaultKeyHeader       = "key"
	defaultAlgorithm       = "sha256"
	defaultEncoding        = "base64"
	defaultDelimiter       = ""
	defaultReplayWindow    = 300 // seconds (5 minutes)

	tokenBody          = "body"
	tokenBodyLength    = "body-length"
	tokenBodyHash      = "body-hash" // hex(sha256|sha512(body)) — matches the HMAC algorithm
	tokenMethod        = "method"
	tokenPath          = "path"
	tokenQuery         = "query" // full raw query string
	tokenRequestID     = "request-id"
	tokenHeaderPfx     = "header:"
	tokenQueryParamPfx = "query-param:" // individual query parameter value
)

// PolicyConfig holds resolved (deploy-time) configuration.
type PolicyConfig struct {
	KeyMap              map[string][]byte   // primary key name → decoded secret bytes
	SignatureHeader     string              // header containing client's HMAC digest (lowercase)
	KeyHeader           string              // header containing client's primary key name (lowercase)
	Algorithm           string              // "sha256" or "sha512"
	Encoding            string              // "base64" or "hex"
	SignedContent       []string            // ordered list of content tokens
	Delimiter           string              // string used to join signed-content components
	AllowedContentTypes map[string]struct{} // normalized CT whitelist; nil = any CT accepted
	SignaturePrefix     string              // literal prefix to strip from signature value before decode (e.g. "sha256=")
	AutoSelectKey       bool                // try all configured keys; no keyHeader required
	NonceHeader         string              // header containing per-request nonce; "" = replay check disabled
	ReplayWindow        int                 // seconds to remember nonces (default 300)
	KeyIdentities       map[string]string   // primary key name → hex(sha256(decoded secret)); used as replay cache identity
}

// nonce cache — package-level so it is shared across all policy instances and
// persists for the lifetime of the gateway pod. Entries are keyed by nonce value
// and expire after the configured replay window.
var (
	_nonceCache  sync.Map      // key: string nonce → value: time.Time expiry
	_nonceOnce   sync.Once     // ensures the background cleaner starts exactly once
	_instanceSeq atomic.Uint64 // monotonically increasing; each GetPolicy call gets a unique ID
)

// ensureNonceCleaner starts a background goroutine that evicts expired nonces.
// Called at GetPolicy time; runs at most once per process.
func ensureNonceCleaner() {
	_nonceOnce.Do(func() {
		go func() {
			ticker := time.NewTicker(60 * time.Second)
			defer ticker.Stop()
			for range ticker.C {
				now := time.Now()
				_nonceCache.Range(func(k, v any) bool {
					if now.After(v.(time.Time)) {
						_nonceCache.Delete(k)
					}
					return true
				})
			}
		}()
	})
}

// checkAndRecordNonce rejects the request when the nonce was already seen within
// the replay window. On first sight, records the nonce with expiry = now+window.
// If the stored entry has already expired, it is replaced and the request is accepted.
func checkAndRecordNonce(cacheKey string, window time.Duration) error {
	expiry := time.Now().Add(window)
	for {
		actual, loaded := _nonceCache.LoadOrStore(cacheKey, expiry)
		if !loaded {
			return nil // first sight; recorded
		}
		// Nonce is in the cache. If the stored entry has expired, replace it.
		if time.Now().Before(actual.(time.Time)) {
			return fmt.Errorf("replay detected: nonce already used within the replay window")
		}
		// Use CompareAndSwap so that a concurrent goroutine that races on the same
		// expired nonce and replaces it first causes us to loop and re-evaluate.
		if _nonceCache.CompareAndSwap(cacheKey, actual, expiry) {
			return nil
		}
	}
}

// HmacValidatorPolicy validates HMAC signatures on inbound requests.
type HmacValidatorPolicy struct {
	cfg        PolicyConfig
	instanceID string // unique per GetPolicy call; used to scope the nonce cache key
}

// GetPolicy is the v1alpha2 factory entry point.
func GetPolicy(
	metadata policy.PolicyMetadata,
	params map[string]interface{},
) (policy.Policy, error) {
	cfg := PolicyConfig{
		KeyMap:          make(map[string][]byte),
		SignatureHeader: defaultSignatureHeader,
		KeyHeader:       defaultKeyHeader,
		Algorithm:       defaultAlgorithm,
		Encoding:        defaultEncoding,
		SignedContent:   []string{tokenBody, "header:Content-Type", tokenBodyLength, "header:X-Request-Id"},
		Delimiter:       defaultDelimiter,
	}

	// Parse keys array: [{name: "primary-key-name", secret: "secondary-secret"}, ...]
	raw, ok := params["keys"]
	if !ok {
		return nil, fmt.Errorf("hmac-validator: 'keys' parameter is required")
	}
	slice, ok := raw.([]interface{})
	if !ok || len(slice) == 0 {
		return nil, fmt.Errorf("hmac-validator: 'keys' must be a non-empty array")
	}
	for i, item := range slice {
		entry, ok := item.(map[string]interface{})
		if !ok {
			return nil, fmt.Errorf("hmac-validator: 'keys[%d]' must be an object with 'name' and 'secret'", i)
		}
		name, _ := entry["name"].(string)
		secret, _ := entry["secret"].(string)
		if strings.TrimSpace(name) == "" {
			return nil, fmt.Errorf("hmac-validator: 'keys[%d].name' is required", i)
		}
		if strings.TrimSpace(secret) == "" {
			return nil, fmt.Errorf("hmac-validator: 'keys[%d].secret' is required", i)
		}
		secretBytes, err := decodeSecret(strings.TrimSpace(secret), entry["secretEncoding"])
		if err != nil {
			return nil, fmt.Errorf("hmac-validator: 'keys[%d].secret': %w", i, err)
		}
		cfg.KeyMap[strings.TrimSpace(name)] = secretBytes
	}

	if v, _ := params["signatureHeader"].(string); strings.TrimSpace(v) != "" {
		cfg.SignatureHeader = strings.ToLower(strings.TrimSpace(v))
	}
	if v, _ := params["keyHeader"].(string); strings.TrimSpace(v) != "" {
		cfg.KeyHeader = strings.ToLower(strings.TrimSpace(v))
	}
	if v, _ := params["algorithm"].(string); v == "sha512" {
		cfg.Algorithm = "sha512"
	}
	if v, _ := params["encoding"].(string); v == "hex" {
		cfg.Encoding = "hex"
	}
	if v, ok := params["delimiter"].(string); ok {
		cfg.Delimiter = v
	}
	if rawSC, ok := params["signedContent"]; ok {
		tokens, err := parseSignedContent(rawSC)
		if err != nil {
			return nil, fmt.Errorf("hmac-validator: invalid signedContent: %w", err)
		}
		cfg.SignedContent = tokens
	}

	if rawACT, ok := params["allowedContentTypes"]; ok {
		slice, _ := rawACT.([]interface{})
		if len(slice) > 0 {
			cfg.AllowedContentTypes = make(map[string]struct{}, len(slice))
			for i, v := range slice {
				s, ok := v.(string)
				if !ok {
					return nil, fmt.Errorf("hmac-validator: allowedContentTypes[%d] must be a string", i)
				}
				n := normContentType(s)
				if n == "" {
					return nil, fmt.Errorf("hmac-validator: allowedContentTypes[%d] must not be empty", i)
				}
				cfg.AllowedContentTypes[n] = struct{}{}
			}
		}
	}

	if v, _ := params["signaturePrefix"].(string); v != "" {
		cfg.SignaturePrefix = v
	}
	if v, ok := params["autoSelectKey"].(bool); ok && v {
		cfg.AutoSelectKey = true
	}

	if v, _ := params["nonceHeader"].(string); strings.TrimSpace(v) != "" {
		cfg.NonceHeader = strings.ToLower(strings.TrimSpace(v))
		cfg.ReplayWindow = defaultReplayWindow
	}
	if cfg.NonceHeader != "" {
		if v, ok := params["replayWindow"].(float64); ok && v > 0 {
			cfg.ReplayWindow = int(v)
		}
		// Enforce that the nonce header is signed: an unsigned nonce can be swapped
		// on a captured request to bypass replay detection.
		expectedToken := tokenHeaderPfx + cfg.NonceHeader
		signed := false
		for _, t := range cfg.SignedContent {
			if strings.EqualFold(t, expectedToken) {
				signed = true
				break
			}
		}
		if !signed {
			return nil, fmt.Errorf(
				"hmac-validator: nonceHeader %q must appear in signedContent as %q — "+
					"an unsigned nonce can be replaced on a replayed request to bypass detection",
				cfg.NonceHeader, expectedToken,
			)
		}
		ensureNonceCleaner()
	}

	// Generate a stable per-secret identity map for scoped replay cache keys.
	// Equal decoded secrets share one identity so nonces cannot be bypassed by switching key names.
	keyIdentities := make(map[string]string, len(cfg.KeyMap))
	for name, secret := range cfg.KeyMap {
		h := sha256.Sum256(secret)
		keyIdentities[name] = hex.EncodeToString(h[:])
	}
	cfg.KeyIdentities = keyIdentities

	// Use a process-wide atomic counter as the instance ID — unlike a pointer address,
	// this cannot be reused after garbage collection while nonce entries are still live.
	instID := fmt.Sprintf("%d", _instanceSeq.Add(1))
	return &HmacValidatorPolicy{cfg: cfg, instanceID: instID}, nil
}

// parseSignedContent validates and returns the slice of content tokens.
func parseSignedContent(raw interface{}) ([]string, error) {
	slice, ok := raw.([]interface{})
	if !ok {
		return nil, fmt.Errorf("must be an array of strings")
	}
	if len(slice) == 0 {
		return nil, fmt.Errorf("must contain at least one token")
	}
	tokens := make([]string, 0, len(slice))
	for i, v := range slice {
		s, ok := v.(string)
		if !ok {
			return nil, fmt.Errorf("element %d is not a string", i)
		}
		s = strings.TrimSpace(s)
		switch {
		case s == tokenBody, s == tokenBodyLength, s == tokenBodyHash,
			s == tokenMethod, s == tokenPath, s == tokenQuery, s == tokenRequestID:
			// valid built-in token
		case strings.HasPrefix(s, tokenHeaderPfx):
			if strings.TrimSpace(strings.TrimPrefix(s, tokenHeaderPfx)) == "" {
				return nil, fmt.Errorf("element %d: header name must not be empty in %q", i, s)
			}
		case strings.HasPrefix(s, tokenQueryParamPfx):
			if strings.TrimSpace(strings.TrimPrefix(s, tokenQueryParamPfx)) == "" {
				return nil, fmt.Errorf("element %d: query param name must not be empty in %q", i, s)
			}
		default:
			return nil, fmt.Errorf(
				"element %d: unknown token %q (valid: body, body-length, body-hash, method, path, query, request-id, header:<name>, query-param:<name>)",
				i, s,
			)
		}
		tokens = append(tokens, s)
	}
	return tokens, nil
}

// Mode — buffer the request body so OnRequestBody receives the full payload.
func (p *HmacValidatorPolicy) Mode() policy.ProcessingMode {
	return policy.ProcessingMode{
		RequestHeaderMode:  policy.HeaderModeSkip,
		RequestBodyMode:    policy.BodyModeBuffer,
		ResponseHeaderMode: policy.HeaderModeSkip,
		ResponseBodyMode:   policy.BodyModeSkip,
	}
}

// OnRequestBody validates the HMAC signature on the buffered request.
func (p *HmacValidatorPolicy) OnRequestBody(
	ctx context.Context,
	reqCtx *policy.RequestContext,
	params map[string]interface{},
) policy.RequestAction {
	if reqCtx == nil {
		slog.Error("hmac-validator: nil request context, denying request")
		return internalServerErrorResponse("internal error: nil request context")
	}

	// All security-critical reads use the downstream (pre-mutation) snapshot so that
	// an earlier policy modifying live headers cannot bypass validation.
	downstream := reqCtx.DownstreamRequest()

	// In autoSelectKey mode, the keyHeader is not required — the policy tries every
	// configured key after building the canonical string. In normal mode, the client
	// must name its key in keyHeader and that name is used to look up the secret.
	var primaryKeyName string
	var secondaryKey []byte
	if !p.cfg.AutoSelectKey {
		if vals := downstream.Headers.Get(p.cfg.KeyHeader); len(vals) > 0 {
			primaryKeyName = strings.TrimSpace(vals[0])
		}
		if primaryKeyName == "" {
			slog.Debug("hmac-validator: missing key header", "header", p.cfg.KeyHeader)
			return unauthorizedResponse(fmt.Sprintf("missing '%s' header", p.cfg.KeyHeader))
		}
		var found bool
		secondaryKey, found = p.cfg.KeyMap[primaryKeyName]
		if !found {
			slog.Debug("hmac-validator: unknown key name", "keyName", primaryKeyName)
			return unauthorizedResponse("unknown key")
		}
	}

	// Validate Content-Type against whitelist (closes canonical-string collision attacks).
	// Enforced whenever a Content-Type header is present — even on requests with an empty body,
	// because the CT value is still included in the canonical string and limits ambiguity.
	// Skipped only when no Content-Type header is sent at all (e.g. a bodyless GET with no CT).
	bodyPresent := reqCtx.Body != nil && reqCtx.Body.Present && len(reqCtx.Body.Content) > 0
	if len(p.cfg.AllowedContentTypes) > 0 {
		ctVals := downstream.Headers.Get("content-type")
		if len(ctVals) > 0 {
			ctHeader := ctVals[0]
			if _, ok := p.cfg.AllowedContentTypes[normContentType(ctHeader)]; !ok {
				slog.Debug("hmac-validator: content-type not in allowedContentTypes", "contentType", ctHeader)
				return unsupportedMediaTypeResponse(ctHeader)
			}
		}
	}
	_ = bodyPresent // still used below for body byte collection

	// Read client's signature from signatureHeader.
	clientSig := ""
	if vals := downstream.Headers.Get(p.cfg.SignatureHeader); len(vals) > 0 {
		clientSig = strings.TrimSpace(vals[0])
	}
	if clientSig == "" {
		slog.Debug("hmac-validator: missing signature header", "header", p.cfg.SignatureHeader)
		return unauthorizedResponse(fmt.Sprintf("missing '%s' header", p.cfg.SignatureHeader))
	}

	// Strip a literal signature prefix before decoding (e.g. GitHub/Stripe "sha256=").
	if p.cfg.SignaturePrefix != "" {
		if !strings.HasPrefix(clientSig, p.cfg.SignaturePrefix) {
			slog.Debug("hmac-validator: signature missing expected prefix", "prefix", p.cfg.SignaturePrefix)
			return unauthorizedResponse("invalid signature format")
		}
		clientSig = clientSig[len(p.cfg.SignaturePrefix):]
	}

	// Collect body bytes.
	var body []byte
	if reqCtx.Body != nil && reqCtx.Body.Present {
		body = reqCtx.Body.Content
	}

	requestID := ""
	if reqCtx.SharedContext != nil {
		requestID = reqCtx.SharedContext.RequestID
	}

	// Build canonical string from configured tokens.
	components := make([]string, 0, len(p.cfg.SignedContent))
	for _, token := range p.cfg.SignedContent {
		switch {
		case token == tokenBody:
			components = append(components, string(body))
		case token == tokenBodyLength:
			components = append(components, strconv.Itoa(len(body)))
		case token == tokenBodyHash:
			components = append(components, computeBodyHash(p.cfg.Algorithm, body))
		case token == tokenMethod:
			components = append(components, strings.ToUpper(downstream.Method))
		case token == tokenPath:
			components = append(components, splitPath(downstream.Path))
		case token == tokenQuery:
			components = append(components, splitQuery(downstream.Path))
		case token == tokenRequestID:
			components = append(components, requestID)
		case strings.HasPrefix(token, tokenHeaderPfx):
			name := strings.TrimPrefix(token, tokenHeaderPfx)
			val := ""
			if vals := downstream.Headers.Get(name); len(vals) > 0 {
				val = vals[0]
			}
			components = append(components, val)
		case strings.HasPrefix(token, tokenQueryParamPfx):
			paramName := strings.TrimPrefix(token, tokenQueryParamPfx)
			val, isDup := getQueryParam(downstream.Path, paramName)
			if isDup {
				slog.Debug("hmac-validator: signed query parameter has multiple values", "param", paramName)
				return unauthorizedResponse(fmt.Sprintf("query parameter '%s' must not appear more than once", paramName))
			}
			components = append(components, val)
		}
	}

	canonical := strings.Join(components, p.cfg.Delimiter)

	// Decode client's signature to raw bytes for constant-time comparison.
	clientBytes, decodeErr := decodeEncodedSig(clientSig, p.cfg.Encoding)
	if decodeErr != nil {
		slog.Debug("hmac-validator: invalid signature encoding", "error", decodeErr)
		return unauthorizedResponse("invalid signature encoding")
	}

	// In autoSelectKey mode, try every configured key and accept the first match
	// (webhook pattern: the sender doesn't name its key; the gateway tries all).
	if p.cfg.AutoSelectKey {
		matched := false
		for name, key := range p.cfg.KeyMap {
			computed := computeHMACBytes(p.cfg.Algorithm, key, []byte(canonical))
			if hmac.Equal(computed, clientBytes) {
				primaryKeyName = name
				secondaryKey = key
				matched = true
				break
			}
		}
		if !matched {
			slog.Debug("hmac-validator: signature mismatch (autoSelectKey — all keys tried)",
				"algorithm", p.cfg.Algorithm,
				"signedContent", p.cfg.SignedContent,
				"canonicalLen", len(canonical),
			)
			return unauthorizedResponse("signature mismatch")
		}
	} else {
		// Normal single-key path.
		computed := computeHMACBytes(p.cfg.Algorithm, secondaryKey, []byte(canonical))
		if !hmac.Equal(computed, clientBytes) {
			slog.Debug("hmac-validator: signature mismatch",
				"keyName", primaryKeyName,
				"algorithm", p.cfg.Algorithm,
				"signedContent", p.cfg.SignedContent,
				"canonicalLen", len(canonical),
			)
			return unauthorizedResponse("signature mismatch")
		}
	}

	slog.Debug("hmac-validator: signature valid",
		"keyName", primaryKeyName,
		"algorithm", p.cfg.Algorithm,
	)

	// Replay-window check — runs AFTER HMAC so only authenticated callers reach this
	// point (prevents unauthenticated probing of the nonce cache).
	// The gateway uses its own clock to manage the nonce cache; the client sends no
	// timestamp. The nonce header MUST be in signedContent (enforced at GetPolicy
	// time) so an attacker cannot swap the nonce on a captured request.
	if p.cfg.NonceHeader != "" {
		nonce := ""
		if vals := downstream.Headers.Get(p.cfg.NonceHeader); len(vals) > 0 {
			nonce = strings.TrimSpace(vals[0])
		}
		if nonce == "" {
			slog.Debug("hmac-validator: missing nonce header", "header", p.cfg.NonceHeader)
			return unauthorizedResponse(fmt.Sprintf("missing '%s' header", p.cfg.NonceHeader))
		}
		window := time.Duration(p.cfg.ReplayWindow) * time.Second
		secretID := p.cfg.KeyIdentities[primaryKeyName]
		cacheKey := p.instanceID + "\x00" + secretID + "\x00" + nonce
		if err := checkAndRecordNonce(cacheKey, window); err != nil {
			slog.Debug("hmac-validator: replay detected", "nonce", nonce)
			return unauthorizedResponse(err.Error())
		}
	}

	return policy.UpstreamRequestModifications{}
}

// internalServerErrorResponse returns a JSON 500 that short-circuits the request (fail-closed).
func internalServerErrorResponse(detail string) policy.RequestAction {
	body, _ := json.Marshal(map[string]string{
		"error":   "internal_error",
		"message": detail,
	})
	return policy.ImmediateResponse{
		StatusCode: http.StatusInternalServerError,
		Headers: map[string]string{
			"Content-Type": "application/json",
		},
		Body:    body,
		IsFault: true,
		Fault: &policy.FaultDetails{
			Code:      policy.FaultCodeMediationFailed,
			Type:      policy.FaultTypeMediation,
			Direction: policy.DirectionRequest,
			Message:   "Internal error while validating the request.",
		},
	}
}

// unauthorizedResponse returns a JSON 401 that short-circuits the request.
func unauthorizedResponse(detail string) policy.RequestAction {
	body, _ := json.Marshal(map[string]string{
		"error":   "unauthorized",
		"message": "Unauthorized: " + detail,
	})
	return policy.ImmediateResponse{
		StatusCode: http.StatusUnauthorized,
		Headers: map[string]string{
			"Content-Type": "application/json",
		},
		Body:    body,
		IsFault: true,
		Fault: &policy.FaultDetails{
			Code:      policy.FaultCodeAuthInvalidCredentials,
			Type:      policy.FaultTypeAuthentication,
			Direction: policy.DirectionRequest,
			Message:   "HMAC signature validation failed.",
		},
	}
}

// unsupportedMediaTypeResponse returns a JSON 415 when Content-Type is not in allowedContentTypes.
func unsupportedMediaTypeResponse(ct string) policy.RequestAction {
	body, _ := json.Marshal(map[string]string{
		"error":   "unsupported_media_type",
		"message": "Content-Type not allowed: " + ct,
	})
	return policy.ImmediateResponse{
		StatusCode: http.StatusUnsupportedMediaType,
		Headers: map[string]string{
			"Content-Type": "application/json",
		},
		Body:    body,
		IsFault: true,
		Fault: &policy.FaultDetails{
			Code:      policy.FaultCodeInvalidRequestBody,
			Type:      policy.FaultTypeValidation,
			Direction: policy.DirectionRequest,
			Message:   "Content-Type is not permitted for this API.",
		},
	}
}

// normContentType strips parameters (e.g. "; charset=utf-8") and lowercases.
func normContentType(ct string) string {
	if idx := strings.IndexByte(ct, ';'); idx >= 0 {
		ct = ct[:idx]
	}
	return strings.TrimSpace(strings.ToLower(ct))
}

// decodeSecret decodes the raw secret string according to the optional secretEncoding value.
// Supported encodings: "utf8" (default, raw bytes), "base64" (standard or URL-safe), "hex".
func decodeSecret(secret string, encodingRaw interface{}) ([]byte, error) {
	enc := strings.ToLower(strings.TrimSpace(fmt.Sprintf("%v", encodingRaw)))
	if encodingRaw == nil {
		enc = ""
	}
	switch enc {
	case "base64":
		b, err := base64.StdEncoding.DecodeString(secret)
		if err != nil {
			b, err = base64.URLEncoding.DecodeString(secret)
		}
		if err != nil {
			return nil, fmt.Errorf("invalid base64 encoding: %w", err)
		}
		return b, nil
	case "hex":
		b, err := hex.DecodeString(secret)
		if err != nil {
			return nil, fmt.Errorf("invalid hex encoding: %w", err)
		}
		return b, nil
	default: // "utf8" or empty → raw UTF-8 bytes
		return []byte(secret), nil
	}
}

// splitPath returns the path component (without query string) from a raw path+query string.
func splitPath(rawPath string) string {
	p, _, _ := strings.Cut(rawPath, "?")
	return p
}

// splitQuery returns the raw query string (without leading "?") from a path+query string.
func splitQuery(rawPath string) string {
	if u, err := url.Parse(rawPath); err == nil {
		return u.RawQuery
	}
	if idx := strings.IndexByte(rawPath, '?'); idx >= 0 {
		return rawPath[idx+1:]
	}
	return ""
}

// computeHMACBytes computes HMAC-SHA256 or HMAC-SHA512 and returns raw bytes.
func computeHMACBytes(algorithm string, secret, message []byte) []byte {
	var h hash.Hash
	switch algorithm {
	case "sha512":
		h = hmac.New(sha512.New, secret)
	default:
		h = hmac.New(sha256.New, secret)
	}
	h.Write(message)
	return h.Sum(nil)
}

// computeBodyHash returns hex(sha256|sha512(body)), using the same algorithm as the HMAC.
// This is the body-hash token: it lets the client sign a hash of the body rather than the
// raw body, which is useful when the body is large or when the signing string must be a
// fixed-length representation (e.g. HTTP Signatures).
func computeBodyHash(algorithm string, body []byte) string {
	var h hash.Hash
	switch algorithm {
	case "sha512":
		h = sha512.New()
	default:
		h = sha256.New()
	}
	h.Write(body)
	return hex.EncodeToString(h.Sum(nil))
}

// decodeEncodedSig decodes the client's signature value according to encoding ("base64" or "hex").
// For base64, both standard and URL-safe encodings are tried.
func decodeEncodedSig(sig, encoding string) ([]byte, error) {
	switch encoding {
	case "hex":
		return hex.DecodeString(sig)
	default: // "base64"
		b, err := base64.StdEncoding.DecodeString(sig)
		if err != nil {
			b, err = base64.URLEncoding.DecodeString(sig)
		}
		return b, err
	}
}

// getQueryParam returns the value of a named query parameter.
// When url.ParseQuery reports an error (e.g. a semicolon in the query string),
// the partial results are still used — Go 1.17+ returns an error for semicolons
// but continues parsing the remaining key=value pairs.
// Returns ("", false) when the parameter is absent; (value, false) when it
// appears exactly once; ("", true) when it appears more than once (caller should
// reject the request — signing only the first value would allow an attacker to
// inject additional values that many frameworks interpret as the authoritative one).
func getQueryParam(rawPath, name string) (string, bool) {
	var rawQuery string
	if idx := strings.IndexByte(rawPath, '?'); idx >= 0 {
		rawQuery = rawPath[idx+1:]
	}
	vals, _ := url.ParseQuery(rawQuery) // ignore error; use partial results
	vs := vals[name]
	switch len(vs) {
	case 0:
		return "", false
	case 1:
		return vs[0], false
	default:
		return "", true // duplicate
	}
}
