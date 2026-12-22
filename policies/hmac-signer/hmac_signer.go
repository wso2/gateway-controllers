/*
 * hmac-signer policy — gateway-side HMAC signing for WSO2 API Platform.
 *
 * Computes an HMAC-SHA256 (or SHA-512) signature over a configurable canonical
 * string built from request components and injects the result as a header on the
 * upstream request. The backend recomputes the HMAC with the shared secret and
 * rejects requests whose signatures do not match.
 *
 * Signed content is controlled by the signedContent parameter — an ordered list
 * of tokens whose resolved values are joined with delimiter (default "\n") to
 * form the message passed to HMAC:
 *
 *   body             raw request body bytes (empty string for bodyless requests)
 *   method           uppercase HTTP method (GET, POST, …)
 *   path             request path without query string
 *   query            raw query string (empty string when absent)
 *   header:<name>    first value of a named request header (empty string if absent)
 *   request-id       gateway-generated per-request correlation ID
 *
 * Default signedContent is ["body"], which preserves the original behaviour.
 *
 * Method, path, and query are taken from the downstream (pre-mutation) snapshot.
 * Header values are taken from the live request (after earlier policies have run),
 * so the signature covers what the backend actually receives — including headers
 * the gateway sets, such as a subscription plan or a billing customer ID.
 *
 * Example canonical string for signedContent: [method, path, body], delimiter "\n":
 *
 *   POST\n/api/orders\n{"amount":100}
 *
 * The backend must reconstruct the same string in the same order.
 */

package hmacsigner

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"hash"
	"log/slog"
	"net/url"
	"strings"

	policy "github.com/wso2/api-platform/sdk/core/policy/v1alpha2"
)

const (
	defaultOutputHeader = "x-signature"
	defaultAlgorithm    = "sha256"
	defaultEncoding     = "hex"
	defaultDelimiter    = "\n"

	tokenBody      = "body"
	tokenMethod    = "method"
	tokenPath      = "path"
	tokenQuery     = "query"
	tokenRequestID = "request-id"
	tokenHeaderPfx = "header:"
)

// PolicyConfig holds resolved (deploy-time) configuration.
type PolicyConfig struct {
	Secret        string   // shared HMAC key from gateway secret store
	OutputHeader  string   // header written to the upstream request (always lowercase)
	Algorithm     string   // "sha256" or "sha512"
	Encoding      string   // "hex" or "base64"
	SignedContent []string // ordered list of content tokens (default: ["body"])
	Delimiter     string   // string used to join signed-content components (default: "\n")
}

// HmacSignerPolicy computes HMAC over a configurable set of request components
// using a gateway-managed signing key and injects the result as a header on the
// upstream request.
type HmacSignerPolicy struct {
	cfg PolicyConfig
}

// GetPolicy is the v1alpha2 factory entry point.
func GetPolicy(
	metadata policy.PolicyMetadata,
	params map[string]interface{},
) (policy.Policy, error) {
	secret, _ := params["secret"].(string)
	if strings.TrimSpace(secret) == "" {
		return nil, fmt.Errorf("hmac-signer: 'secret' parameter is required")
	}

	cfg := PolicyConfig{
		Secret:        secret,
		OutputHeader:  defaultOutputHeader,
		Algorithm:     defaultAlgorithm,
		Encoding:      defaultEncoding,
		SignedContent: []string{tokenBody},
		Delimiter:     defaultDelimiter,
	}

	if v, _ := params["outputHeader"].(string); strings.TrimSpace(v) != "" {
		cfg.OutputHeader = strings.ToLower(strings.TrimSpace(v))
	}
	if v, _ := params["algorithm"].(string); v == "sha512" {
		cfg.Algorithm = "sha512"
	}
	if v, _ := params["encoding"].(string); v == "base64" {
		cfg.Encoding = "base64"
	}
	if v, ok := params["delimiter"].(string); ok {
		cfg.Delimiter = v
	}
	if raw, ok := params["signedContent"]; ok {
		tokens, err := parseSignedContent(raw)
		if err != nil {
			return nil, fmt.Errorf("hmac-signer: invalid signedContent: %w", err)
		}
		cfg.SignedContent = tokens
	}

	// Signing the output header itself is self-defeating: the policy overwrites that header
	// after signing, so the backend receives a value the signer never covered.
	for _, token := range cfg.SignedContent {
		if strings.HasPrefix(token, tokenHeaderPfx) {
			name := strings.ToLower(strings.TrimPrefix(token, tokenHeaderPfx))
			if name == cfg.OutputHeader {
				return nil, fmt.Errorf(
					"hmac-signer: signedContent token %q names the output header %q — "+
						"the policy overwrites that header after signing, so the backend "+
						"cannot verify it; use a different header name for the signature",
					token, cfg.OutputHeader,
				)
			}
		}
	}

	// An empty delimiter with more than one signed component produces ambiguous canonical
	// strings: bytes can be moved across a component boundary without changing the joined
	// result, so a valid signature for one request also verifies a different one.
	if cfg.Delimiter == "" && len(cfg.SignedContent) > 1 {
		return nil, fmt.Errorf(
			"hmac-signer: delimiter must not be empty when more than one component is signed " +
				"(use a delimiter such as \"\\n\" or \"|\" to keep component boundaries unambiguous)",
		)
	}

	return &HmacSignerPolicy{cfg: cfg}, nil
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
		case s == tokenBody, s == tokenMethod, s == tokenPath,
			s == tokenQuery, s == tokenRequestID:
			// valid built-in token
		case strings.HasPrefix(s, tokenHeaderPfx):
			name := strings.TrimPrefix(s, tokenHeaderPfx)
			if strings.TrimSpace(name) == "" {
				return nil, fmt.Errorf("element %d: header name must not be empty in %q", i, s)
			}
		default:
			return nil, fmt.Errorf(
				"element %d: unknown token %q (valid tokens: body, method, path, query, request-id, header:<name>)",
				i, s,
			)
		}
		tokens = append(tokens, s)
	}
	return tokens, nil
}

// Mode — always buffer the request body so OnRequestBody is invoked with the
// full request context (headers, method, path, body) available.
func (p *HmacSignerPolicy) Mode() policy.ProcessingMode {
	return policy.ProcessingMode{
		RequestHeaderMode:  policy.HeaderModeSkip,
		RequestBodyMode:    policy.BodyModeBuffer,
		ResponseHeaderMode: policy.HeaderModeSkip,
		ResponseBodyMode:   policy.BodyModeSkip,
	}
}

// OnRequestBody computes HMAC over the canonical string built from the
// configured signedContent tokens and sets the output header on the upstream request.
func (p *HmacSignerPolicy) OnRequestBody(
	ctx context.Context,
	reqCtx *policy.RequestContext,
	params map[string]interface{},
) policy.RequestAction {
	if reqCtx == nil {
		slog.Warn("hmac-signer: nil request context, passing through")
		return policy.UpstreamRequestModifications{}
	}

	var body []byte
	if reqCtx.Body != nil && reqCtx.Body.Present {
		body = reqCtx.Body.Content
	}

	// Method, path, and query come from the downstream snapshot (pre-mutation),
	// so the backend can verify the original request line.
	// Headers come from the live request so the signature covers values set by
	// earlier policies (e.g. x-gw-tenant or x-subscription-plan added by the gateway).
	downstream := reqCtx.DownstreamRequest()

	requestID := ""
	if reqCtx.SharedContext != nil {
		requestID = reqCtx.SharedContext.RequestID
	}

	components := make([]string, 0, len(p.cfg.SignedContent))
	for _, token := range p.cfg.SignedContent {
		switch {
		case token == tokenBody:
			components = append(components, string(body))
		case token == tokenMethod:
			components = append(components, strings.ToUpper(downstream.Method))
		case token == tokenPath:
			components = append(components, backendPath(downstream.Path, reqCtx))
		case token == tokenQuery:
			components = append(components, splitQuery(downstream.Path))
		case token == tokenRequestID:
			components = append(components, requestID)
		case strings.HasPrefix(token, tokenHeaderPfx):
			name := strings.TrimPrefix(token, tokenHeaderPfx)
			vals := reqCtx.Headers.Get(name)
			// A header that appears more than once cannot be signed unambiguously:
			// the policy signs vals[0] but forwards all values, so a backend that
			// reads any value other than the first verifies a string we never signed.
			if len(vals) > 1 {
				slog.Warn("hmac-signer: signed header appears more than once, rejecting request",
					"header", name, "count", len(vals))
				return policy.ImmediateResponse{
					StatusCode: 400,
					Headers:    map[string]string{"content-type": "application/json"},
					Body: []byte(`{"error":"bad_request","message":"signed header ` +
						`must not appear more than once: ` + name + `"}`),
					IsFault: true,
					Fault: &policy.FaultDetails{
						Code:      "AMBIGUOUS_HEADER",
						Type:      "HMAC_SIGNER",
						Direction: policy.DirectionRequest,
						Message:   "signed header appears more than once: " + name,
					},
				}
			}
			val := ""
			if len(vals) == 1 {
				val = vals[0]
			}
			components = append(components, val)
		}
	}

	message := strings.Join(components, p.cfg.Delimiter)
	sig := computeHMAC(p.cfg.Algorithm, p.cfg.Encoding, p.cfg.Secret, []byte(message))

	slog.Debug("hmac-signer: signature computed",
		"outputHeader", p.cfg.OutputHeader,
		"algorithm", p.cfg.Algorithm,
		"signedContent", p.cfg.SignedContent,
		"messageLen", len(message),
	)

	return policy.UpstreamRequestModifications{
		HeadersToSet: map[string]string{p.cfg.OutputHeader: sig},
	}
}

// splitPath returns the path component (without query string) from a raw path+query string.
// Percent-encoding is preserved — the raw bytes are signed, not the decoded form,
// so /a%2Fb, /a%20b, and /a/b all produce different signatures.
// url.Parse is intentionally avoided: it only sets RawPath when its own re-encoding
// of the decoded path would differ from the input, so sequences like %20 and %C3%A9
// are silently decoded and signing would use the wrong form.
func splitPath(rawPath string) string {
	p, _, _ := strings.Cut(rawPath, "?")
	return p
}

// backendPath returns the path the backend actually receives: the downstream path
// with the API context prefix removed and the upstream base path prepended.
//
// The gateway strips SharedContext.APIContext from the path before forwarding to the
// upstream, so signing the raw downstream path would produce a canonical string the
// backend can never reproduce. We also prepend Upstream.BasePath when it is set,
// since the backend receives basePath+strippedPath as its effective path.
func backendPath(rawPath string, reqCtx *policy.RequestContext) string {
	p := splitPath(rawPath)

	// Strip the API context prefix (always present in the downstream snapshot).
	if reqCtx != nil && reqCtx.SharedContext != nil && reqCtx.SharedContext.APIContext != "" {
		p = strings.TrimPrefix(p, reqCtx.SharedContext.APIContext)
	}

	// Prepend the upstream base path when one is configured and non-trivial.
	// TrimRight handles BasePath="/" (the default root): a bare slash is not a
	// meaningful prefix and must not be prepended (it would create "//path").
	if reqCtx != nil && reqCtx.Upstream != nil {
		basePath := strings.TrimRight(reqCtx.Upstream.BasePath, "/")
		if basePath != "" {
			p = basePath + p
		}
	}

	if p == "" {
		p = "/"
	}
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

// computeHMAC computes HMAC-SHA256 or HMAC-SHA512 and encodes as hex or base64.
func computeHMAC(algorithm, encoding, secret string, message []byte) string {
	var h hash.Hash
	switch algorithm {
	case "sha512":
		h = hmac.New(sha512.New, []byte(secret))
	default:
		h = hmac.New(sha256.New, []byte(secret))
	}
	h.Write(message)
	raw := h.Sum(nil)

	if encoding == "base64" {
		return base64.StdEncoding.EncodeToString(raw)
	}
	return hex.EncodeToString(raw)
}
