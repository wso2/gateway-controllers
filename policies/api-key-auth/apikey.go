/*
 *  Copyright (c) 2025, WSO2 LLC. (http://www.wso2.org) All Rights Reserved.
 *
 *  Licensed under the Apache License, Version 2.0 (the "License");
 *  you may not use this file except in compliance with the License.
 *  You may obtain a copy of the License at
 *
 *  http://www.apache.org/licenses/LICENSE-2.0
 *
 *  Unless required by applicable law or agreed to in writing, software
 *  distributed under the License is distributed on an "AS IS" BASIS,
 *  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 *  See the License for the specific language governing permissions and
 *  limitations under the License.
 *
 */

package apikey

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strings"

	store "github.com/wso2/api-platform/common/apikey"
	policy "github.com/wso2/api-platform/sdk/core/policy/v1alpha2"
)

const (
	AuthType = "apikey"

	// authPropertyAPIKeyOperations is the auth property the key's operation scope is
	// recorded under.
	authPropertyAPIKeyOperations = "APIKeyOperations"

	// Auth properties that identify the API key that authenticated the request without
	// carrying its value, so a later policy (for example advanced-ratelimit with
	// authproperty key extraction) can tell keys apart.
	authPropertyAPIKeyID    = "APIKeyID"    // key UUID, unchanged when the key is regenerated
	authPropertyAPIKeyName  = "APIKeyName"  // key name, unique within an API
	authPropertyAPIKeyOwner = "APIKeyOwner" // user who created the key

	applicationIDMetadataKey   = "x-wso2-application-id"
	applicationNameMetadataKey = "x-wso2-application-name"
)

// APIKeyPolicy implements API Key Authentication
type APIKeyPolicy struct {
}

var ins = &APIKeyPolicy{}

// GetPolicy is the v1alpha2 factory entry point (loaded by v1alpha2 kernels).
func GetPolicy(
	metadata policy.PolicyMetadata,
	params map[string]interface{},
) (policy.Policy, error) {
	return ins, nil
}

func (p *APIKeyPolicy) Mode() policy.ProcessingMode {
	return policy.ProcessingMode{
		RequestHeaderMode:  policy.HeaderModeProcess,
		RequestBodyMode:    policy.BodyModeSkip,
		ResponseHeaderMode: policy.HeaderModeSkip,
		ResponseBodyMode:   policy.BodyModeSkip,
	}
}

// resolveValidatedAPIKey validates the provided API key against external store/service and returns the resolved key
// returns nil if the key is invalid, or an error if there was an issue during validation
//
// The store error is wrapped rather than replaced so the caller can still tell
// store.ErrNotFound — a rejected key — from a store that could not answer. Those pick
// different error codes, and hence different analytics fault categories.
func (p *APIKeyPolicy) resolveValidatedAPIKey(apiId, apiOperation, operationMethod, apiKey, issuer string) (*store.APIKey, error) {
	apiKeyStore := store.GetAPIkeyStoreInstance()
	resolvedKey, err := apiKeyStore.ResolveValidatedAPIKey(apiId, apiOperation, operationMethod, apiKey, issuer)
	if err != nil {
		return nil, fmt.Errorf("failed to resolve API key via the policy engine: %w", err)
	}
	return resolvedKey, nil
}

// extractQueryParam extracts the first value of the given query parameter from the request path
func extractQueryParam(path, param string) string {
	// Parse the URL-encoded path
	decodedPath, err := url.PathUnescape(path)
	if err != nil {
		return ""
	}

	// Split the path into components
	parts := strings.Split(decodedPath, "?")
	if len(parts) != 2 {
		return ""
	}

	// Parse the query string
	queryString := parts[1]
	values, err := url.ParseQuery(queryString)
	if err != nil {
		return ""
	}

	// Get the first value of the specified parameter
	if value, ok := values[param]; ok && len(value) > 0 {
		return value[0]
	}

	return ""
}

// ─── v2alpha.RequestHeaderPolicy ─────────────────────────────────────────────

// OnRequestHeaders implements v1alpha2.RequestHeaderPolicy.
// It performs API key authentication in the request-header phase, allowing the
// kernel to short-circuit before any body buffering occurs.
func (p *APIKeyPolicy) OnRequestHeaders(ctx context.Context, reqCtx *policy.RequestHeaderContext, params map[string]interface{}) policy.RequestHeaderAction {
	ds := reqCtx.DownstreamRequest()
	if errResp := p.authenticate(reqCtx.SharedContext, ds.Headers, ds.Path, ds.Method, params); errResp != nil {
		return *errResp
	}

	keyName, _ := params["key"].(string)
	location, _ := params["in"].(string)
	analyticsMetadata := map[string]interface{}{}
	if reqCtx.SharedContext != nil && reqCtx.SharedContext.AuthContext != nil {
		analyticsMetadata[applicationNameMetadataKey] = reqCtx.SharedContext.AuthContext.Properties["ApplicationName"]
		analyticsMetadata[applicationIDMetadataKey] = reqCtx.SharedContext.AuthContext.Properties["ApplicationID"]
	}

	mods := policy.UpstreamRequestHeaderModifications{
		AnalyticsMetadata: analyticsMetadata,
	}
	if location == "header" {
		mods.HeadersToRemove = []string{http.CanonicalHeaderKey(keyName)}
	} else if location == "query" {
		mods.QueryParametersToRemove = []string{keyName}
	}
	return mods
}

// authenticate is the shared core logic for OnRequestHeaders.
// It extracts and validates the API key, sets SharedContext.AuthContext, and returns
// nil on success or an *ImmediateResponse on failure.
func (p *APIKeyPolicy) authenticate(
	shared *policy.SharedContext,
	headers *policy.Headers,
	path, method string,
	params map[string]interface{},
) *policy.ImmediateResponse {
	slog.Debug("API Key Auth Policy: authenticate started",
		"path", path,
		"method", method,
		"apiId", shared.APIId,
		"apiName", shared.APIName,
		"apiVersion", shared.APIVersion,
	)

	keyName, ok := params["key"].(string)
	if !ok || keyName == "" {
		slog.Debug("API Key Auth Policy: Missing or invalid 'key' configuration")
		return p.failAuth(shared, 401, "json", "Valid API key required",
			"missing or invalid 'key' configuration", policy.FaultCodeAuthGeneral)
	}

	location, ok := params["in"].(string)
	if !ok || location == "" {
		slog.Debug("API Key Auth Policy: Missing or invalid 'in' configuration")
		return p.failAuth(shared, 401, "json", "Valid API key required",
			"missing or invalid 'in' configuration", policy.FaultCodeAuthGeneral)
	}

	var valuePrefix string
	if valuePrefixRaw, ok := params["valuePrefix"]; ok {
		if vp, ok := valuePrefixRaw.(string); ok {
			valuePrefix = vp
		}
	}

	issuer, _ := params["issuer"].(string)

	slog.Debug("API Key Auth Policy: Configuration loaded",
		"keyName", keyName, "location", location, "valuePrefix", valuePrefix)

	var providedKey string
	switch location {
	case "header":
		if vals := headers.Get(http.CanonicalHeaderKey(keyName)); len(vals) > 0 {
			providedKey = vals[0]
			slog.Debug("API Key Auth Policy: Found API key in header",
				"headerName", keyName, "keyLength", len(providedKey))
		}
	case "query":
		providedKey = extractQueryParam(path, keyName)
		if providedKey != "" {
			slog.Debug("API Key Auth Policy: Found API key in query parameter",
				"paramName", keyName, "keyLength", len(providedKey))
		}
	default:
		slog.Debug("API Key Auth Policy: Unsupported location", "location", location)
		return p.failAuth(shared, 401, "json", "Valid API key required",
			"missing or invalid 'in' configuration", policy.FaultCodeAuthGeneral)
	}

	if valuePrefix != "" {
		originalLength := len(providedKey)
		providedKey = stripPrefix(providedKey, valuePrefix)
		slog.Debug("API Key Auth Policy: Processed value prefix",
			"prefix", valuePrefix,
			"originalLength", originalLength,
			"processedLength", len(providedKey),
		)
	}

	if providedKey == "" {
		slog.Debug("API Key Auth Policy: No API key found or API key is malformed", "location", location, "keyName", keyName)
		return p.failAuth(shared, 401, "json", "Valid API key required", "missing or malformed API key", policy.FaultCodeAuthMissingCredentials)
	}

	apiId := shared.APIId
	apiName := shared.APIName
	apiVersion := shared.APIVersion
	// On a route that resolves each request to an operation of its own (a model
	// endpoint dispatching to a Model, an MCP or A2A route), the key is checked
	// against that operation, which is what a key scoped to some operations names.
	// Every other route checks its operation path, as before.
	apiOperation := shared.OperationPath
	if shared.ResolvedOperation != "" {
		apiOperation = shared.ResolvedOperation
	}
	operationMethod := method

	if apiId == "" || apiName == "" || apiVersion == "" || apiOperation == "" || operationMethod == "" {
		slog.Debug("API Key Auth Policy: Missing API details for validation",
			"apiId", apiId, "apiName", apiName, "apiVersion", apiVersion,
			"apiOperation", apiOperation, "operationMethod", operationMethod)
		return p.failAuth(shared, 401, "json", "Valid API key required",
			"missing API details for validation", policy.FaultCodeAuthGeneral)
	}

	slog.Debug("API Key Auth Policy: Starting validation",
		"apiId", apiId, "apiName", apiName, "apiVersion", apiVersion,
		"apiOperation", apiOperation, "operationMethod", operationMethod,
		"keyLength", len(providedKey))

	resolvedKey, err := p.resolveValidatedAPIKey(apiId, apiOperation, operationMethod, providedKey, issuer)
	if err != nil {
		slog.Debug("API Key Auth Policy: Validation error", "error", err)
		// A key the store does not hold is a rejected credential, not a store failure.
		if errors.Is(err, store.ErrNotFound) {
			return p.failAuth(shared, 401, "json", "Valid API key required",
				"API key not recognised", policy.FaultCodeAuthInvalidCredentials)
		}
		return p.failAuth(shared, 401, "json", "Valid API key required",
			"error validating API key", policy.FaultCodeAuthGeneral)
	}
	if resolvedKey == nil {
		slog.Debug("API Key Auth Policy: Invalid API key")
		return p.failAuth(shared, 401, "json", "Valid API key required", "invalid API key", policy.FaultCodeAuthInvalidCredentials)
	}

	slog.Debug("API Key Auth Policy: Authentication successful")
	shared.AuthContext = &policy.AuthContext{
		Authenticated: true,
		AuthType:      AuthType,
		Previous:      shared.AuthContext,
		Properties: map[string]string{
			"ApplicationName": resolvedKey.ApplicationName,
			"ApplicationID":   resolvedKey.ApplicationID,
			// The operations the key reaches ("*", or a JSON array of them), for a
			// policy that answers per operation itself: a model endpoint's catalog
			// lists only the Models a scoped key reaches.
			authPropertyAPIKeyOperations: resolvedKey.Operations,
			authPropertyAPIKeyID:         resolvedKey.ID,
			authPropertyAPIKeyName:       resolvedKey.Name,
			authPropertyAPIKeyOwner:      resolvedKey.CreatedBy,
		},
		TokenId: generateTokenID(providedKey),
	}
	if shared.Metadata == nil {
		shared.Metadata = make(map[string]interface{})
	}
	shared.Metadata[applicationIDMetadataKey] = resolvedKey.ApplicationID
	return nil
}

// failAuth sets the auth context to unauthenticated and returns a policy.ImmediateResponse.
func (p *APIKeyPolicy) failAuth(shared *policy.SharedContext, statusCode int, errorFormat, errorMessage, reason, code string) *policy.ImmediateResponse {
	shared.AuthContext = &policy.AuthContext{
		Authenticated: false,
		AuthType:      AuthType,
		Previous:      shared.AuthContext,
	}
	v1resp := p.buildErrorResponse(statusCode, errorFormat, errorMessage, reason)
	return &policy.ImmediateResponse{
		StatusCode: v1resp.StatusCode,
		Headers:    v1resp.Headers,
		Body:       v1resp.Body,
		IsFault:    true,
		Fault: &policy.FaultDetails{
			Code:      code,
			Type:      policy.FaultTypeAuthentication,
			Direction: policy.DirectionRequest,
			Message:   errorMessage,
			// reason is the internal diagnostic; the renderer withholds Description
			// from the client body and passes it to fault policies only.
			Description: reason,
		},
	}
}

// stripPrefix removes the specified prefix from the value (case-insensitive)
// Returns the value with prefix removed, or empty string if prefix doesn't match
func stripPrefix(value, prefix string) string {
	// Do exact case-insensitive prefix matching
	if len(value) >= len(prefix) && strings.EqualFold(value[:len(prefix)], prefix) {
		return value[len(prefix):]
	}
	return ""
}

func generateTokenID(key string) string {
	h := sha256.Sum256([]byte(key))
	return hex.EncodeToString(h[:])
}

// buildErrorResponse constructs the ImmediateResponse body and headers for an auth failure.
func (p *APIKeyPolicy) buildErrorResponse(statusCode int, errorFormat, errorMessage, reason string) policy.ImmediateResponse {
	headers := map[string]string{"content-type": "application/json"}

	var body string
	switch errorFormat {
	case "plain":
		body = errorMessage
		headers["content-type"] = "text/plain"
	default: // json
		errResponse := map[string]interface{}{
			"error":   "Unauthorized",
			"message": errorMessage,
		}
		bodyBytes, _ := json.Marshal(errResponse)
		body = string(bodyBytes)
	}

	slog.Debug("API Key Auth Policy: Returning immediate response",
		"statusCode", statusCode,
		"contentType", headers["content-type"],
		"bodyLength", len(body),
		"reason", reason,
	)

	return policy.ImmediateResponse{
		StatusCode: statusCode,
		Headers:    headers,
		Body:       []byte(body),
	}
}
