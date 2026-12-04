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

package azurecontentsafetycontentmoderation

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	policy "github.com/wso2/api-platform/sdk/core/policy/v1alpha2"
	utils "github.com/wso2/api-platform/sdk/core/utils"
)

// guardrailCodeFor maps the Azure category that tripped onto the specific code for it, so a
// caller routing self-harm somewhere different from violence can branch on the code instead
// of parsing a message. Azure reports exactly the four categories the content-safety group
// names, so the mapping is total rather than best-effort.
//
// An unrecognised or absent category falls back to the group's own generic (906099) rather
// than to 900514: the rejection IS a content-safety verdict even when the category is one
// this vocabulary does not name, and a caller testing 906000 <= code < 906100 should still
// see it.
//
// The tradeoff, stated because it is real: 906xxx sits OUTSIDE carbon's guardrail range
// [900514, 900515), which is exactly one code wide. Carbon-compatible analytics assigns a
// fault category by range membership, so these classify as "other" rather than "guardrail"
// there. Accepted deliberately — the class is still carried by FaultDetails.Type
// ("guardrail") and by GuardrailDetails.InterveningGuardrail.
func guardrailCodeFor(category string) string {
	switch category {
	case "Hate":
		return policy.GuardrailCodeHate
	case "Sexual":
		return policy.GuardrailCodeSexual
	case "SelfHarm":
		return policy.GuardrailCodeSelfHarm
	case "Violence":
		return policy.GuardrailCodeViolence
	default:
		return policy.GuardrailCodeUnsafeContent
	}
}

// guardrailName identifies this guardrail in GuardrailDetails.InterveningGuardrail.
const guardrailName = "azure-content-safety-content-moderation"

// TODO
const (
	GuardrailErrorCode      = 422
	TextCleanRegex          = "^\"|\"$"
	endpointSuffix          = "/contentsafety/text:analyze?api-version=2024-09-01"
	requestTimeout          = 30 * time.Second
	maxRetries              = 5
	retryDelay              = 1 * time.Second
	requestDefaultJSONPath  = "$.messages[-1].content"
	responseDefaultJSONPath = "$.choices[0].message.content"
)

var textCleanRegexCompiled = regexp.MustCompile(TextCleanRegex)

// AzureContentSafetyContentModerationPolicy implements Azure Content Safety content moderation
type AzureContentSafetyContentModerationPolicy struct {
	// Static configuration from params
	endpoint string
	apiKey   string // api-key mode only

	// auth is how the policy authenticates to Azure Content Safety, and tokens gets the access
	// token in an identity mode (nil in api-key mode).
	auth   authentication
	tokens tokenSource

	// HTTP client for connection reuse and pooling
	client *http.Client

	// Dynamic configuration from params
	hasRequestParams  bool
	hasResponseParams bool
	requestParams     AzureContentSafetyPolicyParams
	responseParams    AzureContentSafetyPolicyParams
}

type AzureContentSafetyPolicyParams struct {
	JsonPath                  string
	PassthroughOnError        bool
	ShowAssessment            bool
	HateSeverityThreshold     int
	SexualSeverityThreshold   int
	SelfHarmSeverityThreshold int
	ViolenceSeverityThreshold int
}

// GetPolicy is the v1alpha2 factory entry point (loaded by v1alpha2 kernels).
func GetPolicy(
	metadata policy.PolicyMetadata,
	params map[string]interface{},
) (policy.Policy, error) {
	// Validate and extract static configuration from params
	auth, err := validateAzureConfigParams(params)
	if err != nil {
		return nil, fmt.Errorf("invalid params: %w", err)
	}

	p := &AzureContentSafetyContentModerationPolicy{
		// The endpoint's checks ignore surrounding spaces, so the requests do too.
		endpoint: strings.TrimSpace(getStringParam(params, "azureContentSafetyEndpoint")),
		auth:     auth,
		client: &http.Client{
			Timeout: requestTimeout,
			// A redirect would send the key or the token to an endpoint the allowlist never
			// checked, so the 3xx comes back and fails like any other non-200.
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
	if !auth.usesIdentity() {
		p.apiKey = getStringParam(params, "azureContentSafetyKey")
	}

	// Extract and parse request parameters if present
	if requestParamsRaw, ok := params["request"].(map[string]interface{}); ok {
		requestParams, err := parseRequestResponseParams(requestParamsRaw, false)
		if err != nil {
			return nil, fmt.Errorf("invalid request parameters: %w", err)
		}
		p.hasRequestParams = true
		p.requestParams = requestParams
	}

	// Extract and parse response parameters if present
	if responseParamsRaw, ok := params["response"].(map[string]interface{}); ok {
		responseParams, err := parseRequestResponseParams(responseParamsRaw, true)
		if err != nil {
			return nil, fmt.Errorf("invalid response parameters: %w", err)
		}
		p.hasResponseParams = true
		p.responseParams = responseParams
	}

	// At least one of request or response must be present
	if !p.hasRequestParams && !p.hasResponseParams {
		return nil, fmt.Errorf("at least one of 'request' or 'response' parameters must be provided")
	}

	if auth.usesIdentity() {
		tokens, err := useIdentity(auth)
		if err != nil {
			return nil, err
		}
		p.tokens = tokens
	}

	slog.Debug("AzureContentSafety: Policy initialized", "authenticationType", auth.typ, "hasRequestParams", p.hasRequestParams, "hasResponseParams", p.hasResponseParams)

	return p, nil
}

// Mode returns the processing mode for the Azure Content Safety content moderation policy.
func (p *AzureContentSafetyContentModerationPolicy) Mode() policy.ProcessingMode {
	return policy.ProcessingMode{
		RequestHeaderMode:  policy.HeaderModeSkip,
		RequestBodyMode:    policy.BodyModeBuffer,
		ResponseHeaderMode: policy.HeaderModeSkip,
		ResponseBodyMode:   policy.BodyModeBuffer,
	}
}

// parseRequestResponseParams parses and validates request/response parameters from map to struct
func parseRequestResponseParams(params map[string]interface{}, isResponse bool) (AzureContentSafetyPolicyParams, error) {
	result := AzureContentSafetyPolicyParams{
		JsonPath: requestDefaultJSONPath,
	}
	if isResponse {
		result.JsonPath = responseDefaultJSONPath
	}

	// Initialize category thresholds to policy defaults
	result.HateSeverityThreshold = 4
	result.SexualSeverityThreshold = 5
	result.SelfHarmSeverityThreshold = 3
	result.ViolenceSeverityThreshold = 4

	// Extract optional jsonPath parameter
	if jsonPathRaw, ok := params["jsonPath"]; ok {
		if jsonPath, ok := jsonPathRaw.(string); ok {
			result.JsonPath = jsonPath
		} else {
			return result, fmt.Errorf("'jsonPath' must be a string")
		}
	}

	// Extract optional passthroughOnError parameter
	if passthroughOnErrorRaw, ok := params["passthroughOnError"]; ok {
		if passthroughOnError, ok := passthroughOnErrorRaw.(bool); ok {
			result.PassthroughOnError = passthroughOnError
		} else {
			return result, fmt.Errorf("'passthroughOnError' must be a boolean")
		}
	}

	// Extract optional showAssessment parameter
	if showAssessmentRaw, ok := params["showAssessment"]; ok {
		if showAssessment, ok := showAssessmentRaw.(bool); ok {
			result.ShowAssessment = showAssessment
		} else {
			return result, fmt.Errorf("'showAssessment' must be a boolean")
		}
	}

	// Extract optional category thresholds
	categories := []struct {
		name  string
		value *int
	}{
		{"hateSeverityThreshold", &result.HateSeverityThreshold},
		{"sexualSeverityThreshold", &result.SexualSeverityThreshold},
		{"selfHarmSeverityThreshold", &result.SelfHarmSeverityThreshold},
		{"violenceSeverityThreshold", &result.ViolenceSeverityThreshold},
	}

	for _, cat := range categories {
		if catRaw, ok := params[cat.name]; ok {
			catValue, err := extractInt(catRaw)
			if err != nil {
				return result, fmt.Errorf("'%s' must be a number: %w", cat.name, err)
			}
			if catValue < -1 || catValue > 7 {
				return result, fmt.Errorf("'%s' must be between -1 and 7", cat.name)
			}
			*cat.value = catValue
		}
	}

	return result, nil
}

// extractInt safely extracts an integer from various types
func extractInt(value interface{}) (int, error) {
	switch v := value.(type) {
	case int:
		return v, nil
	case int64:
		return int(v), nil
	case float64:
		if v != float64(int(v)) {
			return 0, fmt.Errorf("expected an integer but got %v", v)
		}
		return int(v), nil
	case string:
		parsed, err := strconv.ParseFloat(v, 64)
		if err != nil {
			return 0, err
		}
		if parsed != float64(int(parsed)) {
			return 0, fmt.Errorf("expected an integer but got %v", v)
		}
		return int(parsed), nil
	default:
		return 0, fmt.Errorf("cannot convert %T to int", value)
	}
}

// getStringParam safely extracts a string parameter
func getStringParam(params map[string]interface{}, key string) string {
	if val, ok := params[key]; ok {
		if str, ok := val.(string); ok {
			return str
		}
	}
	return ""
}

// validateAzureConfigParams validates Azure configuration parameters (from params) and returns how
// the policy authenticates. The endpoint and key are the gateway's unless the API overrides them;
// the endpoint must be one the gateway allows, and the key is required in api-key mode only.
func validateAzureConfigParams(params map[string]interface{}) (authentication, error) {
	// Validate azureContentSafetyEndpoint (required)
	endpointRaw, ok := params["azureContentSafetyEndpoint"]
	if !ok {
		return authentication{}, fmt.Errorf("'azureContentSafetyEndpoint' parameter is required")
	}
	endpoint, ok := endpointRaw.(string)
	if !ok {
		return authentication{}, fmt.Errorf("'azureContentSafetyEndpoint' must be a string")
	}
	if endpoint == "" {
		return authentication{}, fmt.Errorf("'azureContentSafetyEndpoint' cannot be empty")
	}
	// The operation's path is appended to the endpoint, so a query or fragment, even an empty one,
	// would swallow it.
	trimmed := strings.TrimSpace(endpoint)
	u, err := url.Parse(trimmed)
	if err != nil {
		return authentication{}, fmt.Errorf("'azureContentSafetyEndpoint' %q is not a valid URL", endpoint)
	}
	if u.RawQuery != "" || u.ForceQuery || strings.Contains(trimmed, "#") {
		return authentication{}, fmt.Errorf("'azureContentSafetyEndpoint' %q must not have a query or fragment", endpoint)
	}
	if err := checkAllowedEndpoint(params, endpoint); err != nil {
		return authentication{}, err
	}

	auth, err := parseAuthentication(params)
	if err != nil || auth.usesIdentity() {
		return auth, err
	}

	// Validate azureContentSafetyKey (required in api-key mode)
	apiKeyRaw, ok := params["azureContentSafetyKey"]
	if !ok {
		return auth, fmt.Errorf("'azureContentSafetyKey' parameter is required")
	}
	apiKey, ok := apiKeyRaw.(string)
	if !ok {
		return auth, fmt.Errorf("'azureContentSafetyKey' must be a string")
	}
	if apiKey == "" {
		return auth, fmt.Errorf("'azureContentSafetyKey' cannot be empty")
	}

	return auth, nil
}

// OnRequestBody validates request body content
func (p *AzureContentSafetyContentModerationPolicy) OnRequestBody(ctx context.Context, reqCtx *policy.RequestContext, _ map[string]interface{}) policy.RequestAction {
	if !p.hasRequestParams {
		return policy.UpstreamRequestModifications{}
	}

	var content []byte
	if reqCtx.Body != nil {
		content = reqCtx.Body.Content
	}
	return p.validatePayload(ctx, content, p.requestParams, false).(policy.RequestAction)
}

// OnResponseBody validates response body content
func (p *AzureContentSafetyContentModerationPolicy) OnResponseBody(ctx context.Context, respCtx *policy.ResponseContext, _ map[string]interface{}) policy.ResponseAction {
	if !p.hasResponseParams {
		return policy.DownstreamResponseModifications{}
	}

	var content []byte
	if respCtx.ResponseBody != nil {
		content = respCtx.ResponseBody.Content
	}
	return p.validatePayload(ctx, content, p.responseParams, true).(policy.ResponseAction)
}

// validatePayload validates payload against Azure Content Safety, returning policy actions.
func (p *AzureContentSafetyContentModerationPolicy) validatePayload(ctx context.Context, payload []byte, params AzureContentSafetyPolicyParams, isResponse bool) interface{} {
	categoryMap := p.buildCategoryMap(params)
	categories := p.getValidCategories(categoryMap)

	if len(categories) == 0 {
		slog.Debug("AzureContentSafety: No valid categories configured, passing through", "isResponse", isResponse)
		if isResponse {
			return policy.DownstreamResponseModifications{}
		}
		return policy.UpstreamRequestModifications{}
	}

	if payload == nil {
		if isResponse {
			return policy.DownstreamResponseModifications{}
		}
		return policy.UpstreamRequestModifications{}
	}

	extractedValue, err := utils.ExtractStringValueFromJsonpath(payload, params.JsonPath)
	if err != nil {
		if params.PassthroughOnError {
			slog.Debug("AzureContentSafety: JSONPath extraction error, passthrough enabled", "jsonPath", params.JsonPath, "error", err, "isResponse", isResponse)
			if isResponse {
				return policy.DownstreamResponseModifications{}
			}
			return policy.UpstreamRequestModifications{}
		}
		slog.Debug("AzureContentSafety: Error extracting value from JSONPath", "jsonPath", params.JsonPath, "error", err, "isResponse", isResponse)
		return withFault(p.buildErrorResponse("Error extracting value from JSONPath", err, isResponse, params.ShowAssessment, nil, "", ""), extractionFault("Error extracting value from JSONPath", err, isResponse))
	}

	extractedValue = textCleanRegexCompiled.ReplaceAllString(extractedValue, "")
	extractedValue = strings.TrimSpace(extractedValue)

	// In an identity mode the token is fetched once per check, before the call and its retries.
	// Failing to get one fails the check the way a failed call does.
	credentialHeader, credential := "Ocp-Apim-Subscription-Key", p.apiKey
	if p.tokens != nil {
		token, err := p.accessToken(ctx, isResponse)
		if err != nil {
			if params.PassthroughOnError {
				if isResponse {
					return policy.DownstreamResponseModifications{}
				}
				return policy.UpstreamRequestModifications{}
			}
			return withFault(p.buildErrorResponse("Error calling Azure Content Safety API", errNoAccessToken, isResponse, params.ShowAssessment, nil, "", ""), checkFailureFault(errNoAccessToken.Error()+": "+err.Error(), isResponse))
		}
		credentialHeader, credential = "Authorization", "Bearer "+token
	}

	categoriesAnalysis, err := p.callAzureContentSafetyAPI(p.endpoint, credentialHeader, credential, extractedValue, categories)
	if err != nil {
		if params.PassthroughOnError {
			slog.Debug("AzureContentSafety: API call error, passthrough enabled", "error", err, "isResponse", isResponse)
			if isResponse {
				return policy.DownstreamResponseModifications{}
			}
			return policy.UpstreamRequestModifications{}
		}
		slog.Debug("AzureContentSafety: Error calling Azure Content Safety API", "error", err, "isResponse", isResponse)
		return withFault(p.buildErrorResponse("Error calling Azure Content Safety API", err, isResponse, params.ShowAssessment, nil, "", ""), checkFailureFault("Error calling Azure Content Safety API", isResponse))
	}

	for _, analysis := range categoriesAnalysis {
		category, _ := analysis["category"].(string)
		severityFloat, _ := analysis["severity"].(float64)
		severity := int(severityFloat)
		threshold := categoryMap[category]

		if threshold >= 0 && severity >= threshold {
			slog.Debug("AzureContentSafety: Violation detected", "category", category, "severity", severity, "threshold", threshold, "isResponse", isResponse)
			// category is carried through so the fault code can name WHICH verdict this was.
			// The loop returns on the first category over its threshold, so exactly one
			// category decides each rejection and the code is unambiguous.
			return p.buildErrorResponse("Violation of Azure content safety content moderation detected", nil, isResponse, params.ShowAssessment, categoriesAnalysis, extractedValue, category)
		}
	}

	slog.Debug("AzureContentSafety: Validation passed", "categoryCount", len(categoriesAnalysis), "isResponse", isResponse)

	if isResponse {
		return policy.DownstreamResponseModifications{}
	}
	return policy.UpstreamRequestModifications{}
}

// buildErrorResponse builds a policy error response for both request and response phases
func (p *AzureContentSafetyContentModerationPolicy) buildErrorResponse(reason string, validationError error, isResponse bool, showAssessment bool, categoriesAnalysis []map[string]interface{}, inspectedContent string, category string) interface{} {
	assessment := p.buildAssessmentObject(reason, validationError, isResponse, showAssessment, categoriesAnalysis, inspectedContent)
	analyticsMetadata := map[string]interface{}{
		"isGuardrailHit": true,
		"guardrailName":  "AzureContentSafetyContentModeration",
	}

	responseBody := map[string]interface{}{
		"type":    "AZURE_CONTENT_SAFETY_CONTENT_MODERATION",
		"message": assessment,
	}

	bodyBytes, err := json.Marshal(responseBody)
	if err != nil {
		bodyBytes = []byte(`{"type":"AZURE_CONTENT_SAFETY_CONTENT_MODERATION","message":"Internal error"}`)
	}

	errorResponse := p.buildGuardrailErrorResponse(reason, validationError, isResponse, showAssessment, categoriesAnalysis, inspectedContent, category)

	if isResponse {
		statusCode := GuardrailErrorCode
		return policy.DownstreamResponseModifications{
			StatusCode:        &statusCode,
			Body:              bodyBytes,
			AnalyticsMetadata: analyticsMetadata,
			HeadersToSet: map[string]string{
				"Content-Type": "application/json",
			},
			IsFault: true,
			Fault:   errorResponse,
		}
	}

	return policy.ImmediateResponse{
		StatusCode:        GuardrailErrorCode,
		AnalyticsMetadata: analyticsMetadata,
		Headers: map[string]string{
			"Content-Type": "application/json",
		},
		Body:    bodyBytes,
		IsFault: true,
		Fault:   errorResponse,
	}
}

// buildCategoryMap builds category threshold map from parameters
func (p *AzureContentSafetyContentModerationPolicy) buildCategoryMap(params AzureContentSafetyPolicyParams) map[string]int {
	return map[string]int{
		"Hate":     params.HateSeverityThreshold,
		"Sexual":   params.SexualSeverityThreshold,
		"SelfHarm": params.SelfHarmSeverityThreshold,
		"Violence": params.ViolenceSeverityThreshold,
	}
}

// getValidCategories returns list of valid categories (threshold between 0-7)
func (p *AzureContentSafetyContentModerationPolicy) getValidCategories(categoryMap map[string]int) []string {
	categories := []string{}
	for name, val := range categoryMap {
		if val >= 0 && val <= 7 {
			categories = append(categories, name)
		}
	}
	return categories
}

// callAzureContentSafetyAPI calls Azure Content Safety API, sending credential in credentialHeader:
// the subscription key in Ocp-Apim-Subscription-Key, or a bearer token in Authorization.
func (p *AzureContentSafetyContentModerationPolicy) callAzureContentSafetyAPI(endpoint, credentialHeader, credential, text string, categories []string) ([]map[string]interface{}, error) {
	// Every trailing slash goes, as the endpoint allowlist ignores them all.
	serviceURL := strings.TrimRight(endpoint, "/") + endpointSuffix

	requestBody := map[string]interface{}{
		"text":               text,
		"categories":         categories,
		"haltOnBlocklistHit": true,
		"outputType":         "EightSeverityLevels",
	}

	bodyBytes, err := json.Marshal(requestBody)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal request body: %w", err)
	}

	headers := map[string]string{
		"Content-Type":   "application/json",
		credentialHeader: credential,
	}

	// Make HTTP request with retry
	var resp *http.Response
	var lastErr error
	for attempt := 0; attempt < maxRetries; attempt++ {
		if attempt > 0 {
			time.Sleep(retryDelay)
		}

		resp, lastErr = p.makeHTTPRequest("POST", serviceURL, headers, bodyBytes)
		if lastErr != nil {
			// Network error, retry
			if resp != nil {
				resp.Body.Close()
			}
			continue
		}

		if resp.StatusCode == http.StatusOK {
			break
		}

		// Read error response body before closing
		errorBodyBytes, _ := io.ReadAll(resp.Body)
		resp.Body.Close()

		// Only retry on 5xx server errors
		if resp.StatusCode >= 500 {
			if attempt == maxRetries-1 {
				// Last attempt, return error with body content
				return nil, fmt.Errorf("Azure Content Safety API returned non-200 status code: %d, body: %s", resp.StatusCode, string(errorBodyBytes))
			}
			// Not the last attempt, continue retrying
			resp = nil
			continue
		}

		// For 4xx client errors, fail immediately without retry
		return nil, fmt.Errorf("Azure Content Safety API returned non-200 status code: %d, body: %s", resp.StatusCode, string(errorBodyBytes))
	}

	if lastErr != nil {
		return nil, fmt.Errorf("failed to call Azure Content Safety API after %d attempts: %w", maxRetries, lastErr)
	}
	defer resp.Body.Close()

	responseBody := make(map[string]interface{})
	if err := json.NewDecoder(resp.Body).Decode(&responseBody); err != nil {
		return nil, fmt.Errorf("failed to decode response body: %w", err)
	}

	categoriesAnalysisRaw, ok := responseBody["categoriesAnalysis"].([]interface{})
	if !ok {
		return nil, fmt.Errorf("categoriesAnalysis missing or invalid in Azure Content Safety API response")
	}

	// Convert []interface{} to []map[string]interface{}
	var categoriesAnalysis []map[string]interface{}
	for _, item := range categoriesAnalysisRaw {
		if analysis, ok := item.(map[string]interface{}); ok {
			categoriesAnalysis = append(categoriesAnalysis, analysis)
		}
	}

	return categoriesAnalysis, nil
}

// makeHTTPRequest makes an HTTP request
func (p *AzureContentSafetyContentModerationPolicy) makeHTTPRequest(method, url string, headers map[string]string, body []byte) (*http.Response, error) {
	req, err := http.NewRequest(method, url, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}

	for key, value := range headers {
		req.Header.Set(key, value)
	}

	resp, err := p.client.Do(req)
	if err != nil {
		return nil, err
	}

	return resp, nil
}

// buildGuardrailErrorResponse describes the intervention for the gateway: the code and
// class that decide its analytics category, which side was refused, and the guardrail
// envelope this policy already publishes in its response body.
//
// Direction is per phase, not per policy: a request-side hit and a response-side hit are
// operationally different events that share a status code, and only this policy knows
// which it made.
func (p *AzureContentSafetyContentModerationPolicy) buildGuardrailErrorResponse(reason string, validationError error, isResponse, showAssessment bool, categoriesAnalysis []map[string]interface{}, inspectedContent string, category string) *policy.FaultDetails {
	assessment := p.buildAssessmentObject(reason, validationError, isResponse, showAssessment, categoriesAnalysis, inspectedContent)

	direction := policy.DirectionRequest
	if isResponse {
		direction = policy.DirectionResponse
	}

	actionReason, _ := assessment["actionReason"].(string)

	guardrail := &policy.GuardrailDetails{
		InterveningGuardrail: guardrailName,
		Action:               policy.GuardrailActionIntervened,
		ActionReason:         actionReason,
	}
	// Assessments carries the content the guardrail existed to stop, so it is populated
	// only where the operator already opted in through showAssessment — the same gate the
	// published response envelope uses.
	if raw, ok := assessment["assessments"]; ok {
		guardrail.Assessments = map[string]any{"assessments": raw}
	}

	return &policy.FaultDetails{
		Code:      guardrailCodeFor(category),
		Type:      policy.FaultTypeGuardrail,
		Direction: direction,
		Message:   "Content moderation guardrail intervened",
		// reason is the detail of what was blocked. Description is withheld from the
		// response body by every renderer and reaches fault policies only, which is why
		// the detail belongs here rather than in Message.
		Description: reason,
		Guardrail:   guardrail,
	}
}

// extractionFault describes a rejection made because the value at jsonPath could not be
// read, so no check ran and there is no guardrail verdict to report. On a request the
// payload is the caller's, so it is an invalid request body; on a response it is the
// upstream's, and the policy could not do its job.
func extractionFault(reason string, err error, isResponse bool) *policy.FaultDetails {
	if isResponse {
		return &policy.FaultDetails{
			Code:        policy.FaultCodeMediationFailed,
			Type:        policy.FaultTypeMediation,
			Direction:   policy.DirectionResponse,
			Message:     "The response body could not be read for the guardrail check",
			Description: reason + ": " + err.Error(),
		}
	}
	return &policy.FaultDetails{
		Code:        policy.FaultCodeInvalidRequestBody,
		Type:        policy.FaultTypeValidation,
		Direction:   policy.DirectionRequest,
		Message:     "The request body could not be read for the guardrail check",
		Description: reason + ": " + err.Error(),
	}
}

// checkFailureFault describes a rejection made because the policy could not run its check
// at all, so there is no guardrail verdict to report: the policy failed its own job.
// Description carries the reason only: the service's error text can name the account's
// resources, so it stays in the debug log.
func checkFailureFault(reason string, isResponse bool) *policy.FaultDetails {
	direction := policy.DirectionRequest
	if isResponse {
		direction = policy.DirectionResponse
	}
	return &policy.FaultDetails{
		Code:        policy.FaultCodeMediationFailed,
		Type:        policy.FaultTypeMediation,
		Direction:   direction,
		Message:     "The guardrail check could not be completed",
		Description: reason,
	}
}

// withFault replaces the fault an error response declares, leaving its status, headers
// and body exactly as they are.
func withFault(action interface{}, fault *policy.FaultDetails) interface{} {
	switch a := action.(type) {
	case policy.ImmediateResponse:
		a.Fault = fault
		return a
	case policy.DownstreamResponseModifications:
		a.Fault = fault
		return a
	}
	return action
}

// buildAssessmentObject builds the assessment object
func (p *AzureContentSafetyContentModerationPolicy) buildAssessmentObject(reason string, validationError error, isResponse bool, showAssessment bool, categoriesAnalysis []map[string]interface{}, inspectedContent string) map[string]interface{} {
	assessment := map[string]interface{}{
		"action":               "GUARDRAIL_INTERVENED",
		"interveningGuardrail": "AzureContentSafetyContentModeration",
	}

	if isResponse {
		assessment["direction"] = "RESPONSE"
	} else {
		assessment["direction"] = "REQUEST"
	}

	if validationError != nil {
		assessment["actionReason"] = reason
	} else {
		assessment["actionReason"] = "Violation of Azure content safety content moderation detected."
	}

	if showAssessment {
		if validationError != nil {
			assessment["assessments"] = []string{validationError.Error()}
		} else if len(categoriesAnalysis) > 0 {
			assessmentsWrapper := map[string]interface{}{
				"inspectedContent": inspectedContent,
			}

			var assessmentsArray []map[string]interface{}
			for _, analysis := range categoriesAnalysis {
				category, _ := analysis["category"].(string)
				severityFloat, _ := analysis["severity"].(float64)
				severity := int(severityFloat)

				categoryAssessment := map[string]interface{}{
					"category": category,
					"severity": severity,
					"result":   "FAIL", // If we're here, it's a violation
				}
				assessmentsArray = append(assessmentsArray, categoryAssessment)
			}

			assessmentsWrapper["categories"] = assessmentsArray
			assessment["assessments"] = assessmentsWrapper
		}
	}

	return assessment
}
