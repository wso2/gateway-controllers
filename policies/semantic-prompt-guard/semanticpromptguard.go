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

package semanticpromptguard

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"strconv"
	"strings"

	embeddingproviders "github.com/wso2/api-platform/sdk/ai/embeddings"
	policy "github.com/wso2/api-platform/sdk/core/policy/v1alpha2"
	utils "github.com/wso2/api-platform/sdk/core/utils"
)

// codeGuardrailIntervened is the specific code for what this guardrail checks —
// what the content MEANT, against a configured policy — so a caller can tell this rejection from another
// guardrail's without parsing a message. The name is unchanged so every call site reads the
// same; only the value moved.
//
// The tradeoff, stated because it is real: 906xxx sits OUTSIDE carbon's guardrail range
// [900514, 900515), which is exactly one code wide. Carbon-compatible analytics assigns a
// fault category by range membership, so this classifies as "other" rather than
// "guardrail" there. Accepted deliberately: the code identifies the rejection, and the
// class is already carried by FaultDetails.Type ("guardrail") and by
// GuardrailDetails.InterveningGuardrail. See policy.GuardrailCodeIntervened for the full
// reasoning, and use that generic code for a guardrail with nothing specific to say.
const codeGuardrailIntervened = policy.GuardrailCodeSemanticMatch

// guardrailName identifies this guardrail in GuardrailDetails.InterveningGuardrail.
const guardrailName = "SemanticPromptGuard"

const (
	GuardrailErrorCode              = 422
	defaultAllowSimilarityThreshold = 0.65 // Similarity threshold (0-1), higher = stricter matching
	defaultDenySimilarityThreshold  = 0.65 // Similarity threshold (0-1), higher = stricter blocking
	defaultTimeoutSeconds           = 5    // Timeout for each embedding request, in seconds (the SDK's unit)
	defaultRequestJSONPath          = "$.messages[-1].content"
)

// PhraseEmbedding represents a configured phrase and its embedding vector.
type PhraseEmbedding struct {
	Phrase    string
	Embedding []float32
}

// SemanticPromptGuardPolicyParams holds configuration for the policy
type SemanticPromptGuardPolicyParams struct {
	JsonPath                 string
	AllowSimilarityThreshold float64 // Similarity threshold (0-1), higher = stricter
	DenySimilarityThreshold  float64 // Similarity threshold (0-1), higher = stricter blocking
	AllowedPhrases           []PhraseEmbedding
	DeniedPhrases            []PhraseEmbedding
	ShowAssessment           bool
}

// SemanticPromptGuardPolicy performs semantic similarity checks against allow/deny lists.
type SemanticPromptGuardPolicy struct {
	embeddingProvider embeddingproviders.EmbeddingProvider
	embeddingConfig   embeddingproviders.EmbeddingProviderConfig
	params            SemanticPromptGuardPolicyParams
	// auth is how the policy authenticates to the embedding provider.
	auth authentication
}

// GetPolicy is the v1alpha2 factory entry point (loaded by v1alpha2 kernels).
func GetPolicy(
	metadata policy.PolicyMetadata,
	params map[string]interface{},
) (policy.Policy, error) {
	p := &SemanticPromptGuardPolicy{}

	// Parse and validate embedding provider configuration (from systemParameters)
	if err := parseEmbeddingConfig(params, p); err != nil {
		return nil, fmt.Errorf("invalid embedding config: %w", err)
	}

	// Initialize embedding provider
	embeddingProvider, err := createEmbeddingProvider(p.embeddingConfig)
	if err != nil {
		return nil, fmt.Errorf("failed to create embedding provider: %w", err)
	}
	p.embeddingProvider = embeddingProvider

	// Parse policy parameters
	requestParams, err := parseParams(params, p)
	if err != nil {
		return nil, fmt.Errorf("invalid parameters: %w", err)
	}
	p.params = requestParams

	return p, nil
}

// Mode returns the processing mode for the semantic prompt guard policy.
func (p *SemanticPromptGuardPolicy) Mode() policy.ProcessingMode {
	return policy.ProcessingMode{
		RequestHeaderMode:  policy.HeaderModeSkip,
		RequestBodyMode:    policy.BodyModeBuffer,
		ResponseHeaderMode: policy.HeaderModeSkip,
		ResponseBodyMode:   policy.BodyModeSkip,
	}
}

// parseEmbeddingConfig parses and validates embedding provider configuration
func parseEmbeddingConfig(params map[string]interface{}, p *SemanticPromptGuardPolicy) error {
	provider, ok := params["embeddingProvider"].(string)
	if !ok || provider == "" {
		return fmt.Errorf("'embeddingProvider' is required")
	}

	embeddingEndpoint, ok := params["embeddingEndpoint"].(string)
	if !ok || embeddingEndpoint == "" {
		return fmt.Errorf("'embeddingEndpoint' is required")
	}

	// Checked before the provider is created, because building the policy embeds the phrases.
	auth, err := parseAuthentication(params)
	if err != nil {
		return err
	}
	if err := checkAllowedEndpoint(params, embeddingEndpoint); err != nil {
		return err
	}

	// embeddingModel is required for OPENAI and MISTRAL, but not for AZURE_OPENAI
	embeddingModel, ok := params["embeddingModel"].(string)
	if !ok || embeddingModel == "" {
		providerUpper := strings.ToUpper(provider)
		if providerUpper == "OPENAI" || providerUpper == "MISTRAL" {
			return fmt.Errorf("'embeddingModel' is required for %s provider", provider)
		}
		// For AZURE_OPENAI, embeddingModel is optional (deployment name is in endpoint)
		embeddingModel = ""
	}

	// In an identity mode the SDK gets tokens for the gateway's identity and the key is never
	// passed on.
	var apiKey, authHeaderName string
	if !auth.usesIdentity() {
		apiKey, ok = params["apiKey"].(string)
		if !ok || apiKey == "" {
			return fmt.Errorf("'apiKey' is required")
		}

		// Set header name based on provider type
		// Azure OpenAI uses "api-key", others use "Authorization"
		authHeaderName = "Authorization"
		if strings.ToUpper(provider) == "AZURE_OPENAI" {
			authHeaderName = "api-key"
		}
	}

	p.embeddingConfig = embeddingproviders.EmbeddingProviderConfig{
		EmbeddingProvider:  strings.ToUpper(provider),
		EmbeddingEndpoint:  embeddingEndpoint,
		APIKey:             apiKey,
		AuthHeaderName:     authHeaderName,
		EmbeddingModel:     embeddingModel, // Empty string is allowed for AZURE_OPENAI (deployment name is in endpoint)
		TimeOut:            strconv.Itoa(defaultTimeoutSeconds),
		AuthenticationType: auth.typ,
		ClientID:           auth.clientID,
		TokenScope:         auth.tokenScope,
	}
	p.auth = auth

	return nil
}

// createEmbeddingProvider creates a new embedding provider based on the config
func createEmbeddingProvider(config embeddingproviders.EmbeddingProviderConfig) (embeddingproviders.EmbeddingProvider, error) {
	var provider embeddingproviders.EmbeddingProvider

	switch config.EmbeddingProvider {
	case "OPENAI":
		provider = &embeddingproviders.OpenAIEmbeddingProvider{}
	case "MISTRAL":
		provider = &embeddingproviders.MistralEmbeddingProvider{}
	case "AZURE_OPENAI":
		provider = &embeddingproviders.AzureOpenAIEmbeddingProvider{}
	default:
		return nil, fmt.Errorf("unsupported embedding provider: %s", config.EmbeddingProvider)
	}

	if err := provider.Init(config); err != nil {
		return nil, fmt.Errorf("failed to initialize embedding provider: %w", err)
	}

	return provider, nil
}

// parseParams parses and validates policy parameters
func parseParams(params map[string]interface{}, p *SemanticPromptGuardPolicy) (SemanticPromptGuardPolicyParams, error) {
	result := SemanticPromptGuardPolicyParams{
		JsonPath: defaultRequestJSONPath,
	}

	// Extract optional jsonPath parameter
	if jsonPathRaw, ok := params["jsonPath"]; ok {
		if jsonPath, ok := jsonPathRaw.(string); ok {
			result.JsonPath = jsonPath
		} else {
			return result, fmt.Errorf("'jsonPath' must be a string")
		}
	}

	result.AllowSimilarityThreshold = parseFloatParam(params, "allowSimilarityThreshold", defaultAllowSimilarityThreshold)
	if result.AllowSimilarityThreshold < 0.0 || result.AllowSimilarityThreshold > 1.0 {
		return result, fmt.Errorf("'allowSimilarityThreshold' must be between 0.0 and 1.0 (similarity range)")
	}

	result.DenySimilarityThreshold = parseFloatParam(params, "denySimilarityThreshold", defaultDenySimilarityThreshold)
	if result.DenySimilarityThreshold < 0.0 || result.DenySimilarityThreshold > 1.0 {
		return result, fmt.Errorf("'denySimilarityThreshold' must be between 0.0 and 1.0 (similarity range)")
	}

	// Extract optional showAssessment parameter
	if showAssessmentRaw, ok := params["showAssessment"]; ok {
		if showAssessment, ok := showAssessmentRaw.(bool); ok {
			result.ShowAssessment = showAssessment
		} else {
			return result, fmt.Errorf("'showAssessment' must be a boolean")
		}
	}

	// Parse allowed phrases from configuration
	allowedPhrases, err := parsePhraseEmbeddings(params["allowedPhrases"], "allowedPhrases")
	if err != nil {
		return result, fmt.Errorf("error parsing allowedPhrases: %w", err)
	}

	// Parse denied phrases from configuration
	deniedPhrases, err := parsePhraseEmbeddings(params["deniedPhrases"], "deniedPhrases")
	if err != nil {
		return result, fmt.Errorf("error parsing deniedPhrases: %w", err)
	}

	if len(allowedPhrases) == 0 && len(deniedPhrases) == 0 {
		return result, fmt.Errorf("at least one allowedPhrases or deniedPhrases entry is required")
	}

	slog.Debug("SemanticPromptGuard: Loaded phrases", "allowedCount", len(allowedPhrases), "deniedCount", len(deniedPhrases))

	// Ensure embeddings for phrases that don't have them
	allowedPhrases, err = p.ensureEmbeddings(allowedPhrases)
	if err != nil {
		return result, fmt.Errorf("error ensuring embeddings for allowed phrases: %w", err)
	}

	deniedPhrases, err = p.ensureEmbeddings(deniedPhrases)
	if err != nil {
		return result, fmt.Errorf("error ensuring embeddings for denied phrases: %w", err)
	}

	result.AllowedPhrases = allowedPhrases
	result.DeniedPhrases = deniedPhrases

	return result, nil
}

// parseFloatParam safely extracts a float64 from various types
func parseFloatParam(params map[string]interface{}, key string, defaultVal float64) float64 {
	if val, ok := params[key]; ok {
		switch v := val.(type) {
		case float64:
			return v
		case float32:
			return float64(v)
		case int:
			return float64(v)
		case int64:
			return float64(v)
		case string:
			parsed, err := strconv.ParseFloat(v, 64)
			if err == nil {
				return parsed
			}
		}
	}
	return defaultVal
}

// parsePhraseEmbeddings parses phrases from configuration (array of strings)
func parsePhraseEmbeddings(raw interface{}, fieldName string) ([]PhraseEmbedding, error) {
	if raw == nil {
		return nil, nil
	}

	list, ok := raw.([]interface{})
	if !ok {
		return nil, fmt.Errorf("%s must be an array", fieldName)
	}

	phrases := make([]PhraseEmbedding, 0, len(list))
	for i, entry := range list {
		phrase, ok := entry.(string)
		if !ok {
			return nil, fmt.Errorf("%s[%d] must be a string", fieldName, i)
		}

		if phrase == "" {
			return nil, fmt.Errorf("%s[%d] cannot be empty", fieldName, i)
		}

		phrases = append(phrases, PhraseEmbedding{
			Phrase:    phrase,
			Embedding: nil, // Will be fetched later
		})
	}

	return phrases, nil
}

// ensureEmbeddings fetches embeddings for all phrases
func (p *SemanticPromptGuardPolicy) ensureEmbeddings(phrases []PhraseEmbedding) ([]PhraseEmbedding, error) {
	if len(phrases) == 0 {
		return phrases, nil
	}

	// Collect all phrase texts
	textsToFetch := make([]string, len(phrases))
	for i, phrase := range phrases {
		if phrase.Phrase == "" {
			return nil, fmt.Errorf("phrase at index %d is empty", i)
		}
		textsToFetch[i] = phrase.Phrase
	}

	// Fetch all embeddings in a single batch call
	slog.Debug("SemanticPromptGuard: Fetching embeddings", "phraseCount", len(textsToFetch))
	embeddingsFloat32, err := p.embeddingProvider.GetEmbeddings(textsToFetch)
	if err != nil {
		return nil, fmt.Errorf("failed to get embeddings: %w", err)
	}

	if len(embeddingsFloat32) != len(textsToFetch) {
		return nil, fmt.Errorf("expected %d embeddings but got %d", len(textsToFetch), len(embeddingsFloat32))
	}

	// Map embeddings back to phrases
	for i, embedding := range embeddingsFloat32 {
		phrases[i].Embedding = embedding
	}

	return phrases, nil
}

// buildGuardrailErrorResponse describes the intervention for the gateway: the code and
// class that decide its analytics category, and the guardrail envelope this policy already
// publishes in its response body.
//
// Direction is always Request here: this guardrail runs only on the request phase, so there
// is no response-side hit to distinguish.
func (p *SemanticPromptGuardPolicy) buildGuardrailErrorResponse(reason string, validationError error, showAssessment bool) *policy.FaultDetails {
	assessment := p.buildAssessmentObject(reason, validationError, showAssessment)

	actionReason, _ := assessment["actionReason"].(string)

	guardrail := &policy.GuardrailDetails{
		InterveningGuardrail: guardrailName,
		Action:               policy.GuardrailActionIntervened,
		ActionReason:         actionReason,
	}
	// Assessments carries the prompt the guardrail existed to stop, so it is populated only
	// where the operator already opted in through showAssessment — the same gate the
	// published response envelope uses.
	if raw, ok := assessment["assessments"]; ok {
		guardrail.Assessments = map[string]any{"assessments": raw}
	}

	return &policy.FaultDetails{
		Code:      codeGuardrailIntervened,
		Type:      policy.FaultTypeGuardrail,
		Direction: policy.DirectionRequest,
		Message:   "Violation of applied semantic prompt guard constraints detected",
		// reason names the prompt content that matched. Description is withheld from the
		// response body by every renderer and reaches fault policies only, which is why
		// the detail belongs here rather than in Message.
		Description: reason,
		Guardrail:   guardrail,
	}
}

// unreadablePromptFault describes a rejection made because no prompt could be read at
// jsonPath, so no comparison ran and there is no semantic verdict to report. The payload
// is the caller's, so it is an invalid request body.
func unreadablePromptFault(description string) *policy.FaultDetails {
	return &policy.FaultDetails{
		Code:        policy.FaultCodeInvalidRequestBody,
		Type:        policy.FaultTypeValidation,
		Direction:   policy.DirectionRequest,
		Message:     "The request body could not be read for the guardrail check",
		Description: description,
	}
}

// checkFailureFault describes a rejection made because the policy could not compare the
// prompt at all (the embedding or the similarity could not be computed), so there is no
// semantic verdict to report: the policy failed its own job.
func checkFailureFault(reason string, err error) *policy.FaultDetails {
	return &policy.FaultDetails{
		Code:        policy.FaultCodeMediationFailed,
		Type:        policy.FaultTypeMediation,
		Direction:   policy.DirectionRequest,
		Message:     "The guardrail check could not be completed",
		Description: reason + ": " + err.Error(),
	}
}

// withFault replaces the fault an error response declares, leaving its status, headers
// and body exactly as they are.
func withFault(action policy.RequestAction, fault *policy.FaultDetails) policy.RequestAction {
	if resp, ok := action.(policy.ImmediateResponse); ok {
		resp.Fault = fault
		return resp
	}
	return action
}

// buildAssessmentObject builds the assessment object
func (p *SemanticPromptGuardPolicy) buildAssessmentObject(reason string, validationError error, showAssessment bool) map[string]interface{} {
	assessment := map[string]interface{}{
		"action":               "GUARDRAIL_INTERVENED",
		"interveningGuardrail": "SemanticPromptGuard",
		"direction":            "REQUEST",
	}

	if validationError != nil {
		assessment["actionReason"] = reason
	} else {
		assessment["actionReason"] = "Violation of applied semantic prompt guard constraints detected."
	}

	if showAssessment {
		if validationError != nil {
			assessment["assessments"] = validationError.Error()
		} else {
			assessment["assessments"] = reason
		}
	}

	return assessment
}

// maxSimilarity finds the maximum cosine similarity between target and phrases
func maxSimilarity(target []float32, phrases []PhraseEmbedding) (float64, PhraseEmbedding, error) {
	if len(phrases) == 0 {
		return 0, PhraseEmbedding{}, nil
	}

	maxSim := -1.0
	var closest PhraseEmbedding

	for _, phrase := range phrases {
		similarity, err := cosineSimilarity(target, phrase.Embedding)
		if err != nil {
			return 0, PhraseEmbedding{}, err
		}

		if similarity > maxSim {
			maxSim = similarity
			closest = phrase
		}
	}

	return maxSim, closest, nil
}

// cosineSimilarity calculates cosine similarity between two vectors
func cosineSimilarity(a, b []float32) (float64, error) {
	if len(a) == 0 || len(b) == 0 {
		return 0, fmt.Errorf("embedding vectors cannot be empty")
	}

	if len(a) != len(b) {
		return 0, fmt.Errorf("embedding dimensions do not match: %d vs %d", len(a), len(b))
	}

	var dot, normA, normB float64
	for i := range a {
		dot += float64(a[i] * b[i])
		normA += float64(a[i] * a[i])
		normB += float64(b[i] * b[i])
	}

	if normA == 0 || normB == 0 {
		return 0, fmt.Errorf("embedding vector norm is zero")
	}

	return dot / (math.Sqrt(normA) * math.Sqrt(normB)), nil
}

// OnRequestBody performs semantic filtering of the incoming prompt.
func (p *SemanticPromptGuardPolicy) OnRequestBody(ctx context.Context, reqCtx *policy.RequestContext, _ map[string]interface{}) policy.RequestAction {
	var content []byte
	if reqCtx.Body != nil {
		content = reqCtx.Body.Content
	}
	return p.validatePayload(ctx, content, p.params).(policy.RequestAction)
}

// validatePayload validates payload using semantic similarity, returning policy actions.
func (p *SemanticPromptGuardPolicy) validatePayload(ctx context.Context, payload []byte, params SemanticPromptGuardPolicyParams) interface{} {
	prompt, err := utils.ExtractStringValueFromJsonpath(payload, params.JsonPath)
	if err != nil {
		return withFault(p.buildErrorResponse("Error extracting value from JSONPath", err, params.ShowAssessment), unreadablePromptFault("Error extracting value from JSONPath: "+err.Error()))
	}

	if prompt == "" {
		return withFault(p.buildErrorResponse("Empty prompt extracted", nil, params.ShowAssessment), unreadablePromptFault("Empty prompt extracted"))
	}

	promptEmbedding, err := p.embeddingProvider.GetEmbedding(prompt)
	if err != nil {
		// With an Azure identity, the client sees only that the token was missing or refused.
		if reason, ok := logTokenFailure(ctx, err, p.auth); ok {
			return withFault(p.buildErrorResponse("Failed to generate embedding for prompt", errNoAccessToken, params.ShowAssessment),
				checkFailureFault(errNoAccessToken.Error(), errors.New(reason)))
		}
		if status, ok := logRefusedToken(ctx, err, p.auth); ok {
			// Only this DEBUG line keeps the provider's answer, which tells the causes apart.
			slog.Debug("SemanticPromptGuard: Error fetching prompt embedding", "error", err)
			return withFault(p.buildErrorResponse("Failed to generate embedding for prompt", errRefusedToken, params.ShowAssessment),
				checkFailureFault(errRefusedToken.Error(), fmt.Errorf("status %d", status)))
		}
		slog.Debug("SemanticPromptGuard: Error fetching prompt embedding", "error", err)
		return withFault(p.buildErrorResponse("Failed to generate embedding for prompt", err, params.ShowAssessment), checkFailureFault("Failed to generate embedding for prompt", err))
	}

	if len(params.DeniedPhrases) > 0 && len(params.AllowedPhrases) == 0 {
		if similarity, phrase, err := maxSimilarity(promptEmbedding, params.DeniedPhrases); err == nil {
			if similarity >= params.DenySimilarityThreshold {
				slog.Debug("SemanticPromptGuard: BLOCKED - prompt too similar to denied phrase", "phrase", phrase.Phrase, "similarity", similarity, "threshold", params.DenySimilarityThreshold)
				reason := fmt.Sprintf("prompt is too similar to denied phrase '%s' (similarity=%.4f)", phrase.Phrase, similarity)
				return p.buildErrorResponse(reason, nil, params.ShowAssessment)
			}
			slog.Debug("SemanticPromptGuard: ALLOWED - prompt does not match denied phrases", "maxSimilarity", similarity, "threshold", params.DenySimilarityThreshold)
		} else {
			slog.Debug("SemanticPromptGuard: Error calculating similarity to denied phrases", "error", err)
			return withFault(p.buildErrorResponse("Error calculating semantic similarity", err, params.ShowAssessment), checkFailureFault("Error calculating semantic similarity", err))
		}
		return policy.UpstreamRequestModifications{}
	} else if len(params.AllowedPhrases) > 0 && len(params.DeniedPhrases) == 0 {
		allowedSimilarity, phrase, err := maxSimilarity(promptEmbedding, params.AllowedPhrases)
		if err != nil {
			slog.Debug("SemanticPromptGuard: Error calculating similarity to allowed phrases", "error", err)
			return withFault(p.buildErrorResponse("Error calculating semantic similarity", err, params.ShowAssessment), checkFailureFault("Error calculating semantic similarity", err))
		}
		if allowedSimilarity >= params.AllowSimilarityThreshold {
			slog.Debug("SemanticPromptGuard: ALLOWED - prompt matches allowed phrase", "phrase", phrase.Phrase, "similarity", allowedSimilarity, "threshold", params.AllowSimilarityThreshold)
			return policy.UpstreamRequestModifications{}
		}
		slog.Debug("SemanticPromptGuard: BLOCKED - prompt does not match allowed phrases", "maxSimilarity", allowedSimilarity, "threshold", params.AllowSimilarityThreshold)
		reason := fmt.Sprintf("prompt is not similar enough to allowed phrases (similarity=%.4f < threshold=%.4f)", allowedSimilarity, params.AllowSimilarityThreshold)
		return p.buildErrorResponse(reason, nil, params.ShowAssessment)
	} else {
		if similarity, phrase, err := maxSimilarity(promptEmbedding, params.DeniedPhrases); err == nil {
			if similarity >= params.DenySimilarityThreshold {
				slog.Debug("SemanticPromptGuard: BLOCKED - prompt too similar to denied phrase", "phrase", phrase.Phrase, "similarity", similarity, "threshold", params.DenySimilarityThreshold)
				reason := fmt.Sprintf("prompt is too similar to denied phrase '%s' (similarity=%.4f)", phrase.Phrase, similarity)
				return p.buildErrorResponse(reason, nil, params.ShowAssessment)
			}
		} else {
			slog.Debug("SemanticPromptGuard: Error calculating similarity to denied phrases", "error", err)
			return withFault(p.buildErrorResponse("Error calculating semantic similarity", err, params.ShowAssessment), checkFailureFault("Error calculating semantic similarity", err))
		}

		allowedSimilarity, phrase, err := maxSimilarity(promptEmbedding, params.AllowedPhrases)
		if err != nil {
			slog.Debug("SemanticPromptGuard: Error calculating similarity to allowed phrases", "error", err)
			return withFault(p.buildErrorResponse("Error calculating semantic similarity", err, params.ShowAssessment), checkFailureFault("Error calculating semantic similarity", err))
		}
		if allowedSimilarity >= params.AllowSimilarityThreshold {
			slog.Debug("SemanticPromptGuard: ALLOWED - prompt matches allowed phrase", "phrase", phrase.Phrase, "similarity", allowedSimilarity, "threshold", params.AllowSimilarityThreshold)
			return policy.UpstreamRequestModifications{}
		}
		slog.Debug("SemanticPromptGuard: BLOCKED - prompt does not match allowed phrases", "maxSimilarity", allowedSimilarity, "threshold", params.AllowSimilarityThreshold)
		reason := fmt.Sprintf("prompt is not similar enough to allowed phrases (similarity=%.4f < threshold=%.4f)", allowedSimilarity, params.AllowSimilarityThreshold)
		return p.buildErrorResponse(reason, nil, params.ShowAssessment)
	}
}

// buildErrorResponse builds a policy error response for request phase.
func (p *SemanticPromptGuardPolicy) buildErrorResponse(reason string, validationError error, showAssessment bool) policy.RequestAction {
	assessment := p.buildAssessmentObject(reason, validationError, showAssessment)
	analyticsMetadata := map[string]interface{}{
		"isGuardrailHit": true,
		"guardrailName":  "SemanticPromptGuard",
	}

	responseBody := map[string]interface{}{
		"type":    "SEMANTIC_PROMPT_GUARD",
		"message": assessment,
	}

	bodyBytes, err := json.Marshal(responseBody)
	if err != nil {
		bodyBytes = []byte(`{"type":"SEMANTIC_PROMPT_GUARD","message":"Internal error"}`)
	}

	return policy.ImmediateResponse{
		StatusCode:        GuardrailErrorCode,
		AnalyticsMetadata: analyticsMetadata,
		Headers: map[string]string{
			"Content-Type": "application/json",
		},
		Body:    bodyBytes,
		IsFault: true,
		Fault:   p.buildGuardrailErrorResponse(reason, validationError, showAssessment),
	}
}
