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
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	embeddingproviders "github.com/wso2/api-platform/sdk/ai/embeddings"
	policy "github.com/wso2/api-platform/sdk/core/policy/v1alpha2"
)

type mockEmbeddingProvider struct {
	getEmbeddingFn  func(input string) ([]float32, error)
	getEmbeddingsFn func(inputs []string) ([][]float32, error)
}

func (m *mockEmbeddingProvider) Init(config embeddingproviders.EmbeddingProviderConfig) error {
	return nil
}

func (m *mockEmbeddingProvider) GetType() string {
	return "MOCK"
}

func (m *mockEmbeddingProvider) GetEmbedding(input string) ([]float32, error) {
	if m.getEmbeddingFn != nil {
		return m.getEmbeddingFn(input)
	}
	return []float32{1, 0}, nil
}

func (m *mockEmbeddingProvider) GetEmbeddings(inputs []string) ([][]float32, error) {
	if m.getEmbeddingsFn != nil {
		return m.getEmbeddingsFn(inputs)
	}
	result := make([][]float32, len(inputs))
	for i := range inputs {
		result[i] = []float32{float32(i + 1), 0}
	}
	return result, nil
}

func TestGetPolicy_InvalidEmbeddingConfig(t *testing.T) {
	_, err := GetPolicy(policy.PolicyMetadata{}, map[string]interface{}{})
	if err == nil {
		t.Fatalf("expected error for missing embedding config")
	}
	if !strings.Contains(err.Error(), "invalid embedding config") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestParseEmbeddingConfig(t *testing.T) {
	tests := []struct {
		name           string
		params         map[string]interface{}
		wantHeader     string
		wantModel      string
		wantErrContain string
	}{
		{
			name: "openai success",
			params: map[string]interface{}{
				"embeddingProvider": "OPENAI",
				"embeddingEndpoint": "http://example.com",
				"embeddingModel":    "text-embedding-3-small",
				"apiKey":            "secret",
			},
			wantHeader: "Authorization",
			wantModel:  "text-embedding-3-small",
		},
		{
			name: "azure openai without model",
			params: map[string]interface{}{
				"embeddingProvider": "AZURE_OPENAI",
				"embeddingEndpoint": "http://example.com",
				"apiKey":            "secret",
			},
			wantHeader: "api-key",
			wantModel:  "",
		},
		{
			name: "missing provider",
			params: map[string]interface{}{
				"embeddingEndpoint": "http://example.com",
				"embeddingModel":    "m",
				"apiKey":            "secret",
			},
			wantErrContain: "'embeddingProvider' is required",
		},
		{
			name: "openai missing model",
			params: map[string]interface{}{
				"embeddingProvider": "OPENAI",
				"embeddingEndpoint": "http://example.com",
				"apiKey":            "secret",
			},
			wantErrContain: "'embeddingModel' is required",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := &SemanticPromptGuardPolicy{}
			err := parseEmbeddingConfig(tt.params, p)
			if tt.wantErrContain != "" {
				if err == nil {
					t.Fatalf("expected error, got nil")
				}
				if !strings.Contains(err.Error(), tt.wantErrContain) {
					t.Fatalf("error mismatch: got %q, want contain %q", err.Error(), tt.wantErrContain)
				}
				return
			}

			if err != nil {
				t.Fatalf("parseEmbeddingConfig failed: %v", err)
			}
			if p.embeddingConfig.AuthHeaderName != tt.wantHeader {
				t.Fatalf("unexpected auth header: got %q, want %q", p.embeddingConfig.AuthHeaderName, tt.wantHeader)
			}
			if p.embeddingConfig.EmbeddingModel != tt.wantModel {
				t.Fatalf("unexpected embedding model: got %q, want %q", p.embeddingConfig.EmbeddingModel, tt.wantModel)
			}
		})
	}
}

func TestParseParams(t *testing.T) {
	basePolicy := &SemanticPromptGuardPolicy{
		embeddingProvider: &mockEmbeddingProvider{},
	}

	tests := []struct {
		name           string
		params         map[string]interface{}
		wantErrContain string
		wantJSONPath   string
		wantAssessment bool
		wantAllowed    int
		wantDenied     int
	}{
		{
			name: "valid allowed and denied phrases",
			params: map[string]interface{}{
				"jsonPath":                 "$.prompt",
				"allowSimilarityThreshold": 0.7,
				"denySimilarityThreshold":  0.8,
				"showAssessment":           true,
				"allowedPhrases":           []interface{}{"safe"},
				"deniedPhrases":            []interface{}{"attack"},
			},
			wantJSONPath:   "$.prompt",
			wantAssessment: true,
			wantAllowed:    1,
			wantDenied:     1,
		},
		{
			name: "default jsonPath when omitted",
			params: map[string]interface{}{
				"allowedPhrases": []interface{}{"safe"},
			},
			wantJSONPath:   defaultRequestJSONPath,
			wantAssessment: false,
			wantAllowed:    1,
			wantDenied:     0,
		},
		{
			name: "invalid jsonPath type",
			params: map[string]interface{}{
				"jsonPath":       true,
				"allowedPhrases": []interface{}{"safe"},
			},
			wantErrContain: "'jsonPath' must be a string",
		},
		{
			name: "invalid allow threshold",
			params: map[string]interface{}{
				"allowSimilarityThreshold": 2.0,
				"allowedPhrases":           []interface{}{"safe"},
			},
			wantErrContain: "'allowSimilarityThreshold' must be between 0.0 and 1.0",
		},
		{
			name: "invalid deny threshold",
			params: map[string]interface{}{
				"denySimilarityThreshold": -1.0,
				"allowedPhrases":          []interface{}{"safe"},
			},
			wantErrContain: "'denySimilarityThreshold' must be between 0.0 and 1.0",
		},
		{
			name: "invalid showAssessment type",
			params: map[string]interface{}{
				"showAssessment": "true",
				"allowedPhrases": []interface{}{"safe"},
			},
			wantErrContain: "'showAssessment' must be a boolean",
		},
		{
			name: "invalid allowed phrases type",
			params: map[string]interface{}{
				"allowedPhrases": "safe",
			},
			wantErrContain: "error parsing allowedPhrases",
		},
		{
			name:           "no allowed or denied phrases",
			params:         map[string]interface{}{},
			wantErrContain: "at least one allowedPhrases or deniedPhrases entry is required",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := &SemanticPromptGuardPolicy{embeddingProvider: basePolicy.embeddingProvider}
			got, err := parseParams(tt.params, p)
			if tt.wantErrContain != "" {
				if err == nil {
					t.Fatalf("expected error, got nil")
				}
				if !strings.Contains(err.Error(), tt.wantErrContain) {
					t.Fatalf("error mismatch: got %q, want contain %q", err.Error(), tt.wantErrContain)
				}
				return
			}

			if err != nil {
				t.Fatalf("parseParams failed: %v", err)
			}
			if got.JsonPath != tt.wantJSONPath {
				t.Fatalf("unexpected jsonPath: got %q, want %q", got.JsonPath, tt.wantJSONPath)
			}
			if got.ShowAssessment != tt.wantAssessment {
				t.Fatalf("unexpected showAssessment: got %v, want %v", got.ShowAssessment, tt.wantAssessment)
			}
			if len(got.AllowedPhrases) != tt.wantAllowed || len(got.DeniedPhrases) != tt.wantDenied {
				t.Fatalf("unexpected phrase counts: allowed=%d denied=%d (want %d/%d)",
					len(got.AllowedPhrases), len(got.DeniedPhrases), tt.wantAllowed, tt.wantDenied)
			}
			if tt.wantAllowed > 0 && got.AllowedPhrases[0].Embedding == nil {
				t.Fatalf("expected allowed phrase embeddings to be populated")
			}
			if tt.wantDenied > 0 && got.DeniedPhrases[0].Embedding == nil {
				t.Fatalf("expected denied phrase embeddings to be populated")
			}
		})
	}
}

func TestEnsureEmbeddings(t *testing.T) {
	tests := []struct {
		name           string
		provider       *mockEmbeddingProvider
		phrases        []PhraseEmbedding
		wantErrContain string
	}{
		{
			name: "success",
			provider: &mockEmbeddingProvider{
				getEmbeddingsFn: func(inputs []string) ([][]float32, error) {
					return [][]float32{{1, 0}, {0, 1}}, nil
				},
			},
			phrases: []PhraseEmbedding{{Phrase: "a"}, {Phrase: "b"}},
		},
		{
			name: "provider error",
			provider: &mockEmbeddingProvider{
				getEmbeddingsFn: func(inputs []string) ([][]float32, error) {
					return nil, errors.New("provider failed")
				},
			},
			phrases:        []PhraseEmbedding{{Phrase: "a"}},
			wantErrContain: "failed to get embeddings",
		},
		{
			name: "count mismatch",
			provider: &mockEmbeddingProvider{
				getEmbeddingsFn: func(inputs []string) ([][]float32, error) {
					return [][]float32{{1, 0}}, nil
				},
			},
			phrases:        []PhraseEmbedding{{Phrase: "a"}, {Phrase: "b"}},
			wantErrContain: "expected 2 embeddings but got 1",
		},
		{
			name:           "empty phrase",
			provider:       &mockEmbeddingProvider{},
			phrases:        []PhraseEmbedding{{Phrase: ""}},
			wantErrContain: "phrase at index 0 is empty",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := &SemanticPromptGuardPolicy{embeddingProvider: tt.provider}
			got, err := p.ensureEmbeddings(tt.phrases)
			if tt.wantErrContain != "" {
				if err == nil {
					t.Fatalf("expected error, got nil")
				}
				if !strings.Contains(err.Error(), tt.wantErrContain) {
					t.Fatalf("error mismatch: got %q, want contain %q", err.Error(), tt.wantErrContain)
				}
				return
			}

			if err != nil {
				t.Fatalf("ensureEmbeddings failed: %v", err)
			}
			if len(got) != len(tt.phrases) {
				t.Fatalf("unexpected count: got %d, want %d", len(got), len(tt.phrases))
			}
			for _, phrase := range got {
				if len(phrase.Embedding) == 0 {
					t.Fatalf("expected embedding for phrase %q", phrase.Phrase)
				}
			}
		})
	}
}

func TestParsePhraseEmbeddings(t *testing.T) {
	tests := []struct {
		name           string
		raw            interface{}
		wantCount      int
		wantErrContain string
	}{
		{name: "nil raw", raw: nil, wantCount: 0},
		{name: "valid array", raw: []interface{}{"a", "b"}, wantCount: 2},
		{name: "not array", raw: "a", wantErrContain: "must be an array"},
		{name: "non string entry", raw: []interface{}{1}, wantErrContain: "must be a string"},
		{name: "empty entry", raw: []interface{}{""}, wantErrContain: "cannot be empty"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := parsePhraseEmbeddings(tt.raw, "allowedPhrases")
			if tt.wantErrContain != "" {
				if err == nil {
					t.Fatalf("expected error, got nil")
				}
				if !strings.Contains(err.Error(), tt.wantErrContain) {
					t.Fatalf("error mismatch: got %q, want contain %q", err.Error(), tt.wantErrContain)
				}
				return
			}

			if err != nil {
				t.Fatalf("parsePhraseEmbeddings failed: %v", err)
			}
			if len(got) != tt.wantCount {
				t.Fatalf("unexpected count: got %d, want %d", len(got), tt.wantCount)
			}
		})
	}
}

func TestParseFloatParam(t *testing.T) {
	params := map[string]interface{}{
		"float64": float64(0.1),
		"float32": float32(0.2),
		"int":     int(3),
		"int64":   int64(4),
		"string":  "0.5",
		"bad":     "x",
	}

	if got := parseFloatParam(params, "float64", 1); got != 0.1 {
		t.Fatalf("unexpected float64 parse: %v", got)
	}
	if got := parseFloatParam(params, "float32", 1); math.Abs(got-0.2) > 1e-6 {
		t.Fatalf("unexpected float32 parse: %v", got)
	}
	if got := parseFloatParam(params, "int", 1); got != 3 {
		t.Fatalf("unexpected int parse: %v", got)
	}
	if got := parseFloatParam(params, "int64", 1); got != 4 {
		t.Fatalf("unexpected int64 parse: %v", got)
	}
	if got := parseFloatParam(params, "string", 1); got != 0.5 {
		t.Fatalf("unexpected string parse: %v", got)
	}
	if got := parseFloatParam(params, "bad", 1); got != 1 {
		t.Fatalf("expected default for bad string, got %v", got)
	}
	if got := parseFloatParam(params, "missing", 1); got != 1 {
		t.Fatalf("expected default for missing key, got %v", got)
	}
}

func TestSemanticPromptGuardPolicy_OnRequestAndValidatePayload(t *testing.T) {
	tests := []struct {
		name               string
		payload            string
		params             SemanticPromptGuardPolicyParams
		provider           *mockEmbeddingProvider
		wantImmediate      bool
		wantStatus         int
		wantAssessment     bool
		wantAssessmentText string
	}{
		{
			name:    "jsonpath extraction error",
			payload: `{"message":"hi"}`,
			params: SemanticPromptGuardPolicyParams{
				JsonPath:       "$.prompt",
				ShowAssessment: true,
			},
			provider:       &mockEmbeddingProvider{},
			wantImmediate:  true,
			wantStatus:     GuardrailErrorCode,
			wantAssessment: true,
		},
		{
			name:    "empty extracted prompt",
			payload: `{"prompt":""}`,
			params: SemanticPromptGuardPolicyParams{
				JsonPath:       "$.prompt",
				ShowAssessment: true,
			},
			provider:       &mockEmbeddingProvider{},
			wantImmediate:  true,
			wantStatus:     GuardrailErrorCode,
			wantAssessment: true,
		},
		{
			name:    "embedding provider error",
			payload: `{"prompt":"hello"}`,
			params: SemanticPromptGuardPolicyParams{
				JsonPath:       "$.prompt",
				DeniedPhrases:  []PhraseEmbedding{{Phrase: "ban", Embedding: []float32{1, 0}}},
				ShowAssessment: true,
			},
			provider: &mockEmbeddingProvider{
				getEmbeddingFn: func(input string) ([]float32, error) {
					return nil, errors.New("boom")
				},
			},
			wantImmediate:  true,
			wantStatus:     GuardrailErrorCode,
			wantAssessment: true,
		},
		{
			name:    "deny list blocks",
			payload: `{"prompt":"hello"}`,
			params: SemanticPromptGuardPolicyParams{
				JsonPath:                "$.prompt",
				DenySimilarityThreshold: 0.8,
				DeniedPhrases:           []PhraseEmbedding{{Phrase: "ban", Embedding: []float32{1, 0}}},
				ShowAssessment:          true,
			},
			provider: &mockEmbeddingProvider{
				getEmbeddingFn: func(input string) ([]float32, error) {
					return []float32{1, 0}, nil
				},
			},
			wantImmediate:      true,
			wantStatus:         GuardrailErrorCode,
			wantAssessment:     true,
			wantAssessmentText: "denied phrase",
		},
		{
			name:    "deny list allows",
			payload: `{"prompt":"hello"}`,
			params: SemanticPromptGuardPolicyParams{
				JsonPath:                "$.prompt",
				DenySimilarityThreshold: 0.9,
				DeniedPhrases:           []PhraseEmbedding{{Phrase: "ban", Embedding: []float32{0, 1}}},
			},
			provider: &mockEmbeddingProvider{
				getEmbeddingFn: func(input string) ([]float32, error) {
					return []float32{1, 0}, nil
				},
			},
			wantImmediate: false,
		},
		{
			name:    "allow list allows",
			payload: `{"prompt":"hello"}`,
			params: SemanticPromptGuardPolicyParams{
				JsonPath:                 "$.prompt",
				AllowSimilarityThreshold: 0.8,
				AllowedPhrases:           []PhraseEmbedding{{Phrase: "safe", Embedding: []float32{1, 0}}},
			},
			provider: &mockEmbeddingProvider{
				getEmbeddingFn: func(input string) ([]float32, error) {
					return []float32{1, 0}, nil
				},
			},
			wantImmediate: false,
		},
		{
			name:    "allow list blocks",
			payload: `{"prompt":"hello"}`,
			params: SemanticPromptGuardPolicyParams{
				JsonPath:                 "$.prompt",
				AllowSimilarityThreshold: 0.8,
				AllowedPhrases:           []PhraseEmbedding{{Phrase: "safe", Embedding: []float32{0, 1}}},
				ShowAssessment:           true,
			},
			provider: &mockEmbeddingProvider{
				getEmbeddingFn: func(input string) ([]float32, error) {
					return []float32{1, 0}, nil
				},
			},
			wantImmediate:      true,
			wantStatus:         GuardrailErrorCode,
			wantAssessment:     true,
			wantAssessmentText: "not similar enough",
		},
		{
			name:    "both lists deny takes precedence",
			payload: `{"prompt":"hello"}`,
			params: SemanticPromptGuardPolicyParams{
				JsonPath:                 "$.prompt",
				AllowSimilarityThreshold: 0.5,
				DenySimilarityThreshold:  0.5,
				AllowedPhrases:           []PhraseEmbedding{{Phrase: "safe", Embedding: []float32{1, 0}}},
				DeniedPhrases:            []PhraseEmbedding{{Phrase: "ban", Embedding: []float32{1, 0}}},
			},
			provider: &mockEmbeddingProvider{
				getEmbeddingFn: func(input string) ([]float32, error) {
					return []float32{1, 0}, nil
				},
			},
			wantImmediate: true,
			wantStatus:    GuardrailErrorCode,
		},
		{
			name:    "similarity error due to dimension mismatch",
			payload: `{"prompt":"hello"}`,
			params: SemanticPromptGuardPolicyParams{
				JsonPath:      "$.prompt",
				DeniedPhrases: []PhraseEmbedding{{Phrase: "ban", Embedding: []float32{1, 0, 1}}},
			},
			provider: &mockEmbeddingProvider{
				getEmbeddingFn: func(input string) ([]float32, error) {
					return []float32{1, 0}, nil
				},
			},
			wantImmediate: true,
			wantStatus:    GuardrailErrorCode,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := &SemanticPromptGuardPolicy{
				embeddingProvider: tt.provider,
				params:            tt.params,
			}

			ctx := &policy.RequestContext{
				SharedContext: &policy.SharedContext{RequestID: "r1", Metadata: map[string]interface{}{}},
				Body:          &policy.Body{Content: []byte(tt.payload), Present: true, EndOfStream: true},
			}

			action := p.OnRequestBody(context.Background(), ctx, nil)
			if !tt.wantImmediate {
				if _, ok := action.(policy.UpstreamRequestModifications); !ok {
					t.Fatalf("expected UpstreamRequestModifications, got %T", action)
				}
				return
			}

			resp, ok := action.(policy.ImmediateResponse)
			if !ok {
				t.Fatalf("expected ImmediateResponse, got %T", action)
			}
			if resp.StatusCode != tt.wantStatus {
				t.Fatalf("unexpected status: got %d, want %d", resp.StatusCode, tt.wantStatus)
			}

			message := decodeSemanticPromptGuardMessage(t, resp.Body)
			if tt.wantAssessment {
				if _, ok := message["assessments"]; !ok {
					t.Fatalf("expected assessments in error message")
				}
			}
			if tt.wantAssessmentText != "" {
				assessments := ""
				if v, ok := message["assessments"].(string); ok {
					assessments = v
				}
				if !strings.Contains(assessments, tt.wantAssessmentText) {
					t.Fatalf("assessment mismatch: got %q, want contain %q", assessments, tt.wantAssessmentText)
				}
			}
		})
	}
}

func TestBuildAssessmentObject(t *testing.T) {
	p := &SemanticPromptGuardPolicy{}

	withErrNoAssessment := p.buildAssessmentObject("reason", errors.New("err details"), false)
	if withErrNoAssessment["actionReason"] != "reason" {
		t.Fatalf("expected custom reason with validation error, got %v", withErrNoAssessment["actionReason"])
	}
	if _, ok := withErrNoAssessment["assessments"]; ok {
		t.Fatalf("did not expect assessments when showAssessment=false")
	}

	withoutErrWithAssessment := p.buildAssessmentObject("friendly reason", nil, true)
	if withoutErrWithAssessment["actionReason"] != "Violation of applied semantic prompt guard constraints detected." {
		t.Fatalf("unexpected actionReason: %v", withoutErrWithAssessment["actionReason"])
	}
	if withoutErrWithAssessment["assessments"] != "friendly reason" {
		t.Fatalf("unexpected assessments: %v", withoutErrWithAssessment["assessments"])
	}
}

func TestMaxSimilarityAndCosineSimilarity(t *testing.T) {
	t.Run("maxSimilarity picks closest", func(t *testing.T) {
		target := []float32{1, 0}
		phrases := []PhraseEmbedding{
			{Phrase: "first", Embedding: []float32{0, 1}},
			{Phrase: "second", Embedding: []float32{1, 0}},
		}

		sim, closest, err := maxSimilarity(target, phrases)
		if err != nil {
			t.Fatalf("maxSimilarity failed: %v", err)
		}
		if sim < 0.99 {
			t.Fatalf("expected high similarity, got %f", sim)
		}
		if closest.Phrase != "second" {
			t.Fatalf("unexpected closest phrase: %q", closest.Phrase)
		}
	})

	t.Run("cosineSimilarity errors", func(t *testing.T) {
		if _, err := cosineSimilarity(nil, []float32{1}); err == nil {
			t.Fatalf("expected error for empty vector")
		}
		if _, err := cosineSimilarity([]float32{1}, []float32{1, 2}); err == nil {
			t.Fatalf("expected error for dimension mismatch")
		}
		if _, err := cosineSimilarity([]float32{0, 0}, []float32{1, 0}); err == nil {
			t.Fatalf("expected error for zero norm")
		}
	})

	t.Run("maxSimilarity empty phrases", func(t *testing.T) {
		sim, closest, err := maxSimilarity([]float32{1, 0}, nil)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if sim != 0 {
			t.Fatalf("expected similarity 0, got %f", sim)
		}
		if !reflect.DeepEqual(closest, PhraseEmbedding{}) {
			t.Fatalf("expected zero closest phrase, got %+v", closest)
		}
	})
}

func decodeSemanticPromptGuardMessage(t *testing.T, body []byte) map[string]interface{} {
	t.Helper()
	var outer map[string]interface{}
	if err := json.Unmarshal(body, &outer); err != nil {
		t.Fatalf("failed to unmarshal response body: %v", err)
	}
	message, ok := outer["message"].(map[string]interface{})
	if !ok {
		t.Fatalf("expected message object, got %T", outer["message"])
	}
	return message
}

// TestSemanticPromptGuard_InterventionDeclaresFault covers the funnel every rejection this
// policy makes passes through. It runs on the request phase only, so Direction is always
func TestSemanticPromptGuard_InterventionDeclaresFault(t *testing.T) {
	p := &SemanticPromptGuardPolicy{}

	action := p.buildErrorResponse("blocked prompt detail", nil, false)
	resp, ok := action.(policy.ImmediateResponse)
	if !ok {
		t.Fatalf("expected ImmediateResponse, got %T", action)
	}
	if !resp.IsFault {
		t.Fatalf("expected IsFault=true on a guardrail intervention")
	}
	if resp.Fault == nil {
		t.Fatalf("expected Error to be populated")
	}
	if resp.Fault.Code != codeGuardrailIntervened {
		t.Fatalf("expected Error.Code=%q, got %q", codeGuardrailIntervened, resp.Fault.Code)
	}
	if resp.Fault.Type != policy.FaultTypeGuardrail {
		t.Fatalf("expected Error.Type=%q, got %q", policy.FaultTypeGuardrail, resp.Fault.Type)
	}
	if resp.Fault.Direction != policy.DirectionRequest {
		t.Fatalf("expected Error.Direction=%q, got %q", policy.DirectionRequest, resp.Fault.Direction)
	}
	if resp.Fault.Description == "" {
		t.Fatalf("expected Error.Description to carry the blocked detail")
	}
	if resp.Fault.Guardrail == nil || resp.Fault.Guardrail.InterveningGuardrail != guardrailName {
		t.Fatalf("expected the guardrail envelope to name %q, got %+v", guardrailName, resp.Fault.Guardrail)
	}
}

// TestSemanticPromptGuard_AssessmentsGatedByShowAssessment covers the field that must not
// leak: Assessments holds the prompt the guardrail existed to stop.
func TestSemanticPromptGuard_AssessmentsGatedByShowAssessment(t *testing.T) {
	p := &SemanticPromptGuardPolicy{}

	for _, show := range []bool{false, true} {
		name := "showAssessment=false"
		if show {
			name = "showAssessment=true"
		}
		t.Run(name, func(t *testing.T) {
			action := p.buildErrorResponse("blocked prompt detail", nil, show)
			resp := action.(policy.ImmediateResponse)
			if resp.Fault == nil || resp.Fault.Guardrail == nil {
				t.Fatalf("expected the guardrail error to be populated")
			}
			got := resp.Fault.Guardrail.Assessments
			if show && got == nil {
				t.Fatalf("expected Assessments when showAssessment=true")
			}
			if !show && got != nil {
				t.Fatalf("Assessments must stay empty when showAssessment=false, got %v", got)
			}
		})
	}
}

// TestSemanticPromptGuard_NoVerdictDeclaresFault pins the rejections made without a
// semantic verdict: a prompt that cannot be read is the caller's, and an embedding the
// policy cannot generate is its own failure. The client response is the one the policy
// returned before the fault was declared.
func TestSemanticPromptGuard_NoVerdictDeclaresFault(t *testing.T) {
	params := SemanticPromptGuardPolicyParams{JsonPath: "$.prompt", DeniedPhrases: []PhraseEmbedding{{Phrase: "x", Embedding: []float32{1, 0}}}, DenySimilarityThreshold: 0.9}

	for _, tc := range []struct {
		name     string
		provider *mockEmbeddingProvider
		payload  string
		wantBody string
		wantCode string
		wantType string
	}{
		{"unreadable prompt", &mockEmbeddingProvider{}, `not-json`, `{"message":{"action":"GUARDRAIL_INTERVENED","actionReason":"Error extracting value from JSONPath","direction":"REQUEST","interveningGuardrail":"SemanticPromptGuard"},"type":"SEMANTIC_PROMPT_GUARD"}`, policy.FaultCodeInvalidRequestBody, policy.FaultTypeValidation},
		{"empty prompt", &mockEmbeddingProvider{}, `{"prompt":""}`, `{"message":{"action":"GUARDRAIL_INTERVENED","actionReason":"Violation of applied semantic prompt guard constraints detected.","direction":"REQUEST","interveningGuardrail":"SemanticPromptGuard"},"type":"SEMANTIC_PROMPT_GUARD"}`, policy.FaultCodeInvalidRequestBody, policy.FaultTypeValidation},
		{"embedding failure", &mockEmbeddingProvider{getEmbeddingFn: func(string) ([]float32, error) {
			return nil, errors.New("provider unavailable")
		}}, `{"prompt":"hello"}`, `{"message":{"action":"GUARDRAIL_INTERVENED","actionReason":"Failed to generate embedding for prompt","direction":"REQUEST","interveningGuardrail":"SemanticPromptGuard"},"type":"SEMANTIC_PROMPT_GUARD"}`, policy.FaultCodeMediationFailed, policy.FaultTypeMediation},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := &SemanticPromptGuardPolicy{embeddingProvider: tc.provider}
			got, ok := p.validatePayload(context.Background(), []byte(tc.payload), params).(policy.ImmediateResponse)
			if !ok {
				t.Fatalf("expected ImmediateResponse")
			}
			if got.StatusCode != 422 || string(got.Body) != tc.wantBody || len(got.Headers) != 1 || got.Headers["Content-Type"] != "application/json" {
				t.Fatalf("client response changed: got %d %v %s, want 422 %s", got.StatusCode, got.Headers, got.Body, tc.wantBody)
			}
			if !got.IsFault || got.Fault == nil {
				t.Fatalf("expected the rejection to declare a fault")
			}
			if got.Fault.Code != tc.wantCode || got.Fault.Type != tc.wantType || got.Fault.Direction != policy.DirectionRequest {
				t.Fatalf("expected fault %s/%s/%s, got %+v", tc.wantCode, tc.wantType, policy.DirectionRequest, got.Fault)
			}
			if got.Fault.Guardrail != nil {
				t.Fatalf("a rejection without a verdict must not carry guardrail details, got %+v", got.Fault.Guardrail)
			}
		})
	}
}

const (
	testAzureEndpoint = "https://res.openai.azure.com/openai/deployments/d/embeddings?api-version=2024-10-21"
	testIdentityID    = "00000000-0000-0000-0000-000000000001"
)

// azureParams returns an Azure OpenAI embedding config with extra merged in.
func azureParams(extra map[string]interface{}) map[string]interface{} {
	params := map[string]interface{}{
		"embeddingProvider": "AZURE_OPENAI",
		"embeddingEndpoint": testAzureEndpoint,
	}
	for k, v := range extra {
		params[k] = v
	}
	return params
}

func TestParseEmbeddingConfigIdentityModeNeedsNoKey(t *testing.T) {
	p := &SemanticPromptGuardPolicy{}
	err := parseEmbeddingConfig(azureParams(map[string]interface{}{
		"azureAuth": map[string]interface{}{"authenticationType": "workload-identity", "clientId": testIdentityID},
	}), p)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	c := p.embeddingConfig
	if c.AuthenticationType != "workload-identity" || c.ClientID != testIdentityID || c.TokenScope != embeddingproviders.DefaultTokenScope {
		t.Fatalf("identity not passed on: %+v", c)
	}
	if c.APIKey != "" || c.AuthHeaderName != "" {
		t.Fatalf("an identity mode must not carry a key: %+v", c)
	}
	if p.auth.typ != "workload-identity" {
		t.Fatalf("expected p.auth.typ workload-identity, got %q", p.auth.typ)
	}
}

func TestParseEmbeddingConfigIdentityModeDropsTheKey(t *testing.T) {
	p := &SemanticPromptGuardPolicy{}
	err := parseEmbeddingConfig(azureParams(map[string]interface{}{
		"azureAuth": map[string]interface{}{"authenticationType": "workload-identity", "clientId": testIdentityID},
		"apiKey":    "gateway-key",
	}), p)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if p.embeddingConfig.APIKey != "" || p.embeddingConfig.AuthHeaderName != "" {
		t.Fatalf("the gateway's key must not be passed on in an identity mode: %+v", p.embeddingConfig)
	}
}

func TestParseEmbeddingConfigAPIKeyModeStillNeedsAKey(t *testing.T) {
	err := parseEmbeddingConfig(azureParams(nil), &SemanticPromptGuardPolicy{})
	if err == nil || !strings.Contains(err.Error(), "'apiKey' is required") {
		t.Fatalf("expected the key to be required, got %v", err)
	}
}

func TestParseEmbeddingConfigAPIKeyModeIgnoresLeftoverIdentityFields(t *testing.T) {
	p := &SemanticPromptGuardPolicy{}
	err := parseEmbeddingConfig(azureParams(map[string]interface{}{
		"azureAuth": map[string]interface{}{"authenticationType": "api-key", "clientId": "x", "scope": "y"},
		"apiKey":    "k",
	}), p)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	c := p.embeddingConfig
	if c.AuthenticationType != "api-key" || c.ClientID != "" || c.TokenScope != "" || c.APIKey != "k" || c.AuthHeaderName != "api-key" {
		t.Fatalf("unexpected config: %+v", c)
	}
}

func TestParseEmbeddingConfigRefusesAnUnlistedType(t *testing.T) {
	err := parseEmbeddingConfig(azureParams(map[string]interface{}{
		"embeddingAllowedAuthTypes": []interface{}{"workload-identity"},
		"apiKey":                    "k",
	}), &SemanticPromptGuardPolicy{})
	if err == nil || !strings.Contains(err.Error(), `"api-key" is not allowed`) {
		t.Fatalf("expected api-key to be refused, got %v", err)
	}
}

func TestParseEmbeddingConfigRefusesAnUnlistedEndpoint(t *testing.T) {
	err := parseEmbeddingConfig(azureParams(map[string]interface{}{
		"embeddingAllowedEndpoints": []interface{}{"https://other.openai.azure.com"},
		"apiKey":                    "k",
	}), &SemanticPromptGuardPolicy{})
	if err == nil || !strings.Contains(err.Error(), "is not allowed on this gateway") {
		t.Fatalf("expected the endpoint to be refused, got %v", err)
	}
}

func TestGetPolicyChecksTheAllowlistBeforeEmbeddingThePhrases(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	_, err := GetPolicy(policy.PolicyMetadata{}, map[string]interface{}{
		"embeddingProvider":         "AZURE_OPENAI",
		"embeddingEndpoint":         srv.URL + "/openai/deployments/d/embeddings?api-version=x",
		"apiKey":                    "k",
		"deniedPhrases":             []interface{}{"hack the system"},
		"embeddingAllowedEndpoints": []interface{}{"https://other.openai.azure.com"},
	})
	if err == nil || !strings.Contains(err.Error(), "is not allowed on this gateway") {
		t.Fatalf("expected the endpoint to be refused, got %v", err)
	}
	if n := hits.Load(); n != 0 {
		t.Fatalf("a refused endpoint must not be called, got %d calls", n)
	}
}

func TestGetPolicyRejectsAnIdentityWithANonAzureProvider(t *testing.T) {
	_, err := GetPolicy(policy.PolicyMetadata{}, map[string]interface{}{
		"embeddingProvider": "OPENAI",
		"embeddingModel":    "m",
		"embeddingEndpoint": "https://api.openai.com/v1/embeddings",
		"azureAuth":         map[string]interface{}{"authenticationType": "workload-identity"},
		"deniedPhrases":     []interface{}{"hack the system"},
	})
	if err == nil || !strings.Contains(err.Error(), "only supported for the AZURE_OPENAI embedding provider") {
		t.Fatalf("expected the identity to be refused for OPENAI, got %v", err)
	}
}

func TestGetPolicyFailsWhenTheContainerAppIdentityIsUnavailable(t *testing.T) {
	t.Setenv("IDENTITY_ENDPOINT", "")
	t.Setenv("IDENTITY_HEADER", "")
	_, err := GetPolicy(policy.PolicyMetadata{}, azureParams(map[string]interface{}{
		"azureAuth":     map[string]interface{}{"authenticationType": "container-apps"},
		"deniedPhrases": []interface{}{"hack the system"},
	}))
	if err == nil || !strings.Contains(err.Error(), `authentication type "container-apps" can't be used`) || !strings.Contains(err.Error(), "IDENTITY_ENDPOINT") {
		t.Fatalf("expected the missing identity to fail the build, got %v", err)
	}
}

func TestGetPolicyGivesUpOnASlowEmbeddingProvider(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Reading the body lets the server see the client hang up, so Close doesn't wait 7 s.
		_, _ = io.Copy(io.Discard, r.Body)
		select {
		case <-time.After(7 * time.Second):
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"data":[{"embedding":[0.1,0.2,0.3]}]}`))
		case <-r.Context().Done():
		}
	}))
	defer srv.Close()

	start := time.Now()
	_, err := GetPolicy(policy.PolicyMetadata{}, map[string]interface{}{
		"embeddingProvider": "OPENAI",
		"embeddingModel":    "m",
		"embeddingEndpoint": srv.URL,
		"apiKey":            "k",
		"deniedPhrases":     []interface{}{"hack the system"},
	})
	elapsed := time.Since(start)
	if err == nil {
		t.Fatalf("expected the build to fail on a provider slower than the timeout, but it built after %s", elapsed)
	}
	if elapsed > 6*time.Second {
		t.Fatalf("expected the embedding request to stop after about 5 s, took %s: %v", elapsed, err)
	}
	t.Logf("build failed after %s: %v", elapsed, err)
}
