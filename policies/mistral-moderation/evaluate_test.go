/*
 *  Copyright (c) 2026, WSO2 LLC. (http://www.wso2.org) All Rights Reserved.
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

package mistralmoderation

import (
	"reflect"
	"testing"

	policy "github.com/wso2/api-platform/sdk/core/policy/v1alpha2"
)

func lowScores() map[string]float64 {
	scores := map[string]float64{}
	for _, c := range supportedCategories {
		scores[c] = 0.01
	}
	return scores
}

func TestEvaluateThresholds(t *testing.T) {
	thresholds := map[string]float64{
		categorySexual:             0.5,
		categoryViolenceAndThreats: 0.5,
		categoryCriminal:           0.4,
	}

	t.Run("all below thresholds", func(t *testing.T) {
		eval, err := evaluateThresholds(thresholds, &moderationResult{CategoryScores: lowScores()})
		if err != nil || eval.violated() {
			t.Fatalf("expected no violation, got %+v, %v", eval, err)
		}
	})

	t.Run("one exceeds", func(t *testing.T) {
		scores := lowScores()
		scores[categoryViolenceAndThreats] = 0.99
		eval, err := evaluateThresholds(thresholds, &moderationResult{
			CategoryScores: scores,
			Categories:     map[string]bool{categoryViolenceAndThreats: true},
		})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		want := []categoryViolation{{Category: categoryViolenceAndThreats, Score: 0.99, Threshold: 0.5, Flagged: true}}
		if !reflect.DeepEqual(eval.Violations, want) {
			t.Errorf("violations = %+v, want %+v", eval.Violations, want)
		}
	})

	t.Run("multiple exceed, highest score first", func(t *testing.T) {
		scores := lowScores()
		scores[categorySexual] = 0.6
		scores[categoryViolenceAndThreats] = 0.95
		scores[categoryCriminal] = 0.7
		eval, err := evaluateThresholds(thresholds, &moderationResult{CategoryScores: scores})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		want := []string{categoryViolenceAndThreats, categoryCriminal, categorySexual}
		if got := eval.categoryNames(); !reflect.DeepEqual(got, want) {
			t.Errorf("categories = %v, want %v", got, want)
		}
	})

	t.Run("score equal to threshold violates", func(t *testing.T) {
		scores := lowScores()
		scores[categorySexual] = 0.5
		eval, _ := evaluateThresholds(thresholds, &moderationResult{CategoryScores: scores})
		if !eval.violated() || eval.Violations[0].Category != categorySexual {
			t.Errorf("expected sexual to violate at its threshold, got %+v", eval)
		}
	})

	t.Run("disabled category is ignored", func(t *testing.T) {
		scores := lowScores()
		scores[categoryPII] = 1.0 // pii has no threshold
		eval, err := evaluateThresholds(thresholds, &moderationResult{CategoryScores: scores})
		if err != nil || eval.violated() {
			t.Errorf("expected no violation, got %+v, %v", eval, err)
		}
	})

	t.Run("the boolean flag does not decide", func(t *testing.T) {
		eval, _ := evaluateThresholds(thresholds, &moderationResult{
			CategoryScores: lowScores(),
			Categories:     map[string]bool{categorySexual: true},
		})
		if eval.violated() {
			t.Errorf("a flag with a score below the threshold must not violate: %+v", eval)
		}
	})

	t.Run("missing score for an enabled category is an error", func(t *testing.T) {
		scores := lowScores()
		delete(scores, categoryCriminal)
		if _, err := evaluateThresholds(thresholds, &moderationResult{CategoryScores: scores}); err == nil {
			t.Error("expected an error")
		}
	})

	t.Run("missing score for a disabled category is fine", func(t *testing.T) {
		scores := lowScores()
		delete(scores, categoryLaw)
		if _, err := evaluateThresholds(thresholds, &moderationResult{CategoryScores: scores}); err != nil {
			t.Errorf("unexpected error: %v", err)
		}
	})

	t.Run("threshold 0 blocks everything", func(t *testing.T) {
		eval, _ := evaluateThresholds(map[string]float64{categoryLaw: 0}, &moderationResult{CategoryScores: map[string]float64{categoryLaw: 0}})
		if !eval.violated() {
			t.Error("expected a violation")
		}
	})
}

func TestGuardrailCodeFor(t *testing.T) {
	want := map[string]string{
		categorySexual:                policy.GuardrailCodeSexual,
		categoryHateAndDiscrimination: policy.GuardrailCodeHate,
		categoryViolenceAndThreats:    policy.GuardrailCodeViolence,
		categorySelfHarm:              policy.GuardrailCodeSelfHarm,
		categoryDangerous:             policy.GuardrailCodeDangerousActivity,
		categoryCriminal:              policy.GuardrailCodeDangerousActivity,
		categoryJailbreaking:          policy.GuardrailCodePromptInjection,
		categoryPII:                   policy.GuardrailCodePII,
		categoryHealth:                policy.GuardrailCodeUnsafeContent,
		categoryFinancial:             policy.GuardrailCodeUnsafeContent,
		categoryLaw:                   policy.GuardrailCodeUnsafeContent,
	}
	if len(want) != len(supportedCategories) {
		t.Fatalf("test covers %d categories, policy supports %d", len(want), len(supportedCategories))
	}
	for category, code := range want {
		if got := guardrailCodeFor(category); got != code {
			t.Errorf("%s: code %s, want %s", category, got, code)
		}
		if !policy.IsGuardrailCode(guardrailCodeFor(category)) {
			t.Errorf("%s: %s is not in the guardrail range", category, code)
		}
	}
}
