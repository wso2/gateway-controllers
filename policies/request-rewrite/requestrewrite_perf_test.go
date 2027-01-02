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
 */

package requestrewrite

import (
	"bytes"
	"context"
	"log/slog"
	"testing"

	policy "github.com/wso2/api-platform/sdk/core/policy/v1alpha2"
)

func TestGetPolicy_PreparsesAndLogsAtDebug(t *testing.T) {
	var buf bytes.Buffer
	orig := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelInfo})))
	defer slog.SetDefault(orig)

	params := map[string]interface{}{
		"match": map[string]interface{}{
			"headers": []interface{}{
				map[string]interface{}{"name": "x-env", "type": "REGEX", "value": "^prod$"},
			},
		},
		"pathRewrite": map[string]interface{}{
			"type": "ReplaceRegexMatch",
			"replaceRegexMatch": map[string]interface{}{
				"pattern":      `^/items/([0-9]+)$`,
				"substitution": `/v2/items/\1`,
			},
		},
		"queryRewrite": map[string]interface{}{
			"rules": []interface{}{
				map[string]interface{}{"action": "Add", "name": "source", "value": "gw"},
			},
		},
		"methodRewrite": "post",
	}

	pol, err := GetPolicy(policy.PolicyMetadata{}, params)
	if err != nil {
		t.Fatalf("GetPolicy returned unexpected error: %v", err)
	}
	rw := pol.(*RequestRewritePolicy)
	if !rw.parsed || rw.cfg == nil {
		t.Fatalf("expected pre-parsed policyConfig on returned instance")
	}
	if rw.cfg.Match.Headers[0].compiledRe == nil {
		t.Fatalf("expected header regex to be pre-compiled")
	}
	if rw.cfg.PathRewrite.ReplaceRegexMatch.compiledRe == nil {
		t.Fatalf("expected path regex to be pre-compiled")
	}

	ctx := makeCtx("/api/v1", "/items/{id}", "/api/v1/items/42", map[string][]string{"x-env": {"prod"}})
	res := rw.OnRequestHeaders(context.Background(), ctx, params)
	assertPath(t, res, "/api/v1/v2/items/42?source=gw")
	assertMethod(t, res, "POST")
	if buf.Len() != 0 {
		t.Fatalf("expected no INFO log output on rewrite hot path, got: %s", buf.String())
	}
}

func BenchmarkRequestRewrite_OnRequestHeaders(b *testing.B) {
	params := map[string]interface{}{
		"queryRewrite": map[string]interface{}{
			"rules": []interface{}{
				map[string]interface{}{"action": "Add", "name": "source", "value": "gw"},
			},
		},
	}
	ctx := makeCtx("/api/v1", "/items", "/api/v1/items", nil)
	orig := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&bytes.Buffer{}, &slog.HandlerOptions{Level: slog.LevelInfo})))
	defer slog.SetDefault(orig)

	b.Run("unparsed_zero_value", func(b *testing.B) {
		p := &RequestRewritePolicy{}
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			_ = p.OnRequestHeaders(context.Background(), ctx, params)
		}
	})

	b.Run("preparsed_GetPolicy", func(b *testing.B) {
		pol, err := GetPolicy(policy.PolicyMetadata{}, params)
		if err != nil {
			b.Fatal(err)
		}
		p := pol.(*RequestRewritePolicy)
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			_ = p.OnRequestHeaders(context.Background(), ctx, params)
		}
	})
}

func BenchmarkRequestRewrite_RegexPath(b *testing.B) {
	params := map[string]interface{}{
		"pathRewrite": map[string]interface{}{
			"type": "ReplaceRegexMatch",
			"replaceRegexMatch": map[string]interface{}{
				"pattern":      `^/items/([0-9]+)$`,
				"substitution": `/v2/items/\1`,
			},
		},
	}
	ctx := makeCtx("/api/v1", "/items/{id}", "/api/v1/items/42", nil)
	orig := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&bytes.Buffer{}, &slog.HandlerOptions{Level: slog.LevelInfo})))
	defer slog.SetDefault(orig)

	b.Run("unparsed_zero_value", func(b *testing.B) {
		p := &RequestRewritePolicy{}
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			_ = p.OnRequestHeaders(context.Background(), ctx, params)
		}
	})

	b.Run("preparsed_GetPolicy", func(b *testing.B) {
		pol, err := GetPolicy(policy.PolicyMetadata{}, params)
		if err != nil {
			b.Fatal(err)
		}
		p := pol.(*RequestRewritePolicy)
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			_ = p.OnRequestHeaders(context.Background(), ctx, params)
		}
	})
}
