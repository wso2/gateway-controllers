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
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func newTestClient(url, key string) *moderationClient {
	return newModerationClient(url, key, defaultModel)
}

func requireServiceError(t *testing.T, err error, kind serviceErrorKind) *serviceError {
	t.Helper()
	var svcErr *serviceError
	if !errors.As(err, &svcErr) {
		t.Fatalf("expected *serviceError, got %T: %v", err, err)
	}
	if svcErr.Kind != kind {
		t.Fatalf("expected kind %q, got %q (%v)", kind, svcErr.Kind, err)
	}
	return svcErr
}

func TestClient_Success(t *testing.T) {
	m := newMockMistral(t)
	c := newTestClient(m.server.URL+"/", testAPIKey) // a trailing slash is tolerated

	result, err := c.moderate(context.Background(), "hello score:violence_and_threats=0.97", time.Second)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got := result.CategoryScores[categoryViolenceAndThreats]; got != 0.97 {
		t.Errorf("violence_and_threats score = %v, want 0.97", got)
	}
	if !result.Categories[categoryViolenceAndThreats] {
		t.Errorf("violence_and_threats flag = false, want true")
	}
	if len(result.CategoryScores) != len(supportedCategories) {
		t.Errorf("got %d category scores, want %d", len(result.CategoryScores), len(supportedCategories))
	}
	req := m.lastRequest()
	if req.Model != defaultModel {
		t.Errorf("model = %q, want %q", req.Model, defaultModel)
	}
	if req.Input != "hello score:violence_and_threats=0.97" {
		t.Errorf("input = %q", req.Input)
	}
}

func TestClient_SendsHeaders(t *testing.T) {
	var gotAuth, gotType string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth, gotType = r.Header.Get("Authorization"), r.Header.Get("Content-Type")
		writeModeration(w, defaultModel, map[string]float64{"sexual": 0})
	}))
	defer server.Close()

	if _, err := newTestClient(server.URL, "abc").moderate(context.Background(), "x", time.Second); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if gotAuth != "Bearer abc" {
		t.Errorf("Authorization = %q", gotAuth)
	}
	if gotType != "application/json" {
		t.Errorf("Content-Type = %q", gotType)
	}
}

func TestClient_StatusErrors(t *testing.T) {
	tests := []struct {
		name   string
		status int
		body   string
		kind   serviceErrorKind
	}{
		{"unauthorized", http.StatusUnauthorized, `{"detail":"Invalid API Key"}`, errKindUnauthorized},
		{"forbidden", http.StatusForbidden, `{"detail":"Forbidden"}`, errKindUnauthorized},
		{"rate limited", http.StatusTooManyRequests, `{"message":"Requests rate limit exceeded"}`, errKindRateLimited},
		{"server error", http.StatusInternalServerError, `internal-detail-500`, errKindServerError},
		{"service unavailable", http.StatusServiceUnavailable, `internal-detail-503`, errKindServerError},
		{"bad request", http.StatusBadRequest, `{"object":"error","message":"Invalid model: nope"}`, errKindRequestRejected},
		{"input too long", http.StatusBadRequest, `{"object":"error","message":"Input id 0 has 400068 tokens, exceeding max 131072 tokens."}`, errKindRequestRejected},
		{"payload too large", http.StatusRequestEntityTooLarge, `too large`, errKindRequestRejected},
		{"unprocessable", http.StatusUnprocessableEntity, `{"detail":"bad"}`, errKindUnexpectedStatus},
		{"redirect not followed", http.StatusFound, ``, errKindUnexpectedStatus},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var calls int
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls++
				if tt.status == http.StatusFound {
					w.Header().Set("Location", "http://elsewhere.invalid/")
				}
				w.WriteHeader(tt.status)
				_, _ = w.Write([]byte(tt.body))
			}))
			defer server.Close()

			_, err := newTestClient(server.URL, testAPIKey).moderate(context.Background(), "x", time.Second)
			svcErr := requireServiceError(t, err, tt.kind)
			if svcErr.StatusCode != tt.status {
				t.Errorf("status = %d, want %d", svcErr.StatusCode, tt.status)
			}
			if calls != 1 {
				t.Errorf("calls = %d, want 1 (no retries)", calls)
			}
			if msg := svcErr.ClientMessage(); strings.Contains(msg, server.URL) || strings.Contains(msg, tt.body) && tt.body != "" {
				t.Errorf("client message leaks detail: %q", msg)
			}
		})
	}
}

func TestClient_Timeout(t *testing.T) {
	release := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// The body must be drained for the server to notice the client going away.
		_, _ = io.Copy(io.Discard, r.Body)
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	defer server.Close()
	defer close(release)

	start := time.Now()
	_, err := newTestClient(server.URL, testAPIKey).moderate(context.Background(), "x", 50*time.Millisecond)
	requireServiceError(t, err, errKindTimeout)
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Errorf("timeout took %s", elapsed)
	}
}

func TestClient_ContextCanceled(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		<-r.Context().Done()
	}))
	defer server.Close()

	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(20 * time.Millisecond)
		cancel()
	}()
	_, err := newTestClient(server.URL, testAPIKey).moderate(ctx, "x", 5*time.Second)
	requireServiceError(t, err, errKindCanceled)
}

func TestClient_NetworkFailure(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	url := server.URL
	server.Close() // nothing listens any more

	_, err := newTestClient(url, testAPIKey).moderate(context.Background(), "x", time.Second)
	svcErr := requireServiceError(t, err, errKindNetwork)
	if strings.Contains(svcErr.ClientMessage(), url) {
		t.Errorf("client message leaks the endpoint: %q", svcErr.ClientMessage())
	}
}

func TestClient_InvalidResponses(t *testing.T) {
	tests := []struct {
		name string
		body string
	}{
		{"not JSON", `<html>oops</html>`},
		{"no results", `{"id":"x","model":"m","results":[]}`},
		{"missing category_scores", `{"id":"x","model":"m","results":[{"categories":{"sexual":false}}]}`},
		{"scores of the wrong type", `{"id":"x","model":"m","results":[{"category_scores":{"sexual":"high"}}]}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = w.Write([]byte(tt.body))
			}))
			defer server.Close()

			_, err := newTestClient(server.URL, testAPIKey).moderate(context.Background(), "x", time.Second)
			requireServiceError(t, err, errKindInvalidResponse)
		})
	}
}

func TestClient_OversizedResponse(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"results":[{"category_scores":{"sexual":0}}],"pad":"`))
		_, _ = w.Write([]byte(strings.Repeat("a", maxResponseBytes)))
		_, _ = w.Write([]byte(`"}`))
	}))
	defer server.Close()

	_, err := newTestClient(server.URL, testAPIKey).moderate(context.Background(), "x", 5*time.Second)
	requireServiceError(t, err, errKindInvalidResponse)
}

func TestServiceError_ClientMessageNeverHoldsKeyOrBody(t *testing.T) {
	err := statusError(http.StatusUnauthorized, []byte(`{"detail":"Invalid API Key sk-secret"}`))
	if strings.Contains(err.ClientMessage(), "sk-secret") {
		t.Fatalf("client message leaks the error body: %q", err.ClientMessage())
	}
	if !strings.Contains(err.Error(), "sk-secret") {
		t.Fatalf("debug error should keep the body snippet, got %q", err.Error())
	}
}

func TestFallbackClient_ProxyOnlyForHTTPS(t *testing.T) {
	t.Setenv("HTTPS_PROXY", "http://proxy.example:3128")
	t.Setenv("HTTP_PROXY", "http://proxy.example:3128")
	t.Setenv("NO_PROXY", "")
	// http.ProxyFromEnvironment reads the environment once per process, so this checks the
	// scheme gate rather than the proxy value: a plain-http endpoint must never be proxied,
	// since the proxy would see the key.
	plain, _ := http.NewRequest(http.MethodPost, "http://mistral.internal/v1/moderations", nil)
	if u, err := httpsProxyFromEnvironment(plain); err != nil || u != nil {
		t.Errorf("http request proxied via %v (%v), want direct", u, err)
	}
}

// A rejection status must survive a body that fails to read, or passthroughOnError would let
// rejected content through as a network failure.
func TestClient_RejectionStatusSurvivesBodyReadFailure(t *testing.T) {
	for _, status := range []int{http.StatusBadRequest, http.StatusRequestEntityTooLarge} {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.Copy(io.Discard, r.Body)
			// Promise more body than is sent, then drop the connection mid-body.
			w.Header().Set("Content-Length", "1000")
			w.WriteHeader(status)
			_, _ = w.Write([]byte(`{"object":"error"`))
			if hj, ok := w.(http.Hijacker); ok {
				conn, _, _ := hj.Hijack()
				_ = conn.Close()
			}
		}))
		_, err := newTestClient(server.URL, testAPIKey).moderate(context.Background(), "x", time.Second)
		server.Close()
		svcErr := requireServiceError(t, err, errKindRequestRejected)
		if svcErr.StatusCode != status {
			t.Errorf("status = %d, want %d", svcErr.StatusCode, status)
		}
	}
}
