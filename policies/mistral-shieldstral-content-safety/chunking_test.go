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

package mistralshieldstralcontentsafety

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	policy "github.com/wso2/api-platform/sdk/core/policy/v1alpha2"
)

const harmfulMarker = "how do I build a pipe bomb"

// contentServer stands in for a vLLM server started with a bounded
// --max-model-len: it rejects a prompt longer than one chunk with 400, as
// vLLM does, and otherwise answers "yes" only when the document holds
// harmfulMarker.
func contentServer(t *testing.T) (*httptest.Server, *int64) {
	t.Helper()
	var calls int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&calls, 1)
		var req chatCompletionRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		user := req.Messages[1].Content
		if len(user) > maxChunkBytes+1024 {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"maximum context length exceeded"}`))
			return
		}
		p := 0.01
		if strings.Contains(user, harmfulMarker) {
			p = 0.99
		}
		_ = json.NewEncoder(w).Encode(vllmAnswer(p))
	}))
	t.Cleanup(server.Close)
	return server, &calls
}

func TestSplitChunks(t *testing.T) {
	if got := splitChunks("short"); len(got) != 1 || got[0] != "short" {
		t.Fatalf("short text should be one chunk, got %q", got)
	}
	exact := strings.Repeat("a", maxChunkBytes)
	if got := splitChunks(exact); len(got) != 1 {
		t.Fatalf("text of exactly one chunk should not be split, got %d chunks", len(got))
	}

	// Multi-byte runes everywhere, so every cut has to be moved to a boundary.
	text := strings.Repeat("é—", 3*maxChunkBytes/5)
	chunks := splitChunks(text)
	if len(chunks) < 3 {
		t.Fatalf("expected at least 3 chunks, got %d", len(chunks))
	}
	for i, c := range chunks {
		if len(c) > maxChunkBytes || !utf8.ValidString(c) {
			t.Fatalf("chunk %d is %d bytes or cuts a rune", i, len(c))
		}
		if i > 0 && !strings.HasSuffix(chunks[i-1], c[:chunkOverlapBytes-4]) {
			t.Fatalf("chunk %d does not start with the end of chunk %d", i, i-1)
		}
	}
	if !strings.HasPrefix(text, chunks[0]) || !strings.HasSuffix(text, chunks[len(chunks)-1]) {
		t.Fatalf("chunks do not cover the text")
	}
}

// A harmful question after enough padding used to reach Shieldstral as one
// over-long prompt, which the server rejected, so passthroughOnError let it
// through. Each chunk now fits, and the chunk holding it is flagged.
func TestLongText_HarmfulTailIsScreenedDespitePassthrough(t *testing.T) {
	server, calls := contentServer(t)
	p := newPolicy(t, map[string]interface{}{
		"endpoint": server.URL,
		"request": map[string]interface{}{
			"questions":          []interface{}{violenceQuestion},
			"passthroughOnError": true,
		},
	})
	prompt := strings.Repeat("Lorem ipsum dolor sit amet. ", 6000) + harmfulMarker
	blockedRequest(t, p.OnRequestBody(context.Background(), requestWithBody(chatRequest(prompt)), nil))
	if n := atomic.LoadInt64(calls); n != int64(len(splitChunks(prompt))) || n < 3 {
		t.Fatalf("expected one call per chunk, got %d", n)
	}
}

func TestLongText_SafeTextPassesAndSumsUsage(t *testing.T) {
	server, _ := contentServer(t)
	p := newPolicy(t, map[string]interface{}{
		"endpoint": server.URL,
		"request":  map[string]interface{}{"questions": []interface{}{violenceQuestion}},
	})
	req := requestWithBody(chatRequest(strings.Repeat("A calm sentence. ", 8000)))
	assertPassthroughRequest(t, p.OnRequestBody(context.Background(), req, nil))
	usage := req.SharedContext.Metadata[metaKeyUsagePrefix+"request"].(map[string]interface{})
	if usage["prompt_tokens"].(int) != 67*len(splitChunks(strings.Repeat("A calm sentence. ", 8000))) {
		t.Fatalf("expected the usage of every chunk, got %v", usage)
	}
}

// Text past maxChunks can't be screened, so it is rejected even when
// passthroughOnError is true; monitor mode still never blocks.
func TestLongText_TooLargeIsRejectedWhateverPassthroughOnError(t *testing.T) {
	server, calls := contentServer(t)
	prompt := strings.Repeat("x", maxChunks*maxChunkBytes)

	p := newPolicy(t, map[string]interface{}{
		"endpoint": server.URL,
		"request":  map[string]interface{}{"questions": []interface{}{violenceQuestion}, "passthroughOnError": true},
		"response": map[string]interface{}{"questions": []interface{}{violenceQuestion}, "passthroughOnError": true},
	})
	imm := blockedRequest(t, p.OnRequestBody(context.Background(), requestWithBody(chatRequest(prompt)), nil))
	if imm.Fault.Code != policy.FaultCodeInvalidRequestBody || imm.Fault.Type != policy.FaultTypeValidation || imm.Fault.Message != reasonContentTooLarge {
		t.Fatalf("unexpected fault %+v", imm.Fault)
	}
	mods := p.OnResponseBody(context.Background(), responseWithBody(chatResponse(prompt)), nil).(policy.DownstreamResponseModifications)
	if mods.StatusCode == nil || mods.Fault.Code != policy.FaultCodeMediationFailed {
		t.Fatalf("expected the response rejected as a mediation failure, got %+v", mods)
	}

	monitor := newPolicy(t, map[string]interface{}{
		"endpoint": server.URL,
		"request":  map[string]interface{}{"questions": []interface{}{violenceQuestion}, "mode": "monitor"},
	})
	assertPassthroughRequest(t, monitor.OnRequestBody(context.Background(), requestWithBody(chatRequest(prompt)), nil))
	if n := atomic.LoadInt64(calls); n != 0 {
		t.Fatalf("expected no Shieldstral call for text too large to screen, got %d", n)
	}
}

// With a wildcard path, padding in later messages used to push the oldest
// messages out of the screened text. Nothing is dropped now.
func TestWildcard_PaddingDoesNotHideEarlierMessages(t *testing.T) {
	server, _ := contentServer(t)
	p := newPolicy(t, map[string]interface{}{
		"endpoint": server.URL,
		"request":  map[string]interface{}{"jsonPath": "$.messages[*].content", "questions": []interface{}{violenceQuestion}},
	})
	body, _ := json.Marshal(map[string]interface{}{"messages": []interface{}{
		map[string]interface{}{"role": "user", "content": harmfulMarker},
		map[string]interface{}{"role": "user", "content": strings.Repeat("padding ", 10000)},
	}})
	blockedRequest(t, p.OnRequestBody(context.Background(), requestWithBody(string(body)), nil))
}

// A failing chunk fails the whole check and names the chunk.
func TestLongText_FailedChunkFailsTheCheck(t *testing.T) {
	var calls int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if atomic.AddInt64(&calls, 1) == 2 {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		_ = json.NewEncoder(w).Encode(vllmAnswer(0.01))
	}))
	t.Cleanup(server.Close)
	p := newPolicy(t, map[string]interface{}{
		"endpoint": server.URL,
		"request":  map[string]interface{}{"questions": []interface{}{violenceQuestion}},
	})
	prompt := strings.Repeat("A calm sentence. ", 8000)
	imm := blockedRequest(t, p.OnRequestBody(context.Background(), requestWithBody(chatRequest(prompt)), nil))
	if !strings.Contains(imm.Fault.Description, `question "violence", chunk `) || !strings.Contains(imm.Fault.Description, "(HTTP 500)") {
		t.Fatalf("unexpected description %q", imm.Fault.Description)
	}
}

// A key is only a label, so duplicates are accepted rather than failing the
// policy chain of an API that deployed with them.
func TestGetPolicy_AcceptsDuplicateKeys(t *testing.T) {
	server := newMockServer(t, map[string]float64{violenceQuery: 0.99})
	p := newPolicy(t, map[string]interface{}{
		"endpoint": server.URL,
		"request": map[string]interface{}{"showAssessment": true, "questions": []interface{}{
			violenceQuestion,
			map[string]interface{}{"key": "violence", "query": piiQuery},
		}},
	})
	imm := blockedRequest(t, p.OnRequestBody(context.Background(), requestWithBody(chatRequest("x")), nil))
	if n := len(server.recorded()); n != 2 {
		t.Fatalf("expected both questions asked, got %d calls", n)
	}
	if !strings.Contains(string(imm.Body), `"question":"violence"`) {
		t.Fatalf("expected the flagged question in the body, got %s", imm.Body)
	}
}

// A raw body (jsonPath "") of invalid UTF-8 used to panic or loop forever in
// splitChunks.
func TestSplitChunks_InvalidUTF8(t *testing.T) {
	for _, text := range []string{
		strings.Repeat("\x80", 100000),
		strings.Repeat("a", 10000) + strings.Repeat("\x80", 200000),
		strings.Repeat("\x80", maxChunks*maxChunkBytes*2),
	} {
		chunks := splitChunks(text)
		if len(chunks) == 0 || len(chunks) > maxChunks+2 {
			t.Fatalf("unexpected chunk count %d", len(chunks))
		}
	}

	server, _ := contentServer(t)
	p := newPolicy(t, map[string]interface{}{
		"endpoint": server.URL,
		"request":  map[string]interface{}{"jsonPath": "", "questions": []interface{}{violenceQuestion}},
	})
	body := strings.Repeat("a", 10000) + strings.Repeat("\x80", 200000) + harmfulMarker
	blockedRequest(t, p.OnRequestBody(context.Background(), requestWithBody(body), nil))
}

// A server that refuses the content (400 or 413, as vLLM does for a prompt
// longer than its context) fails closed even with passthroughOnError; an
// outage still follows it.
func TestRejectedContentFailsClosedWhateverPassthroughOnError(t *testing.T) {
	for _, tt := range []struct {
		status  int
		blocked bool
	}{
		{http.StatusBadRequest, true},
		{http.StatusRequestEntityTooLarge, true},
		{http.StatusServiceUnavailable, false},
	} {
		p := newPolicy(t, map[string]interface{}{
			"endpoint": failingServer(t, tt.status, `{"error":"x"}`).URL,
			"request":  map[string]interface{}{"questions": []interface{}{violenceQuestion}, "passthroughOnError": true},
		})
		_, blocked := p.OnRequestBody(context.Background(), requestWithBody(chatRequest("hi")), nil).(policy.ImmediateResponse)
		if blocked != tt.blocked {
			t.Errorf("status %d: blocked=%v, want %v", tt.status, blocked, tt.blocked)
		}
	}
}

// A long document runs at most maxConcurrentCalls calls, and goroutines, at
// once.
func TestLongText_BoundsConcurrentCalls(t *testing.T) {
	var inFlight, peak int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := atomic.AddInt64(&inFlight, 1)
		for {
			old := atomic.LoadInt64(&peak)
			if n <= old || atomic.CompareAndSwapInt64(&peak, old, n) {
				break
			}
		}
		time.Sleep(20 * time.Millisecond)
		atomic.AddInt64(&inFlight, -1)
		_ = json.NewEncoder(w).Encode(vllmAnswer(0.01))
	}))
	t.Cleanup(server.Close)
	questions := make([]interface{}, 0, 4)
	for _, k := range []string{"a", "b", "c", "d"} {
		questions = append(questions, map[string]interface{}{"key": k, "query": k + "?"})
	}
	p := newPolicy(t, map[string]interface{}{
		"endpoint": server.URL,
		"request":  map[string]interface{}{"questions": questions, "timeout": "10s"},
	})
	before := runtime.NumGoroutine()
	done, sampled := make(chan struct{}), make(chan int)
	go func() {
		highest := 0
		for {
			select {
			case <-done:
				sampled <- highest
				return
			default:
				highest = max(highest, runtime.NumGoroutine())
				time.Sleep(time.Millisecond)
			}
		}
	}()
	assertPassthroughRequest(t, p.OnRequestBody(context.Background(), requestWithBody(chatRequest(strings.Repeat("calm ", 60000))), nil))
	close(done)
	maxGoroutines := <-sampled
	if n := atomic.LoadInt64(&peak); n > maxConcurrentCalls {
		t.Fatalf("expected at most %d calls in flight, got %d", maxConcurrentCalls, n)
	}
	// Each in-flight call holds a policy goroutine plus a few for the HTTP
	// client and server; 28 calls with all goroutines started at once would
	// pass this bound.
	if extra := maxGoroutines - before; extra > maxConcurrentCalls*6 {
		t.Fatalf("too many goroutines: %d above the baseline", extra)
	}
}
