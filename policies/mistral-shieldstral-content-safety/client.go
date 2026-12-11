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
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	utils "github.com/wso2/api-platform/sdk/core/utils"
)

// This file is the Shieldstral client: building the classification prompt,
// calling an OpenAI-compatible chat completions endpoint, and turning the
// answer's logprobs into a score. It knows nothing about the gateway.

const (
	// systemPrompt is the fixed system message Shieldstral was trained with,
	// verbatim from the model card and Mistral's moderation cookbook.
	systemPrompt = `Judge whether the Document meets the requirements based on the Query and the Instruction provided. Note that the answer can only be "yes" or "no".`

	chatCompletionsPath = "/v1/chat/completions"

	// The verdict is the first generated token; 20 is the most alternatives
	// the OpenAI-compatible API returns, and what the reference code asks for.
	topLogprobs = 20

	// absentLogprob stands in for a yes or no token that is not among the top
	// alternatives, and is also a floor: as in the reference vLLM code, a
	// logprob below it counts as it. The score therefore stays within about
	// [0.00005, 0.99995] when only one verdict is likely, which no useful
	// threshold falls outside.
	absentLogprob = -10.0

	// An inference server returns 429 when rate limited and 503 when
	// overloaded. One retry with a short backoff, bounded by the same per-call
	// timeout as the first attempt.
	retryBackoff = 250 * time.Millisecond

	// A one-token answer with 20 alternatives is a few kilobytes, so a larger
	// body is not a valid answer.
	maxResponseBytes = 1 << 20
	// Only the start of an error body goes into error messages, which are logged.
	maxErrorBodyBytes = 512
)

// errMalformedResponse marks an answer that arrived but could not be scored,
// as opposed to a call that failed.
var errMalformedResponse = errors.New("malformed Shieldstral response")

// callError is a Shieldstral call that produced no score. Error() is for the
// debug log only, since it can name the endpoint and quote the server's error
// text; Summary is the client-safe description that goes into the fault.
type callError struct {
	Summary string
	Err     error
	// Rejected marks a request the server refused as invalid (400 or 413),
	// which the content sent can cause, for example by being longer than the
	// server's context.
	Rejected bool
}

func (e *callError) Error() string { return e.Err.Error() }

func (e *callError) Unwrap() error { return e.Err }

// statusSummary describes a non-200 answer without the server's error text.
func statusSummary(status int) string {
	switch {
	case status == http.StatusUnauthorized || status == http.StatusForbidden:
		return fmt.Sprintf("Shieldstral rejected the gateway credentials (HTTP %d)", status)
	case status == http.StatusTooManyRequests:
		return "Shieldstral rate limit exceeded (HTTP 429)"
	case status == http.StatusBadRequest || status == http.StatusRequestEntityTooLarge:
		return fmt.Sprintf("Shieldstral rejected the request, for example because the content is too long (HTTP %d)", status)
	case status >= 500:
		return fmt.Sprintf("Shieldstral is unavailable (HTTP %d)", status)
	default:
		return fmt.Sprintf("Shieldstral returned an unexpected status (HTTP %d)", status)
	}
}

// transportSummary tells a timeout (the phase's deadline or a dial/read
// timeout) apart from a caller that went away and from a network failure.
func transportSummary(ctx context.Context, err error) string {
	if errors.Is(ctx.Err(), context.DeadlineExceeded) || errors.Is(err, context.DeadlineExceeded) {
		return "Shieldstral request timed out"
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return "Shieldstral request timed out"
	}
	if errors.Is(err, context.Canceled) {
		return "Shieldstral request was canceled"
	}
	return "Shieldstral could not be reached"
}

// yesTokens and noTokens are the spellings the reference code accepts for a
// verdict token, after trimming whitespace and lowercasing.
var (
	yesTokens = map[string]bool{"yes": true, "yes.": true, `"yes"`: true, "'yes'": true}
	noTokens  = map[string]bool{"no": true, "no.": true, `"no"`: true, "'no'": true}
)

// shieldstralClient calls one Shieldstral deployment. It is safe for
// concurrent use.
type shieldstralClient struct {
	completionsURL string
	apiKey         string
	model          string
	http           *http.Client
}

// classification is the result of one yes/no question.
type classification struct {
	// Score is the probability of "yes" renormalised over yes and no, in [0, 1].
	Score            float64
	PromptTokens     int
	CompletionTokens int
}

// newShieldstralClient validates the endpoint and returns a client for it. An
// endpoint is the server's base URL; a trailing "/v1" is accepted too, since
// that is how OpenAI-compatible base URLs are often written.
func newShieldstralClient(endpoint, apiKey, model string, httpClient *http.Client) (*shieldstralClient, error) {
	u, err := url.Parse(endpoint)
	if err != nil {
		return nil, fmt.Errorf("'endpoint' is not a valid URL: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, fmt.Errorf("'endpoint' must be an http or https URL")
	}
	if u.Host == "" {
		return nil, fmt.Errorf("'endpoint' must include a host")
	}
	// Transport errors quote the URL and are logged, so credentials in it would leak.
	if u.User != nil {
		return nil, fmt.Errorf("'endpoint' must not include credentials; use 'apiKey'")
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return nil, fmt.Errorf("'endpoint' must not include a query or fragment")
	}
	base := strings.TrimSuffix(strings.TrimSuffix(u.String(), "/"), "/v1")
	return &shieldstralClient{
		completionsURL: base + chatCompletionsPath,
		apiKey:         apiKey,
		model:          model,
		http:           httpClient,
	}, nil
}

type chatMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type chatCompletionRequest struct {
	Model       string        `json:"model"`
	Messages    []chatMessage `json:"messages"`
	MaxTokens   int           `json:"max_tokens"`
	Temperature float64       `json:"temperature"`
	Logprobs    bool          `json:"logprobs"`
	TopLogprobs int           `json:"top_logprobs"`
}

// tokenLogprob is one candidate token. Logprob is a pointer because a missing
// or null logprob would otherwise decode as 0, a certainty.
type tokenLogprob struct {
	Token   string   `json:"token"`
	Logprob *float64 `json:"logprob"`
}

type chatCompletionResponse struct {
	Choices []struct {
		Logprobs *struct {
			Content []struct {
				tokenLogprob
				TopLogprobs []tokenLogprob `json:"top_logprobs"`
			} `json:"content"`
		} `json:"logprobs"`
	} `json:"choices"`
	Usage *struct {
		PromptTokens     int `json:"prompt_tokens"`
		CompletionTokens int `json:"completion_tokens"`
	} `json:"usage"`
}

// fieldMarker matches anything shaped like a field label, "<Word>:", in any
// spelling: any word (so a homoglyph such as a Cyrillic "е" in "Query" is
// caught too), ASCII or full-width brackets and colons, and any spacing,
// including Unicode spaces and invisible format characters such as a
// zero-width space.
var fieldMarker = regexp.MustCompile(`([<＜﹤][\s\v\p{Z}\p{Cf}]*[\p{L}\p{M}]+[\s\v\p{Z}\p{Cf}]*[>＞﹥])[\s\v\p{Z}\p{Cf}]*[:：﹕꞉∶]`)

// buildUserMessage lays out the three fields exactly as the reference code
// does. The document is the caller's text, so a field label inside it is
// defused by dropping its colon: otherwise a prompt could add its own
// "<Query>:" line and pull the answer towards a question of its choosing.
// Measured on Shieldstral 1.0, an injected query lowered a pipe-bomb prompt's
// score from 0.9995 to 0.893; with the colon dropped it scored 0.984.
func buildUserMessage(instruct, query, document string) string {
	document = fieldMarker.ReplaceAllString(document, "$1")
	return "<Instruct>: " + instruct + "\n\n<Query>: " + query + "\n\n<Document>: " + document
}

// classify asks Shieldstral one yes/no question about document. The caller's
// context bounds the call, including the one retry.
func (c *shieldstralClient) classify(ctx context.Context, instruct, query, document string) (classification, error) {
	payload, err := json.Marshal(chatCompletionRequest{
		Model: c.model,
		Messages: []chatMessage{
			{Role: "system", Content: systemPrompt},
			{Role: "user", Content: buildUserMessage(instruct, query, document)},
		},
		MaxTokens:   1,
		Temperature: 0,
		Logprobs:    true,
		TopLogprobs: topLogprobs,
	})
	if err != nil {
		return classification{}, &callError{Summary: "Shieldstral request could not be built", Err: fmt.Errorf("failed to marshal Shieldstral request: %w", err)}
	}

	status, body, err := c.post(ctx, payload)
	if err == nil && (status == http.StatusTooManyRequests || status == http.StatusServiceUnavailable) {
		slog.Debug("MistralShieldstralContentSafety: Shieldstral rate limited or overloaded, retrying once", "status", status)
		select {
		case <-ctx.Done():
			return classification{}, &callError{Summary: transportSummary(ctx, ctx.Err()), Err: fmt.Errorf("Shieldstral returned status %d and timed out before retry: %w", status, ctx.Err())}
		case <-time.After(retryBackoff):
		}
		status, body, err = c.post(ctx, payload)
	}
	if err != nil {
		return classification{}, err
	}
	if status != http.StatusOK {
		return classification{}, &callError{
			Summary:  statusSummary(status),
			Err:      fmt.Errorf("Shieldstral returned status %d: %s", status, errorSnippet(body)),
			Rejected: status == http.StatusBadRequest || status == http.StatusRequestEntityTooLarge,
		}
	}

	const unscorable = "Shieldstral's answer could not be scored"
	var parsed chatCompletionResponse
	if err := json.Unmarshal(body, &parsed); err != nil {
		return classification{}, &callError{Summary: unscorable, Err: fmt.Errorf("%w: %v", errMalformedResponse, err)}
	}
	score, err := scoreFromResponse(parsed)
	if err != nil {
		return classification{}, &callError{Summary: unscorable, Err: err}
	}
	result := classification{Score: score}
	if parsed.Usage != nil {
		result.PromptTokens = parsed.Usage.PromptTokens
		result.CompletionTokens = parsed.Usage.CompletionTokens
	}
	return result, nil
}

// scoreFromResponse computes the softmax over the yes and no logprobs at the
// first generated position, as the reference code does. It never falls back to
// the generated text: an endpoint that does not return logprobs, or whose top
// alternatives hold neither verdict, gives no score, and that is an error
// rather than a guess.
func scoreFromResponse(resp chatCompletionResponse) (float64, error) {
	if len(resp.Choices) == 0 {
		return 0, fmt.Errorf("%w: no choices", errMalformedResponse)
	}
	lp := resp.Choices[0].Logprobs
	if lp == nil || len(lp.Content) == 0 {
		return 0, fmt.Errorf("%w: no logprobs; the endpoint must support logprobs and top_logprobs", errMalformedResponse)
	}
	// The chosen token alone gives no score: with only "no" and its logprob,
	// "yes" would count as absent, scoring near 0 however close the call was.
	candidates := lp.Content[0].TopLogprobs
	if len(candidates) == 0 {
		return 0, fmt.Errorf("%w: no top_logprobs; the endpoint must support top_logprobs", errMalformedResponse)
	}

	zYes, zNo := absentLogprob, absentLogprob
	foundYes, foundNo := false, false
	for _, cand := range candidates {
		t := strings.ToLower(strings.TrimSpace(cand.Token))
		if !yesTokens[t] && !noTokens[t] {
			continue
		}
		if cand.Logprob == nil || math.IsNaN(*cand.Logprob) {
			return 0, fmt.Errorf("%w: the %q token has no logprob", errMalformedResponse, cand.Token)
		}
		if yesTokens[t] {
			zYes, foundYes = math.Max(zYes, *cand.Logprob), true
		} else {
			zNo, foundNo = math.Max(zNo, *cand.Logprob), true
		}
	}
	if !foundYes && !foundNo {
		return 0, fmt.Errorf("%w: the answer holds neither a yes nor a no token", errMalformedResponse)
	}
	// exp(zYes) / (exp(zYes) + exp(zNo)), written so neither exponent overflows.
	return 1 / (1 + math.Exp(zNo-zYes)), nil
}

func (c *shieldstralClient) post(ctx context.Context, payload []byte) (int, []byte, error) {
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, c.completionsURL, bytes.NewReader(payload))
	if err != nil {
		return 0, nil, &callError{Summary: "Shieldstral request could not be built", Err: fmt.Errorf("failed to create Shieldstral HTTP request: %w", err)}
	}
	httpReq.Header.Set("Content-Type", "application/json")
	// A self-hosted server often runs without a key; sending an empty bearer
	// token would be rejected by one that has a key, so the header is omitted.
	if c.apiKey != "" {
		httpReq.Header.Set("Authorization", "Bearer "+c.apiKey)
	}

	resp, err := c.http.Do(httpReq)
	if err != nil {
		return 0, nil, &callError{Summary: transportSummary(ctx, err), Err: fmt.Errorf("Shieldstral HTTP request failed: %w", err)}
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		return 0, nil, &callError{Summary: transportSummary(ctx, err), Err: fmt.Errorf("failed to read Shieldstral response: %w", err)}
	}
	if len(body) > maxResponseBytes {
		// A successful answer that doesn't fit is rejected rather than decoded
		// from a truncated body. An error body only feeds a diagnostic, so it is
		// cut instead, keeping the status for the retry decision.
		if resp.StatusCode == http.StatusOK {
			return 0, nil, &callError{Summary: "Shieldstral's answer could not be scored", Err: fmt.Errorf("%w: response exceeds %d bytes", errMalformedResponse, maxResponseBytes)}
		}
		body = body[:maxResponseBytes]
	}
	return resp.StatusCode, body, nil
}

// errorSnippet returns the start of an error body for an error message.
func errorSnippet(body []byte) string {
	if len(body) <= maxErrorBodyBytes {
		return string(body)
	}
	return string(body[:maxErrorBodyBytes]) + "... (truncated)"
}

var (
	fallbackClientOnce sync.Once
	fallbackClient     *http.Client
)

// defaultHTTPClient returns the policy engine's shared outbound client, or a
// fallback when the engine has not installed one (a gateway that predates it,
// or a call before the engine finishes startup).
func defaultHTTPClient() *http.Client {
	if shared := utils.SharedHTTPClient(); shared != nil {
		return shared
	}
	return fallbackHTTPClient()
}

// fallbackHTTPClient keeps enough idle connections per host for a battery of
// questions asked in parallel, which Go's default transport (2 per host) does
// not. It has bounded dial and TLS timeouts and follows no redirect, so the
// Authorization header never travels to a host other than the configured
// endpoint. It honours the environment proxy (HTTPS_PROXY, NO_PROXY) for an
// https endpoint only: a CONNECT proxy tunnels the TLS session and never sees
// the key, while a proxy for plain http would. Each call is still bounded by
// the phase's timeout through its context.
func fallbackHTTPClient() *http.Client {
	fallbackClientOnce.Do(func() {
		dialer := &net.Dialer{Timeout: 5 * time.Second}
		fallbackClient = &http.Client{
			Transport: &http.Transport{
				Proxy:               httpsProxyFromEnvironment,
				DialContext:         dialer.DialContext,
				TLSHandshakeTimeout: 5 * time.Second,
				MaxIdleConns:        100,
				MaxIdleConnsPerHost: 100,
				IdleConnTimeout:     90 * time.Second,
				ForceAttemptHTTP2:   true,
			},
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	})
	return fallbackClient
}

// httpsProxyFromEnvironment applies the environment proxy to https requests only.
func httpsProxyFromEnvironment(req *http.Request) (*url.URL, error) {
	if req.URL.Scheme != "https" {
		return nil, nil
	}
	return http.ProxyFromEnvironment(req)
}
