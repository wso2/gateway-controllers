package cors

import (
	"context"
	"testing"

	policy "github.com/wso2/api-platform/sdk/core/policy/v1alpha2"
)

func TestCorsPolicy_GetPolicy_ExactOriginIgnoresCase(t *testing.T) {
	p := mustGetCorsPolicy(t, map[string]any{
		"allowedOrigins": []any{"https://Example.com", "HTTP://localhost:5000"},
	})

	assertOriginCases(t, p, []originCase{
		{origin: "https://example.com", allowed: true},
		{origin: "https://Example.com", allowed: true},
		{origin: "HTTPS://EXAMPLE.COM", allowed: true},
		{origin: "http://localhost:5000", allowed: true},
		{origin: "http://example.com", allowed: false},
		{origin: "https://example.com:8443", allowed: false},
		{origin: "https://exampleXcom", allowed: false},
		{origin: "https://example.com.evil.io", allowed: false},
		{origin: "https://evil.io/?x=https://example.com", allowed: false},
	})
}

func TestCorsPolicy_GetPolicy_SubdomainWildcardIgnoresCase(t *testing.T) {
	p := mustGetCorsPolicy(t, map[string]any{
		"allowedOrigins": []any{"https://*.Example.com"},
	})

	assertOriginCases(t, p, []originCase{
		{origin: "https://app.example.com", allowed: true},
		{origin: "https://APP.EXAMPLE.COM", allowed: true},
		{origin: "http://app.example.com", allowed: false},
		{origin: "https://example.com", allowed: false},
		{origin: "https://app.example.com.evil.io", allowed: false},
	})
}

// A regular expression is the operator's own, so its case rules stay as written.
func TestCorsPolicy_GetPolicy_RegexOriginKeepsItsCaseRules(t *testing.T) {
	p := mustGetCorsPolicy(t, map[string]any{
		"allowedOrigins": []any{`https://[^A-Z]+\.example\.com`, `(?i)https://(api|www)\.Example\.org`},
	})

	assertOriginCases(t, p, []originCase{
		{origin: "https://app.example.com", allowed: true},
		{origin: "https://APP.example.com", allowed: false},
		{origin: "https://api.example.org", allowed: true},
	})
}

func TestCorsPolicy_OnRequestHeaders_OriginConfiguredWithCapitalLetter(t *testing.T) {
	p := mustGetCorsPolicy(t, map[string]any{
		"allowedOrigins": []any{"https://Example.com"},
		"allowedMethods": []any{"GET", "POST"},
	})

	preflight := newCorsRequestHeaderContext("OPTIONS", map[string][]string{
		"Origin":                        {"https://example.com"},
		"Access-Control-Request-Method": {"GET"},
	})
	resp, ok := p.OnRequestHeaders(context.Background(), preflight, nil).(policy.ImmediateResponse)
	if !ok {
		t.Fatal("expected an ImmediateResponse for the preflight request")
	}
	if got := resp.Headers["Access-Control-Allow-Origin"]; got != "https://example.com" {
		t.Fatalf("preflight Access-Control-Allow-Origin = %q, want the origin of the request", got)
	}

	get := newCorsRequestHeaderContext("GET", map[string][]string{"Origin": {"https://example.com"}})
	_ = p.OnRequestHeaders(context.Background(), get, nil)
	headers, ok := get.Metadata["cors_headers"].(map[string]string)
	if !ok {
		t.Fatal("expected cors_headers metadata to be present")
	}
	if got := headers["Access-Control-Allow-Origin"]; got != "https://example.com" {
		t.Fatalf("Access-Control-Allow-Origin = %q, want the origin of the request", got)
	}
}
