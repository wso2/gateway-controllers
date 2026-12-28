package cors

import (
	"context"
	"testing"

	policy "github.com/wso2/api-platform/sdk/core/policy/v1alpha2"
)

func TestCorsPolicy_OnRequestHeaders_PreflightDuplicateHeaders(t *testing.T) {
	tests := []struct {
		name      string
		allowed   []any
		requested string
		want      string // empty when the preflight must fail
	}{
		{"allowed header listed twice", []any{"X-A", "x-a"}, "x-a", "X-A"},
		{"allowed header listed twice with an unlisted header", []any{"X-A", "x-a"}, "x-a,x-b", ""},
		{"requested header listed twice", []any{"X-A", "X-B"}, "x-a, X-A", "X-A"},
		{"two different headers", []any{"X-A", "X-B"}, "x-b,x-a", "X-A,X-B"},
		{"one unlisted header", []any{"X-A", "X-B"}, "x-a,x-c", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := mustGetCorsPolicy(t, map[string]any{
				"allowedOrigins": []any{"http://example.com"},
				"allowedMethods": []any{"GET", "POST"},
				"allowedHeaders": tt.allowed,
			})
			req := newCorsRequestHeaderContext("OPTIONS", map[string][]string{
				"Origin":                         {"http://example.com"},
				"Access-Control-Request-Method":  {"POST"},
				"Access-Control-Request-Headers": {tt.requested},
			})
			resp, ok := p.OnRequestHeaders(context.Background(), req, nil).(policy.ImmediateResponse)
			if !ok {
				t.Fatal("expected an ImmediateResponse for the preflight request")
			}
			if got := resp.Headers["Access-Control-Allow-Headers"]; got != tt.want {
				t.Errorf("Access-Control-Allow-Headers = %q, want %q", got, tt.want)
			}
			if _, got := resp.Headers["Access-Control-Allow-Origin"]; got != (tt.want != "") {
				t.Errorf("Access-Control-Allow-Origin present = %v, want %v", got, tt.want != "")
			}
		})
	}
}
