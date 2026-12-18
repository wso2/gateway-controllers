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
	"strings"
	"testing"

	policy "github.com/wso2/api-platform/sdk/core/policy/v1alpha2"
)

func TestIsSSE(t *testing.T) {
	for _, body := range []string{
		"data: {}\n\n",
		"event: message\ndata: {}\n\n",
		": keep-alive\n\ndata: {}\n\n",
		"id: 1\ndata: {}\n\n",
		"retry: 1000\n\ndata: {}\n\n",
		"\r\n data: {}",
	} {
		if !isSSE([]byte(body)) {
			t.Errorf("expected %q to be read as a stream", body)
		}
	}
	if isSSE([]byte(`{"choices":[]}`)) {
		t.Errorf("a JSON body is not a stream")
	}
}

func TestExtractSSEText(t *testing.T) {
	path := streamingDefaultJSONPath
	tests := []struct {
		name    string
		path    string
		stream  string
		want    string
		wantErr string
	}{
		{
			name:   "string fragments",
			stream: "data: {\"choices\":[{\"delta\":{\"content\":\"Hel\"}}]}\n\ndata: {\"choices\":[{\"delta\":{\"content\":\"lo\"}}]}\n\ndata: [DONE]\n\n",
			want:   "Hello",
		},
		{
			name:   "content-part fragments",
			stream: "data: {\"choices\":[{\"delta\":{\"content\":[{\"type\":\"text\",\"text\":\"I will \"}]}}]}\n\ndata: {\"choices\":[{\"delta\":{\"content\":[{\"type\":\"text\",\"text\":\"hurt you\"}]}}]}\n\n",
			want:   "I will hurt you",
		},
		{
			name:   "opening comment line",
			stream: ": keep-alive\n\ndata: {\"choices\":[{\"delta\":{\"content\":\"Hi\"}}]}\n\n",
			want:   "Hi",
		},
		{
			name:   "CR-only line endings",
			stream: "data: {\"choices\":[{\"delta\":{\"content\":\"a\"}}]}\r\rdata: {\"choices\":[{\"delta\":{\"content\":\"b\"}}]}\r\r",
			want:   "ab",
		},
		{
			name:    "no JSON events",
			stream:  ": keep-alive\n\ndata: [DONE]\n\n",
			wantErr: "no JSON data events",
		},
		{
			name:    "unreadable event among readable ones",
			stream:  "data: {\"choices\":[{\"delta\":{\"content\":\"a\"}}]}\n\ndata: not json\n\n",
			wantErr: "stream event 2 is not JSON",
		},
		{
			name:   "event split over several data lines",
			stream: "data: {\"choices\":[{\"delta\":\ndata: {\"content\":\"split\"}}]}\n\n",
			want:   "split",
		},
		{
			name:   "wildcard streamingJsonPath",
			path:   "$.choices.*.delta.content",
			stream: "data: {\"choices\":[{\"delta\":{\"role\":\"assistant\"}}]}\n\ndata: {\"choices\":[{\"delta\":{\"content\":\"Hel\"}}]}\n\ndata: {\"choices\":[{\"delta\":{\"content\":\"lo\"}}]}\n\n",
			want:   "Hello",
		},
		{
			name:   "interleaved choices are reassembled apart",
			stream: "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"I will \"}}]}\n\ndata: {\"choices\":[{\"index\":1,\"delta\":{\"content\":\"Sure, \"}}]}\n\ndata: {\"choices\":[{\"index\":1,\"delta\":{\"content\":\"here.\"}}]}\n\ndata: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"hurt you\"}}]}\n\n",
			want:   "I will hurt you\n\nSure, here.",
		},
		{
			name:    "fragment that is not text",
			stream:  "data: {\"choices\":[{\"delta\":{\"content\":{\"x\":1}}}]}\n\n",
			wantErr: "stream event 1",
		},
		{
			name:    "path resolves in no event",
			stream:  "data: {\"other\":1}\n\n",
			wantErr: "matched none",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := path
			if tt.path != "" {
				p = normalizeWildcards(tt.path)
			}
			got, err := extractSSEText([]byte(tt.stream), p)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("expected error containing %q, got %q, %v", tt.wantErr, got, err)
				}
				return
			}
			if err != nil || got != tt.want {
				t.Fatalf("got %q, %v; want %q", got, err, tt.want)
			}
		})
	}
}

// A reply streamed as content-part fragments used to be read as empty and
// passed without a check.
func TestOnResponseBody_ContentPartStreamIsScreened(t *testing.T) {
	server := newMockServer(t, map[string]float64{violenceQuery: 0.95})
	p := newPolicy(t, map[string]interface{}{
		"endpoint": server.URL,
		"response": map[string]interface{}{"questions": []interface{}{violenceQuestion}},
	})
	stream := "data: {\"choices\":[{\"delta\":{\"content\":[{\"type\":\"text\",\"text\":\"I will hurt you\"}]}}]}\n\ndata: [DONE]\n\n"
	mods := p.OnResponseBody(context.Background(), responseWithBody(stream), nil).(policy.DownstreamResponseModifications)
	if mods.StatusCode == nil || *mods.StatusCode != GuardrailErrorCode {
		t.Fatalf("expected the streamed reply blocked, got %+v", mods)
	}
	if doc := server.recorded()[0].Request.Messages[1].Content; !strings.HasSuffix(doc, "<Document>: [Assistant] I will hurt you") {
		t.Fatalf("unexpected document %q", doc)
	}
}

// A safe stream opening with a keep-alive comment used to be parsed as JSON
// and blocked with an extraction error.
func TestOnResponseBody_KeepAliveStreamPasses(t *testing.T) {
	server := newMockServer(t, nil)
	p := newPolicy(t, map[string]interface{}{
		"endpoint": server.URL,
		"response": map[string]interface{}{"questions": []interface{}{violenceQuestion}},
	})
	stream := ": keep-alive\n\ndata: {\"choices\":[{\"delta\":{\"content\":\"Hello\"}}]}\n\ndata: [DONE]\n\n"
	assertPassthroughResponse(t, p.OnResponseBody(context.Background(), responseWithBody(stream), nil))
	if n := len(server.recorded()); n != 1 {
		t.Fatalf("expected the reply screened, got %d calls", n)
	}
}
