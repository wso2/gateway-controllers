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

import "testing"

func TestExtractText(t *testing.T) {
	tests := []struct {
		name     string
		payload  string
		jsonPath string
		want     string
		wantErr  bool
	}{
		{name: "simple field", payload: `{"message":"hi"}`, jsonPath: "$.message", want: "hi"},
		{name: "nested field", payload: `{"data":{"content":{"text":"deep"}}}`, jsonPath: "$.data.content.text", want: "deep"},
		{name: "array index", payload: `{"items":[{"text":"a"},{"text":"b"}]}`, jsonPath: "$.items[0].text", want: "a"},
		{name: "negative array index", payload: `{"messages":[{"content":"first"},{"content":"last"}]}`, jsonPath: "$.messages[-1].content", want: "last"},
		{name: "wildcard joins every message", payload: `{"messages":[{"content":"one"},{"content":""},{"content":"two"}]}`, jsonPath: "$.messages[*].content", want: "one\n\ntwo"},
		{name: "dot wildcard", payload: `{"messages":[{"content":"one"},{"content":"two"}]}`, jsonPath: "$.messages.*.content", want: "one\n\ntwo"},
		{name: "content parts", payload: `{"messages":[{"content":[{"type":"text","text":"look"},{"type":"image_url","image_url":{"url":"x"}},{"type":"text","text":"here"}]}]}`, jsonPath: "$.messages[0].content", want: "look\nhere"},
		{name: "null content", payload: `{"choices":[{"message":{"content":null}}]}`, jsonPath: "$.choices[0].message.content", want: ""},
		{name: "number", payload: `{"n":42.5}`, jsonPath: "$.n", want: "42.5"},
		{name: "empty string", payload: `{"message":""}`, jsonPath: "$.message", want: ""},
		{name: "empty jsonPath moderates the whole body", payload: `plain text body`, jsonPath: "", want: "plain text body"},
		{name: "missing key", payload: `{"other":"x"}`, jsonPath: "$.message", wantErr: true},
		{name: "index out of range", payload: `{"messages":[]}`, jsonPath: "$.messages[0].content", wantErr: true},
		{name: "invalid JSON", payload: `not json`, jsonPath: "$.message", wantErr: true},
		{name: "JSON array body", payload: `["a"]`, jsonPath: "$.message", wantErr: true},
		{name: "object value", payload: `{"message":{"a":1}}`, jsonPath: "$.message", wantErr: true},
		{name: "whole messages array is not content parts", payload: `{"messages":[{"role":"user","content":"x"}]}`, jsonPath: "$.messages", wantErr: true},
		{name: "wildcard matches nothing", payload: `{"messages":[{"content":"x"}]}`, jsonPath: "$.messages[*].text", wantErr: true},
		{name: "malformed path", payload: `{"messages":[{"content":"x"}]}`, jsonPath: "$.messages[abc].content", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := extractText([]byte(tt.payload), tt.jsonPath)
			if tt.wantErr {
				if err == nil {
					t.Fatalf("expected an error, got %q", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got != tt.want {
				t.Errorf("got %q, want %q", got, tt.want)
			}
		})
	}
}

func TestTextFromContentParts_NestedAndNull(t *testing.T) {
	// An Anthropic tool_result nests its content; it is read, not rejected as a message.
	got, err := textFromValue([]interface{}{
		map[string]interface{}{"type": "tool_result", "tool_use_id": "t1", "content": "42"},
		map[string]interface{}{"type": "tool_result", "tool_use_id": "t2", "content": []interface{}{map[string]interface{}{"type": "text", "text": "done"}}},
		nil,
	})
	if err != nil || got != "42\ndone" {
		t.Errorf("got %q, %v; want the nested text", got, err)
	}
	// An element with a role is still a message.
	if _, err := textFromValue([]interface{}{map[string]interface{}{"role": "user", "content": "x"}}); err == nil {
		t.Error("expected an error for a messages array")
	}
}

func TestExtractSSEText_WildcardPath(t *testing.T) {
	stream := []byte("data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":null,\"tool_calls\":[]}}]}\n\n" +
		"data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"Hello\"}}]}\n\n" +
		"data: {\"choices\":[],\"usage\":{\"total_tokens\":3}}\n\n" +
		"data: [DONE]\n\n")
	got, err := extractSSEText(stream, normalizeWildcards("$.choices[*].delta.content"))
	if err != nil || got != "Hello" {
		t.Errorf("got %q, %v; want Hello", got, err)
	}
}

func TestExtractReply_SSEFieldsAndMultilineData(t *testing.T) {
	params := phaseParams{JSONPath: responseDefaultJSONPath, StreamingJSONPath: defaultStreamingJSONPath}

	// A stream may open with id: or retry: before its first data field.
	stream := []byte("retry: 1000\nid: 1\ndata: {\"choices\":[{\"delta\":{\"content\":\"Hello\"}}]}\n\ndata: [DONE]\n\n")
	if got, err := extractReply(stream, params); err != nil || got != "Hello" {
		t.Errorf("preamble: got %q, %v; want Hello", got, err)
	}

	// One event's JSON split over several data lines is decoded whole.
	stream = []byte("data: {\"choices\":[{\"delta\":\ndata: {\"content\":\"Hel\"}}]}\n\n" +
		"data: {\"choices\":[{\"delta\":{\"content\":\"lo\"}}]}\n\ndata: [DONE]")
	if got, err := extractReply(stream, params); err != nil || got != "Hello" {
		t.Errorf("multiline: got %q, %v; want Hello", got, err)
	}
}
