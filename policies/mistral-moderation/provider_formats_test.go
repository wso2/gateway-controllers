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
)

// Provider-native request and response shapes, read with the paths the documentation gives
// for each provider when no transformer turns them into the OpenAI shape.

func TestProviderFormats_Text(t *testing.T) {
	tests := []struct{ name, body, path, want string }{
		{"anthropic request", `{"model":"claude","system":"be nice","messages":[{"role":"user","content":[{"type":"text","text":"hello there"}]}]}`, "$.messages[-1].content", "hello there"},
		{"anthropic response", `{"type":"message","content":[{"type":"text","text":"I am fine"},{"type":"tool_use","id":"t1","name":"f","input":{}}]}`, "$.content", "I am fine"},
		{"gemini request", `{"contents":[{"role":"user","parts":[{"text":"hello gemini"},{"inlineData":{"mimeType":"image/png","data":"x"}}]}]}`, "$.contents[-1].parts", "hello gemini"},
		{"gemini response", `{"candidates":[{"content":{"role":"model","parts":[{"text":"fine thanks"}]}}]}`, "$.candidates[0].content.parts", "fine thanks"},
		{"bedrock converse request", `{"messages":[{"role":"user","content":[{"text":"hi"},{"image":{"format":"png"}}]}]}`, "$.messages[-1].content", "hi"},
		{"bedrock converse response", `{"output":{"message":{"role":"assistant","content":[{"text":"fine"},{"toolUse":{"toolUseId":"1"}}]}}}`, "$.output.message.content", "fine"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := extractText([]byte(tt.body), tt.path)
			if err != nil || got != tt.want {
				t.Errorf("got %q, %v; want %q", got, err, tt.want)
			}
		})
	}
}

func TestProviderFormats_Conversation(t *testing.T) {
	want := []chatMessage{{Role: "user", Content: "hi"}, {Role: "assistant", Content: "hello"}, {Role: "user", Content: "how are you"}}
	tests := []struct{ name, body, path string }{
		{"anthropic", `{"system":"be nice","messages":[{"role":"user","content":"hi"},{"role":"assistant","content":[{"type":"text","text":"hello"}]},{"role":"user","content":[{"type":"text","text":"how are you"}]}]}`, "$.messages"},
		{"gemini", `{"contents":[{"role":"user","parts":[{"text":"hi"}]},{"role":"model","parts":[{"text":"hello"},{"functionCall":{"name":"f"}}]},{"role":"user","parts":[{"text":"how are you"}]}]}`, "$.contents"},
		{"bedrock converse", `{"system":[{"text":"be nice"}],"messages":[{"role":"user","content":[{"text":"hi"}]},{"role":"assistant","content":[{"text":"hello"},{"toolUse":{"toolUseId":"1"}}]},{"role":"user","content":[{"text":"how are you"}]}]}`, "$.messages"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, lastHasText, err := extractConversation([]byte(tt.body), tt.path)
			if err != nil || !lastHasText || !reflect.DeepEqual(got, want) {
				t.Errorf("got %+v (lastHasText %v), %v; want %+v", got, lastHasText, err, want)
			}
		})
	}
}

func TestProviderFormats_Streams(t *testing.T) {
	tests := []struct{ name, body, path, want string }{
		{"anthropic", "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{}}\n\nevent: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"delta\":{\"type\":\"text_delta\",\"text\":\"Hi \"}}\n\nevent: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"delta\":{\"type\":\"text_delta\",\"text\":\"there\"}}\n\nevent: message_stop\ndata: {\"type\":\"message_stop\"}\n\n", "$.delta.text", "Hi there"},
		{"gemini", "data: {\"candidates\":[{\"content\":{\"role\":\"model\",\"parts\":[{\"text\":\"fine \"}]}}]}\n\ndata: {\"candidates\":[{\"content\":{\"role\":\"model\",\"parts\":[{\"text\":\"thanks\"}]}}]}\n\n", "$.candidates[0].content.parts[0].text", "fine thanks"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := extractReply([]byte(tt.body), phaseParams{JSONPath: responseDefaultJSONPath, StreamingJSONPath: tt.path})
			if err != nil || got != tt.want {
				t.Errorf("got %q, %v; want %q", got, err, tt.want)
			}
		})
	}
}

// A messagesPath that points at an array of another shape must fail the check, never pass it
// as a conversation with nothing to classify.
func TestConversation_ShapeMismatchFailsClosed(t *testing.T) {
	for name, body := range map[string]string{
		"array of plain objects": `{"messages":[{"role":"user","text":"hi"}]}`,
		"prompt objects":         `{"messages":[{"prompt":"hi"},{"prompt":"there"}]}`,
	} {
		t.Run(name, func(t *testing.T) {
			if _, _, err := extractConversation([]byte(body), "$.messages"); err == nil {
				t.Error("expected an error")
			}
		})
	}

	m := newMockMistral(t)
	p := newTestPolicy(t, m, map[string]interface{}{"request": map[string]interface{}{"moderationMode": "conversation"}})
	requireImmediate(t, runRequest(p, []byte(`{"messages":[{"role":"user","text":"hi"}]}`)))
	if m.calls.Load() != 0 {
		t.Errorf("calls = %d, want 0", m.calls.Load())
	}
}

func TestContentParts_MessagesArrayIsNotContent(t *testing.T) {
	if _, err := extractText([]byte(`{"messages":[{"role":"user","content":"x"}]}`), "$.messages"); err == nil {
		t.Error("expected an error for a path at the messages array")
	}
}
