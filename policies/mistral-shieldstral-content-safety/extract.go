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
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"

	utils "github.com/wso2/api-platform/sdk/core/utils"
)

// This file extracts the text to screen from a request or response body. It
// follows typesafe-jev-content-safety's extraction exactly, so both policies
// read the same JSONPath configuration the same way.

// extractText returns the text to screen from a request or response body.
//
// A buffered response to a "stream": true request arrives as the complete
// SSE event stream rather than a single JSON document, so it is reassembled
// from each event's streamingJsonPath fragment before screening.
func extractText(payload []byte, params phaseParams, isResponse bool) (string, error) {
	if isResponse && isSSE(payload) {
		return extractSSEText(payload, params.StreamingJSONPath)
	}
	if params.JSONPath == "" {
		return string(payload), nil
	}
	var jsonData map[string]interface{}
	if err := json.Unmarshal(payload, &jsonData); err != nil {
		return "", err
	}
	value, err := utils.ExtractValueFromJsonpath(jsonData, params.JSONPath)
	if err != nil {
		return "", err
	}
	if strings.Contains(params.JSONPath, "*") {
		return textFromMatches(value)
	}
	return textFromValue(value)
}

// normalizeWildcards rewrites "[*]" as ".*", the form the SDK's JSONPath
// helper understands, so "$.messages[*].content" and "$.messages.*.content"
// select the same messages.
func normalizeWildcards(path string) string {
	return strings.ReplaceAll(path, "[*]", ".*")
}

// textFromMatches joins the text of every value a wildcard path selected, one
// per message, in order. Each value is read like a single message's content,
// so a null value (a tool-call-only assistant message) contributes nothing and
// a content-part array contributes its text parts. Nothing is dropped: text
// too long for one Shieldstral call is split into chunks when it is screened.
func textFromMatches(value interface{}) (string, error) {
	matches, ok := value.([]interface{})
	if !ok {
		return textFromValue(value)
	}
	// No match at all means the path after the wildcard doesn't fit the body (for
	// example a misspelled key), which must not pass as nothing to screen.
	if len(matches) == 0 {
		return "", fmt.Errorf("wildcard JSONPath matched no values")
	}
	texts := make([]string, 0, len(matches))
	for i, match := range matches {
		text, err := textFromValue(match)
		if err != nil {
			return "", fmt.Errorf("match %d: %w", i, err)
		}
		if strings.TrimSpace(text) != "" {
			texts = append(texts, text)
		}
	}
	return strings.Join(texts, "\n\n"), nil
}

// textFromValue converts a JSONPath result to screenable text. A null value
// (e.g. a tool-call-only reply with "content": null) has nothing to screen.
// An array is treated as OpenAI-style multimodal content parts: text parts
// are joined and non-text parts (images, audio) are skipped, since they
// can't be screened as text and would only consume Shieldstral's context window.
func textFromValue(value interface{}) (string, error) {
	switch v := value.(type) {
	case nil:
		return "", nil
	case string:
		return v, nil
	case float64:
		return strconv.FormatFloat(v, 'f', -1, 64), nil
	case []interface{}:
		return textFromContentParts(v)
	default:
		return "", fmt.Errorf("value at JSONPath is not a string, number, or content-part array")
	}
}

func textFromContentParts(parts []interface{}) (string, error) {
	var texts []string
	for i, item := range parts {
		switch part := item.(type) {
		case string:
			texts = append(texts, part)
		case map[string]interface{}:
			if text, ok := part["text"].(string); ok {
				texts = append(texts, text)
				continue
			}
			// A typed non-text part (image_url, input_audio, ...) is skipped.
			// An untyped object means the JSONPath points at something other
			// than content parts (e.g. the whole messages array), which must
			// not silently screen as empty.
			if _, typed := part["type"].(string); !typed {
				return "", fmt.Errorf("array element %d at JSONPath is not a content part", i)
			}
		default:
			return "", fmt.Errorf("array element %d at JSONPath is not a content part", i)
		}
	}
	return strings.Join(texts, "\n"), nil
}

// isSSE reports whether payload looks like a server-sent event stream. A
// stream can open with any SSE field or with a comment line such as
// ": keep-alive".
func isSSE(payload []byte) bool {
	trimmed := bytes.TrimLeft(payload, " \t\r\n")
	for _, prefix := range []string{"data:", "event:", "id:", "retry:", ":"} {
		if bytes.HasPrefix(trimmed, []byte(prefix)) {
			return true
		}
	}
	return false
}

// extractSSEText reassembles the reply from the streamingJsonPath fragment of
// every SSE event. An event's data lines are joined, as the SSE format
// specifies, before the event is decoded; a data event that isn't JSON (other
// than the "[DONE]" sentinel) is an extraction error, so an unreadable stream
// can't pass as a reply with nothing to screen.
//
// Events where the path doesn't resolve (role-only deltas, finish events,
// usage events) contribute nothing, and a resolved null (the content of a
// tool-call-only reply) counts as resolved but adds no text. A fragment is read
// like a reply that isn't streamed, so content parts are screened too, and a
// wildcard path's matches are concatenated. A request with "n" above 1 streams
// several choices interleaved, so fragments are grouped by the event's
// choices[0].index and each choice is reassembled on its own.
//
// A stream with no JSON events, or whose events the path resolves in none of,
// isn't in the shape the path expects (for example a different provider's
// format), so it is an extraction error.
func extractSSEText(payload []byte, streamingJSONPath string) (string, error) {
	// SSE ends a line with CRLF, LF or a lone CR.
	normalized := strings.ReplaceAll(strings.ReplaceAll(string(payload), "\r\n", "\n"), "\r", "\n")
	var events []string
	var data []string
	for _, line := range strings.Split(normalized+"\n", "\n") {
		switch {
		case line == "":
			if len(data) > 0 {
				events = append(events, strings.Join(data, "\n"))
				data = nil
			}
		case line == "data" || strings.HasPrefix(line, "data:"):
			value := strings.TrimPrefix(strings.TrimPrefix(line, "data"), ":")
			data = append(data, strings.TrimPrefix(value, " "))
		}
	}
	if len(data) > 0 {
		events = append(events, strings.Join(data, "\n"))
	}

	choices := map[int]*strings.Builder{}
	var order []int
	parsed, resolved := 0, 0
	for _, raw := range events {
		raw = strings.TrimSpace(raw)
		if raw == "" || raw == "[DONE]" {
			continue
		}
		var event map[string]interface{}
		if err := json.Unmarshal([]byte(raw), &event); err != nil {
			return "", fmt.Errorf("stream event %d is not JSON: %w", parsed+1, err)
		}
		parsed++
		value, err := utils.ExtractValueFromJsonpath(event, streamingJSONPath)
		if err != nil {
			continue
		}
		text, err := fragmentText(value, strings.Contains(streamingJSONPath, "*"))
		if err != nil {
			return "", fmt.Errorf("stream event %d: %w", parsed, err)
		}
		if text == nil {
			continue
		}
		resolved++
		index := 0
		if raw, err := utils.ExtractValueFromJsonpath(event, "$.choices[0].index"); err == nil {
			if f, ok := raw.(float64); ok {
				index = int(f)
			}
		}
		sb, ok := choices[index]
		if !ok {
			sb = &strings.Builder{}
			choices[index] = sb
			order = append(order, index)
		}
		sb.WriteString(*text)
	}
	if parsed == 0 {
		return "", fmt.Errorf("event stream has no JSON data events")
	}
	if resolved == 0 {
		return "", fmt.Errorf("streamingJsonPath %q matched none of the %d stream events", streamingJSONPath, parsed)
	}
	sort.Ints(order)
	texts := make([]string, 0, len(order))
	for _, index := range order {
		if text := choices[index].String(); strings.TrimSpace(text) != "" {
			texts = append(texts, text)
		}
	}
	return strings.Join(texts, "\n\n"), nil
}

// fragmentText reads one stream event's fragment. A wildcard path yields an
// array of matches, whose text is concatenated; an empty array means the path
// didn't resolve in this event, reported as nil.
func fragmentText(value interface{}, wildcard bool) (*string, error) {
	matches, ok := value.([]interface{})
	if !wildcard || !ok {
		text, err := textFromValue(value)
		return &text, err
	}
	if len(matches) == 0 {
		return nil, nil
	}
	var sb strings.Builder
	for i, match := range matches {
		text, err := textFromValue(match)
		if err != nil {
			return nil, fmt.Errorf("match %d: %w", i, err)
		}
		sb.WriteString(text)
	}
	text := sb.String()
	return &text, nil
}
