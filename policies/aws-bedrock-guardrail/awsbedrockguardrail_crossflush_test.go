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

package awsbedrockguardrail

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/aws/aws-sdk-go-v2/service/bedrockruntime/types"
	policy "github.com/wso2/api-platform/sdk/core/policy/v1alpha2"
)

// A placeholder is restored across SSE frames within one flush (the fix already
// in this branch) and across separate flushes (the gap these tests close). What
// every test here asserts is not only the bytes the client receives, but the
// text handed to ApplyGuardrail: a fragment of a gateway-minted placeholder must
// never be assessed on its own, and a placeholder that has become whole must be
// assessed as the value it stands for.

const (
	crossFlushOriginal    = "john@gmail.com"
	crossFlushPlaceholder = "EMAIL_0000"
)

// crossFlushCtx is a stream context carrying the request phase's placeholder
// mappings, the way OnRequestBody leaves them for the response flow to read.
func crossFlushCtx(mappings map[string]string) *policy.ResponseStreamContext {
	respCtx := streamCtx()
	if mappings != nil {
		respCtx.Metadata[MetadataKeyPIIEntities] = mappings
	}
	return respCtx
}

// feedFlushes delivers each string as its own flush, bypassing the pacer so a
// test can place a placeholder's halves in separate flushes deliberately. The
// last one ends the stream.
func feedFlushes(t *testing.T, p *AWSBedrockGuardrailPolicy, respCtx *policy.ResponseStreamContext, flushes []string) string {
	t.Helper()

	var delivered string
	for i, body := range flushes {
		action := p.OnResponseBodyChunk(context.Background(), respCtx, &policy.StreamBody{
			Chunk:       []byte(body),
			EndOfStream: i == len(flushes)-1,
			Index:       uint64(i),
		}, map[string]interface{}{})
		switch v := action.(type) {
		case policy.ForwardResponseChunk:
			delivered += string(v.Body)
		case policy.TerminateResponseChunk:
			delivered += string(v.Body)
		}
		if action.TerminateStream() {
			break
		}
	}
	return delivered
}

// deliveredText reassembles what a client's SSE parser would produce. Checking
// raw bytes is not enough: with a value spread over frames, JSON framing sits
// between the halves and the value never appears contiguously on the wire.
func deliveredText(delivered string) string {
	return extractSSEDeltaContent(delivered, ResponseDefaultStreamingJSONPath)
}

// assessedText is every text ApplyGuardrail was given, joined.
func assessedText(client *countingBedrockClient) string {
	return strings.Join(client.texts, "")
}

// assertNoPlaceholderFragmentAssessed is the core property. No single
// assessment may carry a proper prefix of a placeholder at its end, and no
// assessment may carry the placeholder itself -- by the time text is assessed
// it has been restored to the value it stands for.
func assertNoPlaceholderFragmentAssessed(t *testing.T, client *countingBedrockClient, placeholders ...string) {
	t.Helper()

	for i, text := range client.texts {
		for _, placeholder := range placeholders {
			if strings.Contains(text, placeholder) {
				t.Errorf("assessment %d was given the placeholder itself, not the value it stands for: %q", i, text)
			}
			for n := len(placeholder) - 1; n > 0; n-- {
				if strings.HasSuffix(text, placeholder[:n]) {
					t.Errorf("assessment %d ends in a fragment of a placeholder (%q): %q", i, placeholder[:n], text)
					break
				}
			}
		}
	}
}

// 1. The whole placeholder inside one frame: the case that always worked, kept
// as the floor the rest must not fall below.
func TestCrossFlush_PlaceholderWholeInOneFrame(t *testing.T) {
	client := &countingBedrockClient{output: makeNoInterventionOutput()}
	p := streamingPolicy(client, func(params *AWSBedrockGuardrailPolicyParams) {
		params.StreamingTextUnitChars = 20
	})
	respCtx := crossFlushCtx(map[string]string{crossFlushOriginal: crossFlushPlaceholder})

	delivered := feedFlushes(t, p, respCtx, []string{
		sseEvent("your email is EMAIL_0000 and that is all. "),
	})

	if got := deliveredText(delivered); !strings.Contains(got, crossFlushOriginal) {
		t.Errorf("client must receive the restored value, got %q", got)
	}
	if got := assessedText(client); !strings.Contains(got, crossFlushOriginal) {
		t.Errorf("the guardrail must assess the restored value, got %q", got)
	}
	assertNoPlaceholderFragmentAssessed(t, client, crossFlushPlaceholder)
}

// 2. Split across two frames of one flush. rewriteAcrossFrames already joins a
// flush's frames; this asserts the assessment sees the result.
func TestCrossFlush_PlaceholderSplitAcrossFramesInOneFlush(t *testing.T) {
	client := &countingBedrockClient{output: makeNoInterventionOutput()}
	p := streamingPolicy(client, func(params *AWSBedrockGuardrailPolicyParams) {
		params.StreamingTextUnitChars = 20
	})
	respCtx := crossFlushCtx(map[string]string{crossFlushOriginal: crossFlushPlaceholder})

	delivered := feedFlushes(t, p, respCtx, []string{
		sseEvent("your email is EMAIL") + sseEvent("_0000 and that is all. "),
	})

	if got := deliveredText(delivered); !strings.Contains(got, crossFlushOriginal) {
		t.Errorf("client must receive the restored value, got %q", got)
	}
	if got := assessedText(client); !strings.Contains(got, crossFlushOriginal) {
		t.Errorf("the guardrail must assess the restored value, got %q", got)
	}
	assertNoPlaceholderFragmentAssessed(t, client, crossFlushPlaceholder)
}

// 3. Split across two separate flushes. This is the defect: before the fix the
// first flush could be assessed with "EMAIL" alone.
func TestCrossFlush_PlaceholderSplitAcrossTwoFlushes(t *testing.T) {
	client := &countingBedrockClient{output: makeNoInterventionOutput()}
	p := streamingPolicy(client, func(params *AWSBedrockGuardrailPolicyParams) {
		params.StreamingTextUnitChars = 20
	})
	respCtx := crossFlushCtx(map[string]string{crossFlushOriginal: crossFlushPlaceholder})

	delivered := feedFlushes(t, p, respCtx, []string{
		sseEvent("your email is EMAIL"),
		sseEvent("_0000. Please contact me. "),
	})

	if got := deliveredText(delivered); !strings.Contains(got, crossFlushOriginal) {
		t.Errorf("client must receive the restored value, got %q", got)
	}
	if got := assessedText(client); !strings.Contains(got, crossFlushOriginal) {
		t.Errorf("the guardrail must assess the restored value, got %q", got)
	}
	assertNoPlaceholderFragmentAssessed(t, client, crossFlushPlaceholder)
}

// 4. Split across three flushes, one character per flush at the boundary, so
// the prefix has to be held twice in a row.
func TestCrossFlush_PlaceholderSplitAcrossThreeFlushes(t *testing.T) {
	client := &countingBedrockClient{output: makeNoInterventionOutput()}
	p := streamingPolicy(client, func(params *AWSBedrockGuardrailPolicyParams) {
		params.StreamingTextUnitChars = 20
	})
	respCtx := crossFlushCtx(map[string]string{crossFlushOriginal: crossFlushPlaceholder})

	delivered := feedFlushes(t, p, respCtx, []string{
		sseEvent("your email is EMAIL"),
		sseEvent("_00"),
		sseEvent("00. Please contact me. "),
	})

	if got := deliveredText(delivered); !strings.Contains(got, crossFlushOriginal) {
		t.Errorf("client must receive the restored value, got %q", got)
	}
	if got := assessedText(client); !strings.Contains(got, crossFlushOriginal) {
		t.Errorf("the guardrail must assess the restored value, got %q", got)
	}
	assertNoPlaceholderFragmentAssessed(t, client, crossFlushPlaceholder)
}

// 5. Two placeholders, each split across a different flush boundary.
func TestCrossFlush_MultiplePlaceholdersSplitAcrossFlushes(t *testing.T) {
	client := &countingBedrockClient{output: makeNoInterventionOutput()}
	p := streamingPolicy(client, func(params *AWSBedrockGuardrailPolicyParams) {
		params.StreamingTextUnitChars = 20
	})
	respCtx := crossFlushCtx(map[string]string{
		crossFlushOriginal: crossFlushPlaceholder,
		"+1 555 0100":      "PHONE_0001",
	})

	delivered := feedFlushes(t, p, respCtx, []string{
		sseEvent("mail EMAIL"),
		sseEvent("_0000 or ring PHONE"),
		sseEvent("_0001 any time at all. "),
	})

	got := deliveredText(delivered)
	for _, want := range []string{crossFlushOriginal, "+1 555 0100"} {
		if !strings.Contains(got, want) {
			t.Errorf("client must receive %q, got %q", want, got)
		}
	}
	seen := assessedText(client)
	for _, want := range []string{crossFlushOriginal, "+1 555 0100"} {
		if !strings.Contains(seen, want) {
			t.Errorf("the guardrail must assess %q, got %q", want, seen)
		}
	}
	assertNoPlaceholderFragmentAssessed(t, client, crossFlushPlaceholder, "PHONE_0001")
}

// 6. PII the model itself introduces, split across flushes. Nothing knows this
// value in advance, so the protection is the word-boundary batching: a trailing
// partial token is carried rather than assessed. The value must reach the
// guardrail whole, in one call.
func TestCrossFlush_NewlyGeneratedValueSplitAcrossFlushesIsAssessedWhole(t *testing.T) {
	client := &countingBedrockClient{output: makeNoInterventionOutput()}
	p := streamingPolicy(client, func(params *AWSBedrockGuardrailPolicyParams) {
		params.StreamingTextUnitChars = 20
	})
	respCtx := crossFlushCtx(nil)

	feedFlushes(t, p, respCtx, []string{
		sseEvent("contact me at john@gm"),
		sseEvent("ail.com for more information. "),
	})

	var whole bool
	for i, text := range client.texts {
		if strings.HasSuffix(text, "john@gm") {
			t.Errorf("assessment %d cut a value in half: %q", i, text)
		}
		if strings.Contains(text, "john@gmail.com") {
			whole = true
		}
	}
	if !whole {
		t.Errorf("the value must reach the guardrail whole in one assessment, got %q", client.texts)
	}
}

// 7. Ordinary text after a placeholder is not held back. Holding on a guess
// would buffer normal prose indefinitely; only a real prefix of a real
// placeholder is retained.
func TestCrossFlush_NormalTextFollowingAPlaceholderIsNotHeld(t *testing.T) {
	client := &countingBedrockClient{output: makeNoInterventionOutput()}
	p := streamingPolicy(client, func(params *AWSBedrockGuardrailPolicyParams) {
		params.StreamingTextUnitChars = 20
	})
	respCtx := crossFlushCtx(map[string]string{crossFlushOriginal: crossFlushPlaceholder})

	delivered := feedFlushes(t, p, respCtx, []string{
		sseEvent("write to EMAIL_0000 whenever you like, it is fine. "),
		sseEvent("that is the whole message and nothing is held. "),
	})

	got := deliveredText(delivered)
	if !strings.Contains(got, crossFlushOriginal) {
		t.Errorf("client must receive the restored value, got %q", got)
	}
	if !strings.Contains(got, "nothing is held") {
		t.Errorf("ordinary trailing text must be delivered, got %q", got)
	}
	if strings.Contains(assessedText(client), crossFlushPlaceholder) {
		t.Errorf("the placeholder must not reach the guardrail: %q", client.texts)
	}
}

// 8. A stream that ends with a placeholder prefix still held. There is no next
// flush to complete it, so it must be assessed and delivered rather than
// silently dropped.
func TestCrossFlush_DanglingPrefixAtEndOfStreamIsNotDiscarded(t *testing.T) {
	client := &countingBedrockClient{output: makeNoInterventionOutput()}
	p := streamingPolicy(client, func(params *AWSBedrockGuardrailPolicyParams) {
		params.StreamingTextUnitChars = 20
	})
	respCtx := crossFlushCtx(map[string]string{crossFlushOriginal: crossFlushPlaceholder})

	delivered := feedFlushes(t, p, respCtx, []string{
		sseEvent("the address begins with EMAIL"),
	})

	if got := deliveredText(delivered); !strings.Contains(got, "EMAIL") {
		t.Errorf("a dangling prefix must still be delivered, got %q", got)
	}
	if got := assessedText(client); !strings.Contains(got, "EMAIL") {
		t.Errorf("a dangling prefix must still be assessed at end of stream, got %q", got)
	}
}

// 9. A second choice is outside the text the guardrail reads, and is restored
// by its own pass. A placeholder split across flushes there is still delivered
// whole once the halves meet.
func TestCrossFlush_SecondChoiceIsRestoredAcrossFlushes(t *testing.T) {
	client := &countingBedrockClient{output: makeNoInterventionOutput()}
	p := streamingPolicy(client, func(params *AWSBedrockGuardrailPolicyParams) {
		params.StreamingTextUnitChars = 20
		params.PassthroughOnError = true
	})
	respCtx := crossFlushCtx(map[string]string{crossFlushOriginal: crossFlushPlaceholder})

	delivered := feedFlushes(t, p, respCtx, []string{
		sseEvent("choice zero text here. ") +
			"data: {\"choices\":[{\"index\":1,\"delta\":{\"content\":\"second EMAIL_0000 here\"}}]}\n\n",
		sseEvent("and the rest of choice zero. "),
	})

	if strings.Contains(delivered, crossFlushPlaceholder) {
		t.Errorf("a placeholder in any choice must be restored before delivery: %q", delivered)
	}
	if !strings.Contains(delivered, crossFlushOriginal) {
		t.Errorf("the second choice must carry the restored value: %q", delivered)
	}
}

// 10. redactPII mints no placeholder, so nothing is restored and nothing is
// held -- a stale mapping in metadata must not reintroduce a value the operator
// asked to be removed.
func TestCrossFlush_RedactPIIIgnoresPlaceholderMappings(t *testing.T) {
	client := &countingBedrockClient{output: makeNoInterventionOutput()}
	p := streamingPolicy(client, func(params *AWSBedrockGuardrailPolicyParams) {
		params.StreamingTextUnitChars = 20
		params.RedactPII = true
	})
	respCtx := crossFlushCtx(map[string]string{crossFlushOriginal: crossFlushPlaceholder})

	delivered := feedFlushes(t, p, respCtx, []string{
		sseEvent("your email is EMAIL"),
		sseEvent("_0000. Please contact me. "),
	})

	got := deliveredText(delivered)
	if strings.Contains(got, crossFlushOriginal) {
		t.Errorf("redactPII must not restore a value from a stale mapping, got %q", got)
	}
	if !strings.Contains(got, crossFlushPlaceholder) {
		t.Errorf("redactPII must deliver the text unchanged, got %q", got)
	}
	if strings.Contains(assessedText(client), crossFlushOriginal) {
		t.Errorf("redactPII must not assess a restored value: %q", client.texts)
	}
}

// 11. The withheld-bytes limit overrides the hold. A stream that never
// completes a placeholder must not grow the buffer without bound.
func TestCrossFlush_WithheldLimitOverridesTheHold(t *testing.T) {
	client := &countingBedrockClient{output: makeNoInterventionOutput()}
	p := streamingPolicy(client, func(params *AWSBedrockGuardrailPolicyParams) {
		params.StreamingTextUnitChars = 20
	})
	respCtx := crossFlushCtx(map[string]string{crossFlushOriginal: crossFlushPlaceholder})

	// One event whose text ends part-way through a placeholder, so a prefix is
	// pending for the whole run and never completes.
	flushes := []string{sseEvent("your email is EMAIL")}
	// Then events carrying no assessable text at all -- the case the limit
	// exists for. The character boundary is never reached, so nothing but the
	// limit can release anything.
	padding := "data: {\"choices\":[{\"delta\":{\"content\":\"\"}}],\"pad\":\"" +
		strings.Repeat("a", 4000) + "\"}\n\n"
	for len(flushes) < 81 { // past maxHeldFlushBytes at about 4 KiB an event
		flushes = append(flushes, padding)
	}

	// Fed without ending the stream: end of stream releases everything whatever
	// the limit did, so a release seen here can only have come from the limit.
	var delivered string
	for i, body := range flushes {
		action := p.OnResponseBodyChunk(context.Background(), respCtx, &policy.StreamBody{
			Chunk: []byte(body), EndOfStream: false, Index: uint64(i),
		}, map[string]interface{}{})
		if v, ok := action.(policy.ForwardResponseChunk); ok {
			delivered += string(v.Body)
		}
		if action.TerminateStream() {
			t.Fatalf("the stream must not be terminated, flush %d", i)
		}
	}

	if held, _ := respCtx.Metadata[p.stateKey(metaKeyHeldBytes)].(string); len(held) > maxHeldFlushBytes {
		t.Errorf("withheld bytes must stay within the limit, got %d", len(held))
	}
	if delivered == "" {
		t.Error("the limit must force a release before end of stream, not withhold for ever")
	}
	if client.calls == 0 {
		t.Error("the limit must force an assessment before end of stream")
	}

	// End of stream separately: whatever is still withheld goes out, and the
	// pending prefix goes with it rather than being dropped.
	final := p.OnResponseBodyChunk(context.Background(), respCtx, &policy.StreamBody{
		Chunk: []byte{}, EndOfStream: true, Index: uint64(len(flushes)),
	}, map[string]interface{}{})
	if v, ok := final.(policy.ForwardResponseChunk); ok {
		delivered += string(v.Body)
	}
	if got := deliveredText(delivered); !strings.Contains(got, "EMAIL") {
		t.Errorf("the pending placeholder prefix must still be delivered, got %q", got)
	}
}

// 12. The buffered path is untouched by any of this: no streaming state, one
// restore, one assessment of the restored text.
func TestCrossFlush_BufferedResponseIsUnchanged(t *testing.T) {
	client := &countingBedrockClient{output: makeNoInterventionOutput()}
	p := streamingPolicy(client, nil)
	metadata := map[string]interface{}{
		MetadataKeyPIIEntities: map[string]string{crossFlushOriginal: crossFlushPlaceholder},
	}

	body := []byte(`{"choices":[{"message":{"content":"sent to EMAIL_0000"}}]}`)
	result := p.validatePayload(body, p.responseParams, true, metadata)

	mods, ok := result.(policy.DownstreamResponseModifications)
	if !ok {
		t.Fatalf("buffered response must pass, got %T", result)
	}
	if !strings.Contains(string(mods.Body), crossFlushOriginal) {
		t.Errorf("buffered restore must put the value back, got %s", mods.Body)
	}
	if client.calls != 1 {
		t.Errorf("buffered path must make exactly one assessment, got %d", client.calls)
	}
	if got := assessedText(client); !strings.Contains(got, crossFlushOriginal) {
		t.Errorf("buffered path must assess the restored value, got %q", got)
	}
}

// trailingPlaceholderPrefixBytes is the whole of the "is this a partial
// placeholder" decision, so it is worth testing directly.
func TestTrailingPlaceholderPrefixBytes(t *testing.T) {
	mappings := map[string]string{
		crossFlushOriginal: crossFlushPlaceholder,
		"+1 555 0100":      "PHONE_0001",
	}
	for _, tc := range []struct {
		text string
		want int
	}{
		{"your email is EMAIL", 5},
		{"your email is EMAIL_", 6},
		{"your email is EMAIL_0", 7},
		{"your email is EMAIL_000", 9},
		{"your email is EMAIL_0000", 0}, // whole, restorable now, not held
		{"ring PHONE_000", 9},
		{"nothing to hold here", 0},
		{"", 0},
	} {
		if got := trailingPlaceholderPrefixBytes(tc.text, mappings); got != tc.want {
			t.Errorf("trailingPlaceholderPrefixBytes(%q) = %d, want %d", tc.text, got, tc.want)
		}
	}
}

// The length is counted in bytes now, so a placeholder that is not ASCII must
// still be measured by whole characters and the cut must leave the batch valid
// UTF-8. The entity types AWS reports are ASCII, so this is insurance rather
// than a case seen in practice -- but the count is what slices the batch, and
// nothing else checks it.
func TestTrailingPlaceholderPrefixBytesCutsOnARuneBoundary(t *testing.T) {
	// "É" is two bytes, so a count in runes and a count in bytes differ here.
	mappings := map[string]string{"renée@example.com": "EMAIÉ_0000"}

	for _, tc := range []struct {
		text string
		want int
	}{
		{"write to EMAI", 4},  // before the multi-byte character
		{"write to EMAIÉ", 6}, // the whole character, not its first byte
		{"write to EMAIÉ_000", 10},
		{"write to EMAIÉ_0000", 0}, // whole placeholder, restorable now
	} {
		got := trailingPlaceholderPrefixBytes(tc.text, mappings)
		if got != tc.want {
			t.Errorf("trailingPlaceholderPrefixBytes(%q) = %d, want %d", tc.text, got, tc.want)
		}
		if !utf8.ValidString(tc.text[:len(tc.text)-got]) {
			t.Errorf("cutting %q at %d left invalid UTF-8", tc.text, got)
		}
	}
}

// The joining restore and response.restorePII false meet here. Joining frames is
// what finds a placeholder the model split at all, so it is also the only path
// that could write the client's value back into a stream the operator asked
// never to carry it. Whichever way the model splits the placeholder, the client
// must receive the type, never the value and never the placeholder.
func TestCrossFlush_RestorePIIFalseNeverRestoresASplitPlaceholder(t *testing.T) {
	for _, tc := range []struct {
		name    string
		flushes []string
	}{
		{
			name:    "whole in one frame",
			flushes: []string{sseEvent("your email is EMAIL_0000 and that is all. ")},
		},
		{
			name: "split across frames in one flush",
			flushes: []string{
				sseEvent("your email is EMAIL") + sseEvent("_0000") + sseEvent(" and that is all. "),
			},
		},
		{
			name: "split across two flushes",
			flushes: []string{
				sseEvent("your email is EMAIL"),
				sseEvent("_0000") + sseEvent(" and that is all. "),
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client := &countingBedrockClient{output: makeNoInterventionOutput()}
			p := streamingPolicy(client, func(params *AWSBedrockGuardrailPolicyParams) {
				params.StreamingTextUnitChars = 20
				params.DisablePIIRestore = true
			})
			respCtx := crossFlushCtx(map[string]string{crossFlushOriginal: crossFlushPlaceholder})

			delivered := feedFlushes(t, p, respCtx, tc.flushes)
			text := deliveredText(delivered)

			if strings.Contains(text, crossFlushOriginal) {
				t.Errorf("restorePII false delivered the client's own value: %q", text)
			}
			if strings.Contains(text, crossFlushPlaceholder) {
				t.Errorf("delivered the placeholder rather than its type: %q", text)
			}
			if !strings.Contains(text, "{EMAIL}") {
				t.Errorf("expected the placeholder to become its type, got %q", text)
			}
			// The guardrail must not be handed the value either: with nothing
			// restored, what it assesses is the type.
			if assessed := assessedText(client); strings.Contains(assessed, crossFlushOriginal) {
				t.Errorf("guardrail was given the client's own value: %q", assessed)
			}
			assertNoPlaceholderFragmentAssessed(t, client, crossFlushPlaceholder)
		})
	}
}

// An event stream assessed whole rather than incrementally restores one event
// at a time, so a placeholder the model split across two events is left as it
// stands. Reached when another policy on the route buffers the body, or when
// jsonPath is "". This pins the documented limitation: the v1.8 page says the
// joining restore belongs to the incremental path only, and if that ever stops
// being true this test is what says so.
func TestCrossFlush_WholeEventStreamDoesNotJoinEventsToRestore(t *testing.T) {
	mappings := map[string]string{crossFlushOriginal: crossFlushPlaceholder}

	t.Run("split across two events is not restored", func(t *testing.T) {
		client := &countingBedrockClient{output: makeNoInterventionOutput()}
		p := streamingPolicy(client, nil)
		metadata := map[string]interface{}{MetadataKeyPIIEntities: mappings}

		whole := sseEvent("your email is EMAIL") + sseEvent("_0000 thanks. ") + "data: [DONE]\n\n"
		result := p.validatePayloadAs([]byte(whole), p.responseParams, true, metadata, "text/event-stream")

		mods, ok := result.(policy.DownstreamResponseModifications)
		if !ok {
			t.Fatalf("the stream must pass, got %T", result)
		}
		delivered := whole
		if len(mods.Body) > 0 {
			delivered = string(mods.Body)
		}
		if strings.Contains(deliveredText(delivered), crossFlushOriginal) {
			t.Errorf("the whole-stream path is documented as not joining events to restore; "+
				"it now does, so the v1.7 page needs updating: %q", deliveredText(delivered))
		}
	})

	t.Run("whole in one event is restored", func(t *testing.T) {
		client := &countingBedrockClient{output: makeNoInterventionOutput()}
		p := streamingPolicy(client, nil)
		metadata := map[string]interface{}{MetadataKeyPIIEntities: mappings}

		whole := sseEvent("your email is EMAIL_0000 thanks. ") + "data: [DONE]\n\n"
		result := p.validatePayloadAs([]byte(whole), p.responseParams, true, metadata, "text/event-stream")

		mods, ok := result.(policy.DownstreamResponseModifications)
		if !ok {
			t.Fatalf("the stream must pass, got %T", result)
		}
		if !strings.Contains(deliveredText(string(mods.Body)), crossFlushOriginal) {
			t.Errorf("a placeholder whole in one event must be restored, got %q", mods.Body)
		}
		if strings.Contains(assessedText(client), crossFlushPlaceholder) {
			t.Errorf("the guardrail must assess the restored value, got %q", client.texts)
		}
	})
}

// A placeholder whose second half arrives in a trailing incomplete line.
//
// flushText keeps such a line in metaKeyPartialLine to rejoin next flush, and
// its text is in neither the batch nor the assessment. But its JSON can be
// complete even though its newline has not arrived, so rewriteAcrossFrames
// reads it as a frame. If the cross-flush restore rewrote it there, the
// retained copy would keep the placeholder, the next flush would rebuild the
// text from the stale bytes, and the guardrail would assess "EMAIL_0000" while
// the client received the address -- the very split this fix exists to close,
// arriving by another route.
func TestCrossFlush_TrailingPartialLineStaysInStepWithTheHeldBytes(t *testing.T) {
	client := &countingBedrockClient{output: makeNoInterventionOutput()}
	p := streamingPolicy(client, func(params *AWSBedrockGuardrailPolicyParams) {
		params.StreamingTextUnitChars = 20
	})
	respCtx := crossFlushCtx(map[string]string{crossFlushOriginal: crossFlushPlaceholder})

	delivered := feedFlushes(t, p, respCtx, []string{
		sseEvent("your email is EMAIL"),
		// Complete JSON, but the newline that ends the event has not arrived.
		`data: {"choices":[{"delta":{"content":"_0000 and more words. "}}]}`,
		"\n\n" + sseEvent("a second sentence to push past the unit. "),
	})

	if got := deliveredText(delivered); !strings.Contains(got, crossFlushOriginal) {
		t.Errorf("client must receive the restored value, got %q", got)
	}
	if got := assessedText(client); strings.Contains(got, crossFlushPlaceholder) {
		t.Errorf("the guardrail must not be assessed with the placeholder while the client gets the value, got %q", got)
	}
	if got := assessedText(client); !strings.Contains(got, crossFlushOriginal) {
		t.Errorf("the guardrail must assess the restored value, got %q", got)
	}
	assertNoPlaceholderFragmentAssessed(t, client, crossFlushPlaceholder)
}

// The stream ends on a line whose newline never arrives.
//
// Mid-stream flushText retains such a line for the next flush, and the restore
// leaves it alone to stay in step with it. At end of stream there is no next
// flush: flushText consumes the line, so its text is in the batch and its frame
// has to be restored with the rest. Holding it back there would assess the
// placeholder while delivering the value, the same disagreement as
// TestCrossFlush_TrailingPartialLineStaysInStepWithTheHeldBytes, in reverse.
func TestCrossFlush_FinalUnterminatedLineIsRestoredBeforeAssessment(t *testing.T) {
	client := &countingBedrockClient{output: makeNoInterventionOutput()}
	p := streamingPolicy(client, func(params *AWSBedrockGuardrailPolicyParams) {
		params.StreamingTextUnitChars = 20
	})
	respCtx := crossFlushCtx(map[string]string{crossFlushOriginal: crossFlushPlaceholder})

	delivered := feedFlushes(t, p, respCtx, []string{
		sseEvent("your email is EMAIL"),
		// The stream stops here, with no terminating newline.
		`data: {"choices":[{"delta":{"content":"_0000 and that is the end. "}}]}`,
	})

	if got := assessedText(client); strings.Contains(got, crossFlushPlaceholder) {
		t.Errorf("the final line must be restored before the assessment reads it, got %q", got)
	}
	if got := assessedText(client); !strings.Contains(got, crossFlushOriginal) {
		t.Errorf("the guardrail must assess the restored value, got %q", got)
	}
	if got := deliveredText(delivered); !strings.Contains(got, crossFlushOriginal) {
		t.Errorf("client must receive the restored value, got %q", got)
	}
	assertNoPlaceholderFragmentAssessed(t, client, crossFlushPlaceholder)
}

// An oversized incomplete data line overrides the prefix hold, which is the one
// path where a batch can end part-way through a placeholder. Raised in review
// against the v1.8 page saying a batch is "never" cut there. With
// passthroughOnError the withheld text is assessed and released at that point,
// held prefix and all, well below the withheld-bytes limit; without it the
// stream ends instead, so nothing unassessed reaches the client either way.
func TestCrossFlush_OversizedLineOverridesTheHold(t *testing.T) {
	// One data line longer than maxPartialLineBytes and never terminated, so
	// flushText can never read it and reports the flush unassessable.
	oversized := "data: {\"choices\":[{\"delta\":{\"content\":\"" + strings.Repeat("x", maxPartialLineBytes+1)

	t.Run("passthroughOnError releases the held prefix", func(t *testing.T) {
		client := &countingBedrockClient{output: makeNoInterventionOutput()}
		p := streamingPolicy(client, func(params *AWSBedrockGuardrailPolicyParams) {
			params.StreamingTextUnitChars = 20
			params.PassthroughOnError = true
		})
		respCtx := crossFlushCtx(map[string]string{crossFlushOriginal: crossFlushPlaceholder})

		// Flush 1 ends in a placeholder prefix, so the hold keeps it back.
		// Flush 2 is the unreadable line, which forces the release.
		delivered := feedFlushes(t, p, respCtx, []string{
			sseEvent("your email is EMAIL"),
			oversized,
		})

		if delivered == "" {
			t.Fatal("the oversized line must force a release, not withhold for ever")
		}
		if held, _ := respCtx.Metadata[p.stateKey(metaKeyHeldBytes)].(string); len(held) > maxHeldFlushBytes {
			t.Errorf("withheld bytes must stay within the limit, got %d", len(held))
		}
		// The documented cost: the prefix goes out as "EMAIL", never as the
		// value it would have stood for.
		if strings.Contains(deliveredText(delivered), crossFlushOriginal) {
			t.Errorf("a prefix whose second half never arrived must not deliver the value: %q", deliveredText(delivered))
		}
		if strings.Contains(assessedText(client), crossFlushOriginal) {
			t.Errorf("the guardrail must not be handed a value that was never completed: %q", client.texts)
		}
		// Positive control: the prefix really is released here, so this test
		// fails if the override ever stops firing and the text is withheld.
		if got := deliveredText(delivered); got != "your email is EMAIL" {
			t.Errorf("expected the held prefix to be released as written, got %q", got)
		}
	})

	t.Run("without passthroughOnError the stream ends", func(t *testing.T) {
		client := &countingBedrockClient{output: makeNoInterventionOutput()}
		p := streamingPolicy(client, func(params *AWSBedrockGuardrailPolicyParams) {
			params.StreamingTextUnitChars = 20
			params.PassthroughOnError = false
		})
		respCtx := crossFlushCtx(map[string]string{crossFlushOriginal: crossFlushPlaceholder})

		action := p.OnResponseBodyChunk(context.Background(), respCtx, &policy.StreamBody{
			Chunk: []byte(oversized), Index: 0,
		}, map[string]interface{}{})

		if !action.TerminateStream() {
			t.Error("an unassessable line must end the stream when passthroughOnError is false")
		}
	})
}

// restoreAcrossFlushes returns early when the joined text holds no placeholder,
// so that it does not re-read the whole withheld buffer on every flush. The
// frames of a choice the policy does not read are outside that joined text, and
// this pins what makes the early return safe: restoreFlushFrames has already
// restored such a frame as its flush arrived, before its bytes joined the
// buffer. Here the read choice never carries a placeholder at all, so the early
// return is taken on every flush, and the second choice must still be delivered
// restored.
func TestCrossFlush_SecondChoiceSurvivesTheNoPlaceholderEarlyReturn(t *testing.T) {
	client := &countingBedrockClient{output: makeNoInterventionOutput()}
	p := streamingPolicy(client, func(params *AWSBedrockGuardrailPolicyParams) {
		params.StreamingTextUnitChars = 20
		params.PassthroughOnError = true
	})
	respCtx := crossFlushCtx(map[string]string{crossFlushOriginal: crossFlushPlaceholder})

	delivered := feedFlushes(t, p, respCtx, []string{
		sseEvent("choice zero says nothing of interest. "),
		"data: {\"choices\":[{\"index\":1,\"delta\":{\"content\":\"second " +
			crossFlushPlaceholder + " here\"}}]}\n\n",
		sseEvent("and choice zero carries on without one. "),
	})

	if strings.Contains(delivered, crossFlushPlaceholder) {
		t.Errorf("the second choice must be restored even though the read choice holds no placeholder: %q", delivered)
	}
	if !strings.Contains(delivered, crossFlushOriginal) {
		t.Errorf("the second choice must carry the restored value: %q", delivered)
	}
	if got := assessedText(client); strings.Contains(got, crossFlushOriginal) {
		t.Errorf("a second choice is outside the assessed text: %q", got)
	}
}

// The text restoreAcrossFlushes returns is what the release boundary is walked
// against, and the walk reads it back out of the frames with frameText, which
// strips a quote at either end of a frame's value. An original carrying such a
// quote therefore has to be counted the way the walk will count it: substituted
// into the joined text instead, it counted two characters more than the walk
// found, the walk ran behind, and a frame the assessed batch never covered was
// released.
func TestCrossFlush_RestoredTextIsCountedAsTheBoundaryWalkCountsIt(t *testing.T) {
	p := streamingPolicy(&countingBedrockClient{output: makeNoInterventionOutput()}, nil)
	// An original that begins and ends with a quote -- a custom regex entity can
	// report one -- restored into a frame that carries nothing else.
	respCtx := crossFlushCtx(map[string]string{`"quoted"`: crossFlushPlaceholder})

	// The placeholder is whole only once the two flushes are joined, which is
	// what brings restoreAcrossFlushes into play at all.
	held := sseEvent("EMAIL") + sseEvent("_0000") + sseEvent("XY")
	combinedText := "EMAIL_0000XY"

	text, restoredHeld := p.restoreAcrossFlushes(combinedText, held, respCtx, p.responseParams)

	if text == combinedText {
		t.Fatal("the joined placeholder must be restored in the text")
	}
	// Nothing is assessed yet and no line is retained, so the frames' text is
	// exactly the text the batch is cut from. The two must agree character for
	// character, or the boundary walk and the batch disagree.
	fromFrames := extractSSEDeltaContent(restoredHeld, ResponseDefaultStreamingJSONPath)
	if text != fromFrames {
		t.Errorf("restored text %q disagrees with the frames the walk reads, %q", text, fromFrames)
	}
}

// A value that contains the text of another placeholder would be replaced a
// second time by one of the later restore passes, dropping one of the request's
// values into the middle of another. The mint refuses such a placeholder
// instead, which is what lets the restore passes be re-run safely.
//
// "x+EMAIL_0001@mail.com" is a valid address and a plausible EMAIL match, and
// the numbering is predictable, so a request can be written to collide.
// A value that rules out every candidate the bounded search can reach leaves the
// search stopped on a candidate it had already rejected. Committing that one
// writes a placeholder into the middle of a value, or hands a placeholder
// already issued to a second value; the exhausted value is masked as its type
// instead, and never recorded.
func TestCrossFlush_AnExhaustedPlaceholderSearchCommitsNothing(t *testing.T) {
	// Every candidate from EMAIL_0000 up to and including the one the search
	// stops on, so the loop runs its full ceiling and still has nowhere to go.
	var bait strings.Builder
	for i := 0; i <= maxPlaceholderSkips; i++ {
		if i > 0 {
			bait.WriteString(" ")
		}
		fmt.Fprintf(&bait, "EMAIL_%04x", i)
	}
	baited := bait.String() // longest, so it is numbered first
	const victim = "victim@example.com"

	anonymized := types.GuardrailSensitiveInformationPolicyActionAnonymized
	client := &findingsClient{findings: []piiFinding{
		{baited, types.GuardrailPiiEntityTypeEmail, anonymized},
		{victim, types.GuardrailPiiEntityTypeEmail, anonymized},
	}}

	metadata := map[string]interface{}{}
	body := upstreamBody(t, sendRequest(requestPolicy(client, RequestDefaultJSONPath), metadata,
		`{"messages":[{"role":"user","content":"write to `+baited+` and `+victim+`"}]}`))

	// Masked either way: the exhausted value leaves the request as its type.
	if strings.Contains(body, baited) {
		t.Errorf("the exhausted value was delivered unmasked")
	}
	if !strings.Contains(body, "{EMAIL}") {
		t.Errorf("expected the exhausted value masked as its type, got %q", body)
	}

	mappings, _ := metadata[MetadataKeyPIIEntities].(map[string]string)
	if _, recorded := mappings[baited]; recorded {
		t.Errorf("the exhausted value was recorded for restore: %q", mappings[baited])
	}
	if len(mappings) != 1 {
		t.Fatalf("expected only the second value recorded, got %v", mappings)
	}
	used := map[string]string{}
	for original, placeholder := range mappings {
		if owner, taken := used[placeholder]; taken {
			t.Errorf("placeholder %q was handed to both %q and %q", placeholder, owner, original)
		}
		used[placeholder] = original
		// The rejected candidate is the one that occurs inside the bait.
		if strings.Contains(baited, placeholder) {
			t.Errorf("committed placeholder %q occurs inside the value %q", placeholder, original)
		}
	}
}

// A later attachment reports a value that literally contains the placeholder an
// earlier attachment minted. Restoring it would write that placeholder back into
// the text for the next restore pass to replace a second time, splicing the
// first value into the middle of the second.
func TestCrossFlush_AValueEmbeddingAnIssuedPlaceholderIsNotRestorable(t *testing.T) {
	anonymized := types.GuardrailSensitiveInformationPolicyActionAnonymized
	const first = "john@gmail.com"
	const second = "contact EMAIL_0000 now"

	metadata := map[string]interface{}{}
	one := &findingsClient{findings: []piiFinding{{first, types.GuardrailPiiEntityTypeEmail, anonymized}}}
	upstreamBody(t, sendRequest(requestPolicy(one, RequestDefaultJSONPath), metadata,
		`{"messages":[{"role":"user","content":"write to `+first+`"}]}`))

	two := &findingsClient{findings: []piiFinding{{second, types.GuardrailPiiEntityTypeEmail, anonymized}}}
	body := upstreamBody(t, sendRequest(requestPolicy(two, RequestDefaultJSONPath), metadata,
		`{"messages":[{"role":"user","content":"please `+second+`"}]}`))

	mappings, _ := metadata[MetadataKeyPIIEntities].(map[string]string)
	if strings.Contains(body, second) {
		t.Errorf("the second value was delivered unmasked: %s", body)
	}
	for original, placeholder := range mappings {
		for other, otherPlaceholder := range mappings {
			if original != other && strings.Contains(original, otherPlaceholder) {
				t.Errorf("value %q (as %q) embeds placeholder %q of %q: restoring it double-restores",
					original, placeholder, otherPlaceholder, other)
			}
		}
	}
}

func TestCrossFlush_AMintedPlaceholderNeverOccursInAValueItMasks(t *testing.T) {
	const (
		baited = "x+EMAIL_0001@mail.com" // longest, so it is numbered first
		victim = "victim@example.com"
	)
	anonymized := types.GuardrailSensitiveInformationPolicyActionAnonymized
	client := &findingsClient{findings: []piiFinding{
		{baited, types.GuardrailPiiEntityTypeEmail, anonymized},
		{victim, types.GuardrailPiiEntityTypeEmail, anonymized},
	}}

	metadata := map[string]interface{}{}
	upstreamBody(t, sendRequest(requestPolicy(client, RequestDefaultJSONPath), metadata,
		`{"messages":[{"role":"user","content":"write to `+baited+` and `+victim+`"}]}`))

	// A second attachment on the same request continues the numbering. Skipping
	// a candidate leaves a hole in it, so this is where a naive "next is
	// len(restored)" hands a placeholder already in use to a different value.
	third := "third@example.com"
	second := &findingsClient{findings: []piiFinding{
		{third, types.GuardrailPiiEntityTypeEmail, anonymized},
	}}
	upstreamBody(t, sendRequest(requestPolicy(second, RequestDefaultJSONPath), metadata,
		`{"messages":[{"role":"user","content":"and `+third+`"}]}`))

	mappings, ok := metadata[MetadataKeyPIIEntities].(map[string]string)
	if !ok || len(mappings) != 3 {
		t.Fatalf("expected all three values masked, got %v", metadata[MetadataKeyPIIEntities])
	}
	used := map[string]string{}
	for original, placeholder := range mappings {
		if owner, taken := used[placeholder]; taken {
			t.Errorf("placeholder %q was handed to both %q and %q", placeholder, owner, original)
		}
		used[placeholder] = original
		for other := range mappings {
			if strings.Contains(other, placeholder) {
				t.Errorf("placeholder %q (for %q) occurs inside the value %q", placeholder, original, other)
			}
		}
	}
}
