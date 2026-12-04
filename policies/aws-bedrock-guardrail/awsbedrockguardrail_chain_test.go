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

	policy "github.com/wso2/api-platform/sdk/core/policy/v1alpha2"
)

// What a policy owes the rest of the chain is narrow: declare the processing
// mode it needs, keep its own per-stream state to itself, and account for every
// byte it withholds. These tests pin those three, because the cross-flush hold
// withholds a flush in a case that previously released one -- a downstream
// policy and the client both see that.

// The mode declaration is what demotes or spares every other policy on the
// route, so it must not move: a BUFFER on the response flow would take
// streaming away from the whole chain.
func TestChain_ModeDeclarationIsUnchangedByTheHold(t *testing.T) {
	p := streamingPolicy(&countingBedrockClient{output: makeNoInterventionOutput()}, nil)

	mode := p.Mode()
	if mode.ResponseBodyMode != policy.BodyModeStream {
		t.Errorf("response flow must stay streaming for the chain, got %v", mode.ResponseBodyMode)
	}
	if mode.RequestBodyMode != policy.BodyModeSkip {
		t.Errorf("a response-only attachment must skip the request body, got %v", mode.RequestBodyMode)
	}
	if mode.RequestHeaderMode != policy.HeaderModeSkip || mode.ResponseHeaderMode != policy.HeaderModeSkip {
		t.Errorf("headers must stay skipped, got %v / %v", mode.RequestHeaderMode, mode.ResponseHeaderMode)
	}
}

// The pacer is what every other policy's flush rhythm is built on, and the hold
// deliberately does not touch it: NeedsMoreResponseData still reads raw
// upstream bytes and still answers from size and event boundary alone, with no
// reference to placeholder state.
func TestChain_PacingIsUnaffectedByPlaceholderState(t *testing.T) {
	p := streamingPolicy(&countingBedrockClient{output: makeNoInterventionOutput()}, nil)

	withPlaceholders := crossFlushCtx(map[string]string{crossFlushOriginal: crossFlushPlaceholder})
	_ = withPlaceholders // the hook takes no context at all, which is the point

	short := []byte(sseEvent("tiny"))
	if !p.NeedsMoreResponseData(short) {
		t.Error("below the window the pacer must still ask for more")
	}

	big := []byte(sseEvent(strings.Repeat("x", streamFlushPacerBytes)))
	if p.NeedsMoreResponseData(big) {
		t.Error("at an event boundary past the window the pacer must still release")
	}
}

// Two attachments of this policy on one route share a metadata map. Stream
// state is keyed per instance, so one instance's withheld bytes can never be
// read or overwritten by the other -- without this, the second attachment would
// deliver the first's frames a second time.
func TestChain_TwoInstancesKeepSeparateStreamState(t *testing.T) {
	first := streamingPolicy(&countingBedrockClient{output: makeNoInterventionOutput()}, nil)
	second := streamingPolicy(&countingBedrockClient{output: makeNoInterventionOutput()}, nil)

	for _, key := range []streamStateKey{metaKeyHeldBytes, metaKeyPendingText, metaKeyAssessedInHeld} {
		if first.stateKey(key) == second.stateKey(key) {
			t.Errorf("two instances share the %q state slot; one would read the other's buffer", key)
		}
	}
}

// The placeholder map, unlike stream state, is deliberately shared: the request
// flow writes it and the response flow reads it, and both can be separate
// attachments. The hold tolerates a placeholder it did not mint -- the worst it
// does is carry a few characters into the next flush.
func TestChain_HoldToleratesAPlaceholderMintedByAnotherAttachment(t *testing.T) {
	client := &countingBedrockClient{output: makeNoInterventionOutput()}
	p := streamingPolicy(client, func(params *AWSBedrockGuardrailPolicyParams) {
		params.StreamingTextUnitChars = 20
	})
	// A mapping this instance never minted, as a second attachment would leave.
	respCtx := crossFlushCtx(map[string]string{"someone@else.com": "EMAIL_0007"})

	delivered := feedFlushes(t, p, respCtx, []string{
		sseEvent("ordinary text that is quite long and uneventful. "),
		sseEvent("more ordinary text, still nothing to restore here. "),
	})

	got := deliveredText(delivered)
	for _, want := range []string{"uneventful", "nothing to restore here"} {
		if !strings.Contains(got, want) {
			t.Errorf("ordinary text must be delivered unchanged, missing %q in %q", want, got)
		}
	}
}

// The property the chain actually depends on: every byte of assistant text the
// upstream produced reaches the client exactly once, with placeholders
// restored, wherever the flush boundaries happen to fall. A downstream policy
// sees the same stream in every case; only its timing differs.
//
// This is the regression net for the hold, which changes which flush a given
// frame leaves in.
func TestChain_NoTextIsLostOrDuplicatedAtAnyFlushBoundary(t *testing.T) {
	events := []string{
		sseEvent("your email is EMAIL"),
		sseEvent("_0000 and the phone is PHONE"),
		sseEvent("_0001. "),
		sseEvent("Thanks for reading all of this text. "),
		sseEvent("One more sentence to finish on. "),
	}
	mappings := map[string]string{
		crossFlushOriginal: crossFlushPlaceholder,
		"+1 555 0100":      "PHONE_0001",
	}
	want := "your email is john@gmail.com and the phone is +1 555 0100. " +
		"Thanks for reading all of this text. One more sentence to finish on. "

	// Every way of grouping those events into flushes, from one flush per event
	// to a single flush carrying all of them.
	for mask := 0; mask < 1<<(len(events)-1); mask++ {
		var flushes []string
		current := events[0]
		for i := 1; i < len(events); i++ {
			if mask&(1<<(i-1)) != 0 {
				flushes = append(flushes, current)
				current = ""
			}
			current += events[i]
		}
		flushes = append(flushes, current)

		t.Run(fmt.Sprintf("split-%02b", mask), func(t *testing.T) {
			client := &countingBedrockClient{output: makeNoInterventionOutput()}
			p := streamingPolicy(client, func(params *AWSBedrockGuardrailPolicyParams) {
				params.StreamingTextUnitChars = 20
			})
			respCtx := crossFlushCtx(mappings)

			got := deliveredText(feedFlushes(t, p, respCtx, flushes))
			if got != want {
				t.Errorf("flushes %d: delivered text differs\n got: %q\nwant: %q", len(flushes), got, want)
			}
			for _, placeholder := range mappings {
				if strings.Contains(strings.Join(client.texts, ""), placeholder) {
					t.Errorf("flushes %d: a placeholder reached the guardrail: %q", len(flushes), client.texts)
				}
			}
			if held, _ := respCtx.Metadata[p.stateKey(metaKeyHeldBytes)].(string); held != "" {
				t.Errorf("flushes %d: %d bytes left withheld at end of stream", len(flushes), len(held))
			}
		})
	}
}

// A withheld flush is an empty body, never a nil one: nil passes the upstream
// bytes straight through, which would hand the next policy in the chain text
// this one has not assessed.
func TestChain_AWithheldFlushIsAnEmptyBodyNotNil(t *testing.T) {
	client := &countingBedrockClient{output: makeNoInterventionOutput()}
	p := streamingPolicy(client, func(params *AWSBedrockGuardrailPolicyParams) {
		params.StreamingTextUnitChars = 20
	})
	respCtx := crossFlushCtx(map[string]string{crossFlushOriginal: crossFlushPlaceholder})

	action := p.OnResponseBodyChunk(context.Background(), respCtx, &policy.StreamBody{
		Chunk: []byte(sseEvent("the address begins with EMAIL")),
	}, map[string]interface{}{})

	forward, ok := action.(policy.ForwardResponseChunk)
	if !ok {
		t.Fatalf("a held flush must forward, got %T", action)
	}
	if forward.Body == nil {
		t.Fatal("a held flush must send an empty body, not nil: nil forwards the unassessed upstream bytes")
	}
	if len(forward.Body) != 0 {
		t.Errorf("a held flush must deliver nothing, got %q", forward.Body)
	}
}
