/*
 * Copyright (c) 2026, WSO2 LLC. (https://www.wso2.com).
 *
 * WSO2 LLC. licenses this file to you under the Apache License,
 * Version 2.0 (the "License"); you may not use this file except
 * in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing,
 * software distributed under the License is distributed on an
 * "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
 * KIND, either express or implied.  See the License for the
 * specific language governing permissions and limitations
 * under the License.
 */

package steps

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"reflect"

	"github.com/cucumber/godog"

	"github.com/wso2/api-platform/tests/framework/core/util/httpx"

	stepscommon "github.com/wso2/gateway-controllers/tests/it/common/steps/common"
)

// register binds the steps below. Add a step here only when no shared step expresses the
// behaviour, and give it a unit test in steps_test.go.
func register(sc *godog.ScenarioContext) {
	sc.Step(`^the captured body should be the JSON:$`, capturedBodyIs)
	sc.Step(`^the captured guardrail request should be:$`, capturedGuardrailRequestIs)
}

// capturedBodyIs asserts the body of the published capture record is the expected JSON document.
func capturedBodyIs(ctx context.Context, want *godog.DocString) error {
	return compareCaptured(ctx, want.Content, false)
}

// capturedGuardrailRequestIs is capturedBodyIs for a request the policy sent to the guardrail
// service: metadata.requestId differs on every call, so it must be present and is not compared.
func capturedGuardrailRequestIs(ctx context.Context, want *godog.DocString) error {
	return compareCaptured(ctx, want.Content, true)
}

func compareCaptured(ctx context.Context, want string, dropRequestID bool) error {
	resp, err := httpx.Published(ctx)
	if err != nil {
		return err
	}
	expected, err := stepscommon.Expand(ctx, want)
	if err != nil {
		return err
	}
	if err := matchCapturedBody(resp.Body, expected, dropRequestID); err != nil {
		return fmt.Errorf("%w (%s)", err, resp.Describe())
	}
	return nil
}

// matchCapturedBody compares the "body" string of a capture record with want as JSON documents,
// keeping numbers exact.
func matchCapturedBody(record []byte, want string, dropRequestID bool) error {
	var captured struct {
		Body string `json:"body"`
	}
	if err := json.Unmarshal(record, &captured); err != nil {
		return fmt.Errorf("not a capture record: %w", err)
	}
	got, err := decodeJSON(captured.Body)
	if err != nil {
		return fmt.Errorf("the captured body is not JSON: %w; got %q", err, captured.Body)
	}
	expected, err := decodeJSON(want)
	if err != nil {
		return fmt.Errorf("the expected document is not JSON: %w", err)
	}
	if dropRequestID {
		object, _ := got.(map[string]any)
		metadata, _ := object["metadata"].(map[string]any)
		if id, _ := metadata["requestId"].(string); id == "" {
			return fmt.Errorf("metadata.requestId is missing; got %s", captured.Body)
		}
		delete(metadata, "requestId")
	}
	if !reflect.DeepEqual(got, expected) {
		return fmt.Errorf("captured body differs: want %s, got %s", want, captured.Body)
	}
	return nil
}

func decodeJSON(document string) (any, error) {
	decoder := json.NewDecoder(bytes.NewReader([]byte(document)))
	decoder.UseNumber()
	var value any
	if err := decoder.Decode(&value); err != nil {
		return nil, err
	}
	if _, err := decoder.Token(); err != io.EOF {
		return nil, fmt.Errorf("data after the document")
	}
	return value, nil
}
