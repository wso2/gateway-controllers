/*
 * Copyright (c) 2026, Choreo Labs LLC. (https://choreolabs.com).
 *
 * Choreo Labs licenses this file to you under the Apache License,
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
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/cucumber/godog"

	"github.com/wso2/api-platform/tests/framework/core/util/httpx"

	stepscommon "github.com/wso2/gateway-controllers/tests/it/common/steps/common"
)

// registerHeaderValues binds the steps that assert every value of a multi-valued header.
//
// The shared header steps compare one value: the echoed-header steps read the first value the
// backend received, and the response-header steps read the first value or require exactly one.
// Append mode keeps the values already on a header and adds the configured ones after them, so a
// scenario must check the whole list, in order: a first-value check passes when an appended value
// is missing, and a single-value check cannot describe a header that should hold several.
func registerHeaderValues(sc *godog.ScenarioContext) {
	sc.Step(`^the response should contain echoed header "([^"]*)" with exactly the values:$`,
		echoedHeaderValues)
	sc.Step(`^the response header "([^"]*)" should have exactly the values:$`, responseHeaderValues)
}

// echoedHeaderValues asserts that the backend received the header with exactly the values in the
// table, in the table's order. The testbench echo lists every header the backend received, with
// all of its values, under the top-level "headers" object.
func echoedHeaderValues(ctx context.Context, name string, table *godog.Table) error {
	want, err := expectedValues(ctx, table)
	if err != nil {
		return err
	}
	resp, err := httpx.Published(ctx)
	if err != nil {
		return err
	}
	got, err := echoedValues(resp.Body, name)
	if err != nil {
		return fmt.Errorf("%w (%s)", err, resp.Describe())
	}
	if !slices.Equal(got, want) {
		return fmt.Errorf("expected echoed header %q to have exactly the values %q, got %q (%s)",
			name, want, got, resp.Describe())
	}
	return nil
}

// responseHeaderValues asserts that the client received the header with exactly the values in the
// table, in the table's order, one value per header line.
func responseHeaderValues(ctx context.Context, name string, table *godog.Table) error {
	want, err := expectedValues(ctx, table)
	if err != nil {
		return err
	}
	resp, err := httpx.Published(ctx)
	if err != nil {
		return err
	}
	got := resp.Headers.Values(name)
	if !slices.Equal(got, want) {
		return fmt.Errorf("expected response header %q to have exactly the values %q, got %q (%s)",
			name, want, got, resp.Describe())
	}
	return nil
}

// expectedValues reads a table of one value per row, expanding context references.
func expectedValues(ctx context.Context, table *godog.Table) ([]string, error) {
	if table == nil || len(table.Rows) == 0 {
		return nil, fmt.Errorf("a table of expected header values is required")
	}
	values := make([]string, 0, len(table.Rows))
	for i, row := range table.Rows {
		if row == nil || len(row.Cells) != 1 {
			return nil, fmt.Errorf("expected header values row %d must contain exactly one cell", i+1)
		}
		value, err := stepscommon.Expand(ctx, row.Cells[0].Value)
		if err != nil {
			return nil, fmt.Errorf("expanding expected header value in row %d: %w", i+1, err)
		}
		values = append(values, value)
	}
	return values, nil
}

// echoedValues returns the values of a header in a testbench echo body. Header names are matched
// case-insensitively, as HTTP requires. More than one key matching the name is an error rather
// than a merge: the order of a merged list would depend on map iteration, so the check could not
// tell whether the values arrived in the configured order.
func echoedValues(body []byte, name string) ([]string, error) {
	var echo struct {
		Headers map[string]json.RawMessage `json:"headers"`
	}
	if err := json.Unmarshal(body, &echo); err != nil {
		return nil, fmt.Errorf("parsing the echoed response as JSON: %w", err)
	}
	if echo.Headers == nil {
		return nil, fmt.Errorf("the response carries no echoed headers")
	}
	var matched []string
	for key := range echo.Headers {
		if strings.EqualFold(key, name) {
			matched = append(matched, key)
		}
	}
	switch len(matched) {
	case 0:
		return nil, fmt.Errorf("expected echoed header %q to exist in response", name)
	case 1:
	default:
		slices.Sort(matched)
		return nil, fmt.Errorf("echoed header %q appears under several names %q", name, matched)
	}
	raw := echo.Headers[matched[0]]
	var values []string
	if err := json.Unmarshal(raw, &values); err == nil {
		return values, nil
	}
	var single string
	if err := json.Unmarshal(raw, &single); err != nil {
		return nil, fmt.Errorf("echoed header %q is neither a string nor a list of strings: %s",
			name, raw)
	}
	return []string{single}, nil
}
