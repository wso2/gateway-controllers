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
	"net/http"
	"testing"

	"github.com/cucumber/godog"
	"github.com/stretchr/testify/require"

	"github.com/wso2/api-platform/tests/framework/core/util/httpx"
	"github.com/wso2/api-platform/tests/framework/core/util/tcontext"
)

func testContext() context.Context {
	return tcontext.WithLocal(context.Background(), tcontext.NewLocal("test-runner"))
}

// valuesTable builds a one-column godog table, one value per row.
func valuesTable(t *testing.T, values ...string) *godog.Table {
	t.Helper()
	type cell struct {
		Value string `json:"value"`
	}
	type row struct {
		Cells []cell `json:"cells"`
	}
	payload := struct {
		Rows []row `json:"rows"`
	}{Rows: []row{}}
	for _, v := range values {
		payload.Rows = append(payload.Rows, row{Cells: []cell{{Value: v}}})
	}
	raw, err := json.Marshal(payload)
	require.NoError(t, err)
	table := &godog.Table{}
	require.NoError(t, json.Unmarshal(raw, table))
	return table
}

// publish stores a response as a previous request step would.
func publish(t *testing.T, ctx context.Context, resp *httpx.Response) {
	t.Helper()
	require.NoError(t, tcontext.Set(ctx, httpx.ResponseKey, resp))
}

func TestEchoedHeaderValuesMatchesEveryValueInOrder(t *testing.T) {
	ctx := testContext()
	publish(t, ctx, &httpx.Response{
		Body: []byte(`{"headers":{"X-Roles":["admin","owner","editor","viewer"],"X-Client-Id":["c"]}}`),
	})

	require.NoError(t, echoedHeaderValues(ctx, "x-roles", valuesTable(t, "admin", "owner", "editor", "viewer")))
}

func TestEchoedHeaderValuesAcceptsASingleStringValue(t *testing.T) {
	ctx := testContext()
	publish(t, ctx, &httpx.Response{Body: []byte(`{"headers":{"X-Gateway-Tenant":"tenant-a"}}`)})

	require.NoError(t, echoedHeaderValues(ctx, "X-Gateway-Tenant", valuesTable(t, "tenant-a")))
}

func TestEchoedHeaderValuesRejects(t *testing.T) {
	tests := []struct {
		name string
		body string
		want []string
		err  string
	}{
		{
			name: "a missing appended value",
			body: `{"headers":{"X-Roles":["admin","editor"]}}`,
			want: []string{"admin", "editor", "viewer"},
			err:  "to have exactly the values",
		},
		{
			name: "values in another order",
			body: `{"headers":{"X-Roles":["editor","admin"]}}`,
			want: []string{"admin", "editor"},
			err:  "to have exactly the values",
		},
		{
			name: "an extra value",
			body: `{"headers":{"X-Roles":["admin","admin"]}}`,
			want: []string{"admin"},
			err:  "to have exactly the values",
		},
		{
			name: "an absent header",
			body: `{"headers":{"X-Client-Id":["c"]}}`,
			want: []string{"admin"},
			err:  "to exist in response",
		},
		{
			name: "a header under two names",
			body: `{"headers":{"X-Roles":["admin"],"x-roles":["editor"]}}`,
			want: []string{"admin"},
			err:  "appears under several names",
		},
		{
			name: "a value that is not a string",
			body: `{"headers":{"X-Roles":[1]}}`,
			want: []string{"1"},
			err:  "neither a string nor a list of strings",
		},
		{
			name: "a body without echoed headers",
			body: `{"method":"GET"}`,
			want: []string{"admin"},
			err:  "carries no echoed headers",
		},
		{
			name: "a body that is not JSON",
			body: `not json`,
			want: []string{"admin"},
			err:  "parsing the echoed response as JSON",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := testContext()
			publish(t, ctx, &httpx.Response{Body: []byte(tt.body)})

			err := echoedHeaderValues(ctx, "X-Roles", valuesTable(t, tt.want...))

			require.ErrorContains(t, err, tt.err)
		})
	}
}

func TestResponseHeaderValuesMatchesEveryLineInOrder(t *testing.T) {
	ctx := testContext()
	headers := http.Header{}
	headers.Add("X-Multi-Response", "first")
	headers.Add("X-Multi-Response", "second")
	headers.Add("X-Multi-Response", "third")
	publish(t, ctx, &httpx.Response{Headers: headers})

	require.NoError(t, responseHeaderValues(ctx, "x-multi-response", valuesTable(t, "first", "second", "third")))
}

func TestResponseHeaderValuesRejects(t *testing.T) {
	tests := []struct {
		name  string
		lines []string
		want  []string
	}{
		{
			name:  "a missing appended value",
			lines: []string{"allowed"},
			want:  []string{"allowed", "gateway-value"},
		},
		{
			name:  "values in another order",
			lines: []string{"gateway-value", "allowed"},
			want:  []string{"allowed", "gateway-value"},
		},
		{name: "an absent header", lines: nil, want: []string{"allowed"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := testContext()
			headers := http.Header{}
			for _, line := range tt.lines {
				headers.Add("X-Allowed-Response", line)
			}
			publish(t, ctx, &httpx.Response{Headers: headers})

			err := responseHeaderValues(ctx, "X-Allowed-Response", valuesTable(t, tt.want...))

			require.ErrorContains(t, err, "to have exactly the values")
		})
	}
}

func TestHeaderValueStepsFailWithoutAPublishedResponse(t *testing.T) {
	ctx := testContext()

	require.ErrorContains(t, echoedHeaderValues(ctx, "X-Roles", valuesTable(t, "admin")),
		"no response has been published")
	require.ErrorContains(t, responseHeaderValues(ctx, "X-Roles", valuesTable(t, "admin")),
		"no response has been published")
}

func TestExpectedValuesRejectsMalformedTables(t *testing.T) {
	ctx := testContext()

	_, err := expectedValues(ctx, nil)
	require.ErrorContains(t, err, "table of expected header values is required")

	_, err = expectedValues(ctx, valuesTable(t))
	require.ErrorContains(t, err, "table of expected header values is required")

	twoCells := valuesTable(t, "a")
	twoCells.Rows[0].Cells = append(twoCells.Rows[0].Cells, twoCells.Rows[0].Cells[0])
	_, err = expectedValues(ctx, twoCells)
	require.ErrorContains(t, err, "exactly one cell")
}

func TestExpectedValuesExpandsContextReferences(t *testing.T) {
	ctx := testContext()
	require.NoError(t, tcontext.Set(ctx, "tenant", "tenant-a"))

	got, err := expectedValues(ctx, valuesTable(t, "${CTX:tenant}", "plain"))

	require.NoError(t, err)
	require.Equal(t, []string{"tenant-a", "plain"}, got)
}
