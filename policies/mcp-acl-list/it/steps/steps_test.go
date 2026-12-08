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
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/cucumber/godog"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/wso2/api-platform/tests/framework/core/util/tcontext"
)

// fakeBase points the steps at a test server and supplies fixed scenario headers and Host.
type fakeBase struct {
	url     string
	headers map[string]string
	host    string
}

func (f fakeBase) GatewayURL(path string) (string, error)            { return f.url + path, nil }
func (f fakeBase) ScenarioHeaders(context.Context) map[string]string { return f.headers }
func (f fakeBase) RequestHost(context.Context) string                { return f.host }

type addInput struct {
	A float64 `json:"a"`
	B float64 `json:"b"`
}

// newToolServer is an SDK server with the testbench's add tool and its answer.
func newToolServer() *mcp.Server {
	server := mcp.NewServer(&mcp.Implementation{Name: "steps-test", Version: "1.0.0"}, nil)
	mcp.AddTool(server, &mcp.Tool{Name: "add", Description: "Adds two numbers"},
		func(_ context.Context, _ *mcp.CallToolRequest, in addInput) (*mcp.CallToolResult, any, error) {
			text := fmt.Sprintf("The sum of %v and %v is %v.", in.A, in.B, in.A+in.B)
			return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: text}}}, nil, nil
		})
	return server
}

// discoverServer answers server/discover and keeps no session, like the testbench mcp service.
func discoverServer(t *testing.T) *httptest.Server {
	t.Helper()
	server := newToolServer()
	handler := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return server },
		&mcp.StreamableHTTPOptions{Stateless: true})
	return startServer(t, handler)
}

// legacyServer refuses server/discover and issues session ids, like the testbench mcp-legacy
// service, so a client has to fall back to initialize.
func legacyServer(t *testing.T) *httptest.Server {
	t.Helper()
	server := newToolServer()
	handler := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return server }, nil)
	return startServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		r.Body = io.NopCloser(bytes.NewReader(body))
		var envelope struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
		}
		if json.Unmarshal(body, &envelope) == nil && envelope.Method == "server/discover" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":` + string(envelope.ID) +
				`,"error":{"code":-32601,"message":"Method not found"}}`))
			return
		}
		handler.ServeHTTP(w, r)
	}))
}

func startServer(t *testing.T, handler http.Handler) *httptest.Server {
	t.Helper()
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	return server
}

func newScenarioContext() context.Context {
	return tcontext.WithLocal(context.Background(), tcontext.NewLocal("test-runner"))
}

func connected(t *testing.T, server *httptest.Server) (*Steps, context.Context) {
	t.Helper()
	steps := &Steps{base: fakeBase{url: server.URL}}
	ctx := newScenarioContext()
	if err := steps.connectSDKClient(ctx, "/mcp"); err != nil {
		t.Fatalf("connectSDKClient: %v", err)
	}
	t.Cleanup(func() { closeSDKSession(ctx) })
	return steps, ctx
}

func addArguments() *godog.DocString { return &godog.DocString{Content: `{"a":1,"b":2}`} }

// A server without server/discover makes the client open the session with initialize.
func TestSDKClientFallsBackToInitialize(t *testing.T) {
	steps, ctx := connected(t, legacyServer(t))

	expectNoError(t, steps.sdkHandshakeShouldBe(ctx, "initialize"))
	expectError(t, steps.sdkHandshakeShouldBe(ctx, "server/discover"), "server/discover alone")
	expectNoError(t, steps.sdkProtocolVersionShouldBe(ctx, "2025-11-25"))
	expectError(t, steps.sdkProtocolVersionShouldBe(ctx, "2026-07-28"), `got "2025-11-25"`)
	expectNoError(t, steps.sdkSessionIDShouldBe(ctx, "a"))
	expectError(t, steps.sdkSessionIDShouldBe(ctx, "no"), "to have no session id")

	expectNoError(t, steps.sdkCallTool(ctx, "add", addArguments()))
	expectNoError(t, steps.sdkToolResultTextShouldBe(ctx, "The sum of 1 and 2 is 3."))
	expectError(t, steps.sdkToolResultTextShouldBe(ctx, "something else"), `got "The sum of 1 and 2 is 3."`)
}

// A server that answers server/discover lets the client skip initialize altogether.
func TestSDKClientUsesServerDiscover(t *testing.T) {
	steps, ctx := connected(t, discoverServer(t))

	expectNoError(t, steps.sdkHandshakeShouldBe(ctx, "server/discover"))
	expectError(t, steps.sdkHandshakeShouldBe(ctx, "initialize"), "with initialize")
	expectNoError(t, steps.sdkProtocolVersionShouldBe(ctx, "2026-07-28"))
	expectNoError(t, steps.sdkSessionIDShouldBe(ctx, "no"))
	expectError(t, steps.sdkSessionIDShouldBe(ctx, "a"), "has none")

	expectNoError(t, steps.sdkCallTool(ctx, "add", addArguments()))
	expectNoError(t, steps.sdkToolResultTextShouldBe(ctx, "The sum of 1 and 2 is 3."))
}

// Every step but connect needs an open session, and an unknown handshake name is refused.
func TestSDKStepsNeedAnOpenSession(t *testing.T) {
	steps := &Steps{base: fakeBase{}}
	ctx := newScenarioContext()

	expectError(t, steps.sdkHandshakeShouldBe(ctx, "initialize"), "no MCP SDK session is open")
	expectError(t, steps.sdkProtocolVersionShouldBe(ctx, "2025-11-25"), "no MCP SDK session is open")
	expectError(t, steps.sdkSessionIDShouldBe(ctx, "a"), "no MCP SDK session is open")
	expectError(t, steps.sdkCallTool(ctx, "add", addArguments()), "no MCP SDK session is open")
	expectError(t, steps.sdkToolResultTextShouldBe(ctx, "x"), "no MCP SDK session is open")

	steps, ctx = connected(t, discoverServer(t))
	expectError(t, steps.sdkHandshakeShouldBe(ctx, "hello"), "unknown handshake")
	expectError(t, steps.sdkToolResultTextShouldBe(ctx, "x"), "no tool has been called")
	expectError(t, steps.sdkCallTool(ctx, "add", &godog.DocString{Content: `[1,2]`}), "must be a JSON object")
}

// Closing forgets the session, so the next scenario on the runner starts without one.
func TestCloseSDKSessionForgetsTheSession(t *testing.T) {
	steps, ctx := connected(t, discoverServer(t))
	closeSDKSession(ctx)
	expectError(t, steps.sdkHandshakeShouldBe(ctx, "server/discover"), "no MCP SDK session is open")
}

func expectNoError(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
}

func expectError(t *testing.T, err error, fragment string) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected an error containing %q, got none", fragment)
	}
	if !strings.Contains(err.Error(), fragment) {
		t.Fatalf("expected an error containing %q, got %q", fragment, err.Error())
	}
}
