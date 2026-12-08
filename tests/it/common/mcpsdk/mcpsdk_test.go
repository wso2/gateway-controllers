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

package mcpsdk

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/stretchr/testify/require"
)

type addInput struct {
	A float64 `json:"a"`
	B float64 `json:"b"`
}

// newToolServer is an SDK server with the testbench's add tool and its answer.
func newToolServer() *mcp.Server {
	server := mcp.NewServer(&mcp.Implementation{Name: "mcpsdk-test", Version: "1.0.0"}, nil)
	mcp.AddTool(server, &mcp.Tool{Name: "add", Description: "Adds two numbers"},
		func(_ context.Context, _ *mcp.CallToolRequest, in addInput) (*mcp.CallToolResult, any, error) {
			text := fmt.Sprintf("The sum of %v and %v is %v.", in.A, in.B, in.A+in.B)
			return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: text}}}, nil, nil
		})
	return server
}

// newDiscoverServer answers server/discover and keeps no session, like the testbench mcp service.
func newDiscoverServer(t *testing.T) *httptest.Server {
	t.Helper()
	server := newToolServer()
	handler := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return server },
		&mcp.StreamableHTTPOptions{Stateless: true})
	return startServer(t, handler)
}

// newLegacyServer refuses server/discover and issues session ids, like the testbench mcp-legacy
// service, so a client has to fall back to initialize.
func newLegacyServer(t *testing.T) *httptest.Server {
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

func connect(t *testing.T, opts Options) *Session {
	t.Helper()
	session, err := Connect(context.Background(), opts)
	require.NoError(t, err)
	t.Cleanup(func() { _ = session.Close() })
	return session
}

// A server without server/discover makes the client open a session with initialize.
func TestConnectFallsBackToInitialize(t *testing.T) {
	session := connect(t, Options{Endpoint: newLegacyServer(t).URL + "/mcp"})

	handshake := session.Handshake()
	require.Contains(t, handshake, "server/discover")
	require.Contains(t, handshake, "initialize")
	require.Contains(t, handshake, "notifications/initialized")
	require.Equal(t, "2025-11-25", session.ProtocolVersion())
	require.NotEmpty(t, session.ID())

	result, err := session.CallTool(context.Background(), "add", map[string]any{"a": 1, "b": 2})
	require.NoError(t, err)
	require.Equal(t, ToolResult{Text: "The sum of 1 and 2 is 3."}, result)
}

// A server that answers server/discover lets the client skip initialize and keep no session.
func TestConnectUsesServerDiscover(t *testing.T) {
	session := connect(t, Options{Endpoint: newDiscoverServer(t).URL + "/mcp"})

	require.Equal(t, []string{"server/discover"}, session.Handshake())
	require.Equal(t, "2026-07-28", session.ProtocolVersion())
	require.Empty(t, session.ID())

	result, err := session.CallTool(context.Background(), "add", map[string]any{"a": 1, "b": 2})
	require.NoError(t, err)
	require.Equal(t, "The sum of 1 and 2 is 3.", result.Text)
}

// A failed connection is returned as an error.
func TestConnectReportsAnUnreachableEndpoint(t *testing.T) {
	server := startServer(t, http.NotFoundHandler())
	_, err := Connect(context.Background(), Options{Endpoint: server.URL + "/mcp"})
	require.Error(t, err)
}

// The caller's headers and Host reach the server, but never replace a header the SDK set.
func TestConnectAddsCallerHeadersOnly(t *testing.T) {
	upstream := newDiscoverServer(t)
	var mu sync.Mutex
	var seen []*http.Request
	recorder := startServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, r.Clone(context.Background()))
		mu.Unlock()
		forward(t, w, r, upstream.URL)
	}))

	connect(t, Options{
		Endpoint: recorder.URL + "/mcp",
		Headers:  map[string]string{"Authorization": "Basic YWRtaW46YWRtaW4=", "Content-Type": "text/plain"},
		Host:     "mcp.example.test",
	})

	mu.Lock()
	defer mu.Unlock()
	require.NotEmpty(t, seen)
	require.Equal(t, "Basic YWRtaW46YWRtaW4=", seen[0].Header.Get("Authorization"))
	require.Equal(t, "application/json", seen[0].Header.Get("Content-Type"))
	require.Equal(t, "mcp.example.test", seen[0].Host)
}

// jsonRPCMethod reads the method without consuming the body that is sent.
func TestJSONRPCMethodLeavesTheBodyUnread(t *testing.T) {
	req, err := http.NewRequest(http.MethodPost, "http://example.test/mcp",
		bytes.NewReader([]byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call"}`)))
	require.NoError(t, err)
	require.Equal(t, "tools/call", jsonRPCMethod(req))
	sent, err := io.ReadAll(req.Body)
	require.NoError(t, err)
	require.Contains(t, string(sent), "tools/call")

	deleteReq, err := http.NewRequest(http.MethodDelete, "http://example.test/mcp", nil)
	require.NoError(t, err)
	require.Empty(t, jsonRPCMethod(deleteReq))

	recorded := &sentMethods{}
	recorded.add("initialize")
	require.True(t, slices.Equal([]string{"initialize"}, recorded.list()))
}

// forward passes a request on to the upstream and copies its answer back.
func forward(t *testing.T, w http.ResponseWriter, r *http.Request, upstream string) {
	t.Helper()
	proxy, err := http.NewRequestWithContext(r.Context(), r.Method, upstream+r.URL.Path, r.Body)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	proxy.Header = r.Header.Clone()
	resp, err := http.DefaultClient.Do(proxy)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	for name, values := range resp.Header {
		w.Header()[name] = values
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
}
