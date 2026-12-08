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

// Package mcpsdk lets step definitions drive an MCP proxy with the official MCP Go SDK client
// instead of JSON-RPC bodies written by hand. The SDK runs the whole protocol itself: it chooses
// the handshake, carries the session id, unwraps event-stream answers and numbers the requests, so
// a passing scenario shows that a real MCP client can use the proxy.
//
// Step definitions may import only approved packages, and the SDK is not one of them, so the SDK
// stays behind this package. The package is meant to move into the api-platform test framework
// once it has proved itself; its callers then change only the import path.
//
// The SDK chooses the handshake from the server's answer, and a caller cannot pin it: it first
// asks with server/discover (MCP 2026-07-28) and falls back to initialize (2025-11-25) only when
// the server answers "Method not found". A Session therefore records what the client sent while
// it connected, so a test can assert which handshake really happened.
package mcpsdk

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// exchangeTimeout bounds one HTTP exchange of the client.
const exchangeTimeout = 30 * time.Second

// Options say where the client connects and what each of its requests carries besides the
// protocol's own headers.
type Options struct {
	// Endpoint is the MCP endpoint, for example http://localhost:8080/my-proxy/mcp.
	Endpoint string
	// Headers are added to every request, except a header the SDK sets itself.
	Headers map[string]string
	// Host, when not empty, replaces the Host of every request.
	Host string
}

// Session is one open SDK client session.
type Session struct {
	session   *mcp.ClientSession
	handshake []string
}

// ToolResult is the part of a tool call's answer a test checks.
type ToolResult struct {
	// Text joins the text content blocks, one per line.
	Text string
	// IsError reports a tool that ran but failed.
	IsError bool
}

// Connect opens one session. It makes a single attempt; a caller that waits for a proxy to be
// routed retries it.
func Connect(ctx context.Context, opts Options) (*Session, error) {
	sent := &sentMethods{}
	client := mcp.NewClient(&mcp.Implementation{Name: "gateway-it-sdk-client", Version: "1.0.0"}, nil)
	session, err := client.Connect(ctx, &mcp.StreamableClientTransport{
		Endpoint: opts.Endpoint,
		HTTPClient: &http.Client{
			Timeout: exchangeTimeout,
			Transport: &scenarioTransport{
				base: http.DefaultTransport, headers: opts.Headers, host: opts.Host, sent: sent,
			},
		},
		// No hidden retries: a test must see the answer the gateway gave.
		MaxRetries: -1,
		// No background GET stream: a test needs only the answers to its own requests.
		DisableStandaloneSSE: true,
	}, nil)
	if err != nil {
		return nil, err
	}
	return &Session{session: session, handshake: sent.list()}, nil
}

// Handshake returns the JSON-RPC methods the client sent while it connected, in order.
func (s *Session) Handshake() []string { return slices.Clone(s.handshake) }

// ProtocolVersion returns the protocol version the handshake agreed on.
func (s *Session) ProtocolVersion() string {
	if result := s.session.InitializeResult(); result != nil {
		return result.ProtocolVersion
	}
	return ""
}

// ID returns the Mcp-Session-Id the server issued, or "" from a server that keeps no session.
func (s *Session) ID() string { return s.session.ID() }

// CallTool calls a tool. A transport error or a JSON-RPC error is returned as the error; a tool
// that ran but failed is reported in ToolResult.IsError.
func (s *Session) CallTool(ctx context.Context, name string, arguments map[string]any) (ToolResult, error) {
	result, err := s.session.CallTool(ctx, &mcp.CallToolParams{Name: name, Arguments: arguments})
	if err != nil {
		return ToolResult{}, err
	}
	texts := make([]string, 0, len(result.Content))
	for _, content := range result.Content {
		if text, ok := content.(*mcp.TextContent); ok {
			texts = append(texts, text.Text)
		}
	}
	return ToolResult{Text: strings.Join(texts, "\n"), IsError: result.IsError}, nil
}

// Close ends the session; a server that keeps sessions is told with a DELETE.
func (s *Session) Close() error { return s.session.Close() }

// sentMethods records the JSON-RPC method of every message the client posts, in order.
type sentMethods struct {
	mu      sync.Mutex
	methods []string
}

func (m *sentMethods) add(method string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.methods = append(m.methods, method)
}

func (m *sentMethods) list() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return slices.Clone(m.methods)
}

// scenarioTransport puts the caller's headers and Host on every request the SDK sends, and
// records the request's JSON-RPC method. A header the SDK set itself (Content-Type, Accept,
// Mcp-Protocol-Version, Mcp-Session-Id and the like) is kept: the protocol is the SDK's to speak.
type scenarioTransport struct {
	base    http.RoundTripper
	headers map[string]string
	host    string
	sent    *sentMethods
}

// RoundTrip sends a copy of the request, because a RoundTripper must not change the one it is
// given.
func (t *scenarioTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	out := req.Clone(req.Context())
	for name, value := range t.headers {
		if out.Header.Get(name) == "" {
			out.Header.Set(name, value)
		}
	}
	if t.host != "" {
		out.Host = t.host
	}
	if method := jsonRPCMethod(req); method != "" {
		t.sent.add(method)
	}
	return t.base.RoundTrip(out)
}

// jsonRPCMethod reads the method of a request's JSON-RPC body from a fresh copy of the body, so
// the body that is sent stays unread. It returns "" for a request without one, such as the DELETE
// that ends a session.
func jsonRPCMethod(req *http.Request) string {
	if req.GetBody == nil {
		return ""
	}
	body, err := req.GetBody()
	if err != nil {
		return ""
	}
	defer body.Close()
	raw, err := io.ReadAll(body)
	if err != nil {
		return ""
	}
	var envelope struct {
		Method string `json:"method"`
	}
	if json.Unmarshal(raw, &envelope) != nil {
		return ""
	}
	return envelope.Method
}
