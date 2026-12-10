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

package platformgateway

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/cucumber/godog"

	"github.com/wso2/api-platform/tests/framework/core/util/httpx"
	"github.com/wso2/api-platform/tests/framework/core/util/mcpx"
	"github.com/wso2/api-platform/tests/framework/core/util/retry"
	"github.com/wso2/api-platform/tests/framework/core/util/tcontext"
	stepscommon "github.com/wso2/gateway-controllers/tests/it/common/steps/common"
)

// MCP steps that drive an MCP proxy with a real MCP SDK client (the framework's core/util/mcpx)
// instead of JSON-RPC bodies written by hand. The SDK chooses the handshake from the server's
// answer, so the steps check afterwards which handshake really happened.
//
// The client carries the headers the scenario has set on every request it sends, the handshake
// included, as a hand-written request does: an Authorization header from the token steps, or the
// Basic one "I authenticate using basic auth" leaves when nothing replaces it. The headers the SDK
// chooses itself (Accept, Content-Type, Last-Event-Id and the Mcp-* headers) are left to the SDK:
// a hand-written MCP request earlier in the scenario usually sets Content-Type and Accept, and the
// SDK's own values are the ones a real client sends.
//
// SDK calls are not published as responses: the SDK builds and reads its own requests, and its
// typed result re-encoded into the published response would be bytes the test wrote, not bytes
// the gateway returned. Connecting and calling a tool therefore clear the published response, so
// a generic response assertion placed after one fails instead of passing against an earlier
// request.
//
// A scenario closes its client before it deletes the proxy: closing tells a server that keeps
// sessions to end the session, and once the proxy is gone the gateway can no longer pass that on.
// The After hook closes whatever client a scenario leaves open, a failed one included.

const (
	// keyMCPSDKSession is the runner-local key the open SDK session is kept under between steps.
	keyMCPSDKSession = "mcpSDKSession"

	mcpHandshakeInitialize = "initialize"
	mcpHandshakeDiscover   = "server/discover"
)

// mcpSDKSession is the scenario's open SDK session and the answer to its last tool call.
type mcpSDKSession struct {
	session *mcpx.Session
	result  *mcpx.ToolResult
}

// registerMCPClientSteps binds the MCP SDK client steps, and closes a scenario's session when it
// ends, failed or not.
func (g *Gateway) registerMCPClientSteps(sc *godog.ScenarioContext) {
	sc.Step(`^I connect an MCP SDK client to "([^"]*)" until successful$`, g.mcpSDKConnect)
	sc.Step(`^the MCP SDK client should have opened the session with "([^"]*)"$`, g.mcpSDKHandshakeShouldBe)
	sc.Step(`^the MCP SDK session should have protocol version "([^"]*)"$`, g.mcpSDKProtocolVersionShouldBe)
	sc.Step(`^the MCP SDK session should have (a|no) session id$`, g.mcpSDKSessionIDShouldBe)
	sc.Step(`^the MCP SDK client calls the tool "([^"]*)" with arguments:$`, g.mcpSDKCallTool)
	sc.Step(`^the MCP SDK tool result text should be "([^"]*)"$`, g.mcpSDKToolResultTextShouldBe)
	sc.Step(`^I close the MCP SDK client$`, g.mcpSDKClose)
	sc.After(func(ctx context.Context, _ *godog.Scenario, err error) (context.Context, error) {
		closeMCPSDKSession(ctx)
		return ctx, err
	})
}

// mcpSDKConnect opens an SDK client session to an MCP proxy on the gateway. A proxy that was just
// deployed may not be routed yet, so a failed connection is tried again until the propagation
// deadline. Each attempt starts a new client, so only the successful attempt's handshake is
// recorded.
func (g *Gateway) mcpSDKConnect(ctx context.Context, path string) error {
	resolved, err := stepscommon.Expand(ctx, path)
	if err != nil {
		return err
	}
	target, err := g.gatewayURL(resolved)
	if err != nil {
		return err
	}
	opts := mcpx.Options{Headers: mcpSDKScenarioHeaders(g.scenarioHeaders(ctx)), Host: g.requestHost(ctx)}

	httpx.ClearPublished(ctx)
	session, err := retry.Until(ctx, retry.Options{},
		func(ctx context.Context) (*mcpx.Session, error) {
			session, connectErr := mcpx.Connect(ctx, target, opts)
			if connectErr != nil {
				return nil, retry.Transient(connectErr)
			}
			return session, nil
		},
		func(session *mcpx.Session) bool { return session != nil },
	)
	if err != nil {
		return fmt.Errorf("connecting an MCP SDK client to %s: %w", target, err)
	}
	if session == nil {
		return fmt.Errorf("connecting an MCP SDK client to %s: no connection succeeded before the deadline", target)
	}
	closeMCPSDKSession(ctx)
	return tcontext.Set(ctx, keyMCPSDKSession, &mcpSDKSession{session: session})
}

// mcpSDKHandshakeShouldBe checks which handshake the client used: "initialize" when it sent
// initialize and notifications/initialized, or "server/discover" when server/discover was
// answered and the client never sent initialize.
func (g *Gateway) mcpSDKHandshakeShouldBe(ctx context.Context, want string) error {
	opened, err := currentMCPSDKSession(ctx)
	if err != nil {
		return err
	}
	sent := opened.session.Handshake()
	switch want {
	case mcpHandshakeInitialize:
		if !slices.Contains(sent, "initialize") || !slices.Contains(sent, "notifications/initialized") {
			return fmt.Errorf("expected the client to open the session with initialize and "+
				"notifications/initialized, but it sent %s", describeMCPMethods(sent))
		}
	case mcpHandshakeDiscover:
		if !slices.Contains(sent, "server/discover") || slices.Contains(sent, "initialize") {
			return fmt.Errorf("expected the client to open the session with server/discover alone, "+
				"but it sent %s", describeMCPMethods(sent))
		}
	default:
		return fmt.Errorf("unknown handshake %q: use %q or %q", want, mcpHandshakeInitialize, mcpHandshakeDiscover)
	}
	return nil
}

// mcpSDKProtocolVersionShouldBe checks the protocol version the handshake agreed on.
func (g *Gateway) mcpSDKProtocolVersionShouldBe(ctx context.Context, want string) error {
	opened, err := currentMCPSDKSession(ctx)
	if err != nil {
		return err
	}
	if got := opened.session.ProtocolVersion(); got != want {
		return fmt.Errorf("expected protocol version %q, got %q", want, got)
	}
	return nil
}

// mcpSDKSessionIDShouldBe checks whether the server gave the session an Mcp-Session-Id. A
// stateful server does; a stateless one does not.
func (g *Gateway) mcpSDKSessionIDShouldBe(ctx context.Context, presence string) error {
	opened, err := currentMCPSDKSession(ctx)
	if err != nil {
		return err
	}
	id := opened.session.ID()
	switch {
	case presence == "a" && id == "":
		return errors.New("expected the MCP SDK session to have a session id, but it has none")
	case presence == "no" && id != "":
		return fmt.Errorf("expected the MCP SDK session to have no session id, but it has %q", id)
	}
	return nil
}

// mcpSDKCallTool calls a tool with the JSON object in the doc string as its arguments. A call that
// fails (a transport error or a JSON-RPC error) fails the step; the answer is kept for the steps
// that check it.
func (g *Gateway) mcpSDKCallTool(ctx context.Context, name string, arguments *godog.DocString) error {
	opened, err := currentMCPSDKSession(ctx)
	if err != nil {
		return err
	}
	resolvedName, err := stepscommon.Expand(ctx, name)
	if err != nil {
		return err
	}
	resolvedArgs, err := stepscommon.Expand(ctx, arguments.Content)
	if err != nil {
		return err
	}
	var args map[string]any
	if err := json.Unmarshal([]byte(resolvedArgs), &args); err != nil {
		return fmt.Errorf("the tool arguments must be a JSON object: %w", err)
	}
	httpx.ClearPublished(ctx)
	opened.result = nil
	result, err := opened.session.CallTool(ctx, resolvedName, args)
	if err != nil {
		return fmt.Errorf("calling the tool %q with the MCP SDK client: %w", resolvedName, err)
	}
	opened.result = &result
	return nil
}

// mcpSDKToolResultTextShouldBe checks that the last tool call succeeded and answered with the
// text. A tool that ran but failed answers with isError set and no JSON-RPC error, so its text
// alone does not show that the call succeeded.
func (g *Gateway) mcpSDKToolResultTextShouldBe(ctx context.Context, want string) error {
	opened, err := currentMCPSDKSession(ctx)
	if err != nil {
		return err
	}
	if opened.result == nil {
		return errors.New("no tool has been called with the MCP SDK client yet")
	}
	if opened.result.IsError {
		return fmt.Errorf("expected the tool to succeed with the text %q, but it reported an error: %q",
			want, opened.result.Text)
	}
	if opened.result.Text != want {
		return fmt.Errorf("expected the tool result text %q, got %q", want, opened.result.Text)
	}
	return nil
}

// mcpSDKClose ends the scenario's SDK session and forgets it. A server that keeps sessions is sent
// a DELETE; the step fails when that DELETE fails or is answered with a status other than 2xx or
// 404 (mcpx counts 404 as a session that is already gone).
func (g *Gateway) mcpSDKClose(ctx context.Context) error {
	opened, err := currentMCPSDKSession(ctx)
	if err != nil {
		return err
	}
	httpx.ClearPublished(ctx)
	tcontext.Remove(ctx, keyMCPSDKSession)
	if err := opened.session.Close(); err != nil {
		return fmt.Errorf("closing the MCP SDK client: %w", err)
	}
	return nil
}

// mcpSDKScenarioHeaders returns the scenario headers without the ones the SDK chooses itself;
// mcpx refuses those.
func mcpSDKScenarioHeaders(headers map[string]string) map[string]string {
	selected := make(map[string]string, len(headers))
	for name, value := range headers {
		canonical := http.CanonicalHeaderKey(strings.TrimSpace(name))
		if canonical == "Accept" || canonical == "Content-Type" || canonical == "Last-Event-Id" ||
			strings.HasPrefix(canonical, "Mcp-") {
			continue
		}
		selected[name] = value
	}
	return selected
}

// currentMCPSDKSession returns the scenario's open SDK session.
func currentMCPSDKSession(ctx context.Context) (*mcpSDKSession, error) {
	value, _ := tcontext.Get(ctx, keyMCPSDKSession)
	opened, ok := value.(*mcpSDKSession)
	if !ok || opened == nil {
		return nil, errors.New(`no MCP SDK session is open: connect one first with ` +
			`"I connect an MCP SDK client to ... until successful"`)
	}
	return opened, nil
}

// closeMCPSDKSession ends the scenario's SDK session, if one is open, and forgets it. Local scope
// lasts for the whole runner, so a session left behind would be found by the next scenario.
func closeMCPSDKSession(ctx context.Context) {
	value, _ := tcontext.Get(ctx, keyMCPSDKSession)
	if opened, ok := value.(*mcpSDKSession); ok && opened != nil {
		_ = opened.session.Close()
	}
	tcontext.Remove(ctx, keyMCPSDKSession)
}

// describeMCPMethods lists recorded JSON-RPC methods for an error message.
func describeMCPMethods(methods []string) string {
	if len(methods) == 0 {
		return "nothing"
	}
	return strings.Join(methods, ", ")
}
