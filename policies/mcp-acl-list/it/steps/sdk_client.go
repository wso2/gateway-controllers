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

// The steps in this file drive an MCP proxy with a real MCP SDK client (tests/it/common/mcpsdk)
// instead of JSON-RPC bodies written by hand. The SDK chooses the handshake from the server's
// answer, so the steps check afterwards which handshake really happened.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/cucumber/godog"

	"github.com/wso2/api-platform/tests/framework/core/util/retry"
	"github.com/wso2/api-platform/tests/framework/core/util/tcontext"

	"github.com/wso2/gateway-controllers/tests/it/common/mcpsdk"
	stepscommon "github.com/wso2/gateway-controllers/tests/it/common/steps/common"
)

const (
	// sdkSessionKey is the runner-local key the open SDK session is kept under between steps.
	sdkSessionKey = "mcpSDKSession"

	handshakeInitialize = "initialize"
	handshakeDiscover   = "server/discover"
)

// sdkSession is the scenario's open SDK session and the answer to its last tool call.
type sdkSession struct {
	session *mcpsdk.Session
	result  *mcpsdk.ToolResult
}

// registerSDKClient binds the MCP SDK client steps, and closes a scenario's session when it ends.
func (s *Steps) registerSDKClient(sc *godog.ScenarioContext) {
	sc.Step(`^I connect an MCP SDK client to "([^"]*)" until successful$`, s.connectSDKClient)
	sc.Step(`^the MCP SDK client should have opened the session with "([^"]*)"$`, s.sdkHandshakeShouldBe)
	sc.Step(`^the MCP SDK session should have protocol version "([^"]*)"$`, s.sdkProtocolVersionShouldBe)
	sc.Step(`^the MCP SDK session should have (a|no) session id$`, s.sdkSessionIDShouldBe)
	sc.Step(`^the MCP SDK client calls the tool "([^"]*)" with arguments:$`, s.sdkCallTool)
	sc.Step(`^the MCP SDK tool result text should be "([^"]*)"$`, s.sdkToolResultTextShouldBe)
	sc.After(func(ctx context.Context, _ *godog.Scenario, err error) (context.Context, error) {
		closeSDKSession(ctx)
		return ctx, err
	})
}

// connectSDKClient opens an SDK client session to an MCP proxy on the gateway. A proxy that was
// just deployed may not be routed yet, so a failed connection is tried again until the
// propagation deadline. Each attempt starts a new client, so only the successful attempt's
// handshake is recorded.
func (s *Steps) connectSDKClient(ctx context.Context, path string) error {
	resolved, err := stepscommon.Expand(ctx, path)
	if err != nil {
		return err
	}
	target, err := s.base.GatewayURL(resolved)
	if err != nil {
		return err
	}
	opts := mcpsdk.Options{Endpoint: target, Headers: s.base.ScenarioHeaders(ctx), Host: s.base.RequestHost(ctx)}

	session, err := retry.Until(ctx, retry.Options{},
		func(ctx context.Context) (*mcpsdk.Session, error) {
			session, connectErr := mcpsdk.Connect(ctx, opts)
			if connectErr != nil {
				return nil, retry.Transient(connectErr)
			}
			return session, nil
		},
		func(session *mcpsdk.Session) bool { return session != nil },
	)
	if err != nil {
		return fmt.Errorf("connecting an MCP SDK client to %s: %w", target, err)
	}
	if session == nil {
		return fmt.Errorf("connecting an MCP SDK client to %s: no connection succeeded before the deadline", target)
	}
	closeSDKSession(ctx)
	return tcontext.Set(ctx, sdkSessionKey, &sdkSession{session: session})
}

// sdkHandshakeShouldBe checks which handshake the client used: "initialize" when it sent
// initialize and notifications/initialized, or "server/discover" when server/discover was
// answered and the client never sent initialize.
func (s *Steps) sdkHandshakeShouldBe(ctx context.Context, want string) error {
	opened, err := currentSDKSession(ctx)
	if err != nil {
		return err
	}
	sent := opened.session.Handshake()
	switch want {
	case handshakeInitialize:
		if !slices.Contains(sent, "initialize") || !slices.Contains(sent, "notifications/initialized") {
			return fmt.Errorf("expected the client to open the session with initialize and "+
				"notifications/initialized, but it sent %s", describeMethods(sent))
		}
	case handshakeDiscover:
		if !slices.Contains(sent, "server/discover") || slices.Contains(sent, "initialize") {
			return fmt.Errorf("expected the client to open the session with server/discover alone, "+
				"but it sent %s", describeMethods(sent))
		}
	default:
		return fmt.Errorf("unknown handshake %q: use %q or %q", want, handshakeInitialize, handshakeDiscover)
	}
	return nil
}

// sdkProtocolVersionShouldBe checks the protocol version the handshake agreed on.
func (s *Steps) sdkProtocolVersionShouldBe(ctx context.Context, want string) error {
	opened, err := currentSDKSession(ctx)
	if err != nil {
		return err
	}
	if got := opened.session.ProtocolVersion(); got != want {
		return fmt.Errorf("expected protocol version %q, got %q", want, got)
	}
	return nil
}

// sdkSessionIDShouldBe checks whether the server gave the session an Mcp-Session-Id. A stateful
// server does; a stateless one does not.
func (s *Steps) sdkSessionIDShouldBe(ctx context.Context, presence string) error {
	opened, err := currentSDKSession(ctx)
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

// sdkCallTool calls a tool with the JSON object in the doc string as its arguments. A call that
// fails (a transport error or a JSON-RPC error) fails the step; the answer is kept for the steps
// that check it.
func (s *Steps) sdkCallTool(ctx context.Context, name string, arguments *godog.DocString) error {
	opened, err := currentSDKSession(ctx)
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
	result, err := opened.session.CallTool(ctx, resolvedName, args)
	if err != nil {
		return fmt.Errorf("calling the tool %q with the MCP SDK client: %w", resolvedName, err)
	}
	opened.result = &result
	return nil
}

// sdkToolResultTextShouldBe checks the text of the last tool call's answer.
func (s *Steps) sdkToolResultTextShouldBe(ctx context.Context, want string) error {
	opened, err := currentSDKSession(ctx)
	if err != nil {
		return err
	}
	if opened.result == nil {
		return errors.New("no tool has been called with the MCP SDK client yet")
	}
	if opened.result.Text != want {
		return fmt.Errorf("expected the tool result text %q, got %q (isError=%v)",
			want, opened.result.Text, opened.result.IsError)
	}
	return nil
}

// currentSDKSession returns the scenario's open SDK session.
func currentSDKSession(ctx context.Context) (*sdkSession, error) {
	value, _ := tcontext.Get(ctx, sdkSessionKey)
	opened, ok := value.(*sdkSession)
	if !ok || opened == nil {
		return nil, errors.New(`no MCP SDK session is open: connect one first with ` +
			`"I connect an MCP SDK client to ... until successful"`)
	}
	return opened, nil
}

// closeSDKSession ends the scenario's SDK session, if one is open, and forgets it. Local scope
// lasts for the whole runner, so a session left behind would be found by the next scenario.
func closeSDKSession(ctx context.Context) {
	value, _ := tcontext.Get(ctx, sdkSessionKey)
	if opened, ok := value.(*sdkSession); ok && opened != nil {
		_ = opened.session.Close()
	}
	tcontext.Remove(ctx, sdkSessionKey)
}

// describeMethods lists recorded JSON-RPC methods for an error message.
func describeMethods(methods []string) string {
	if len(methods) == 0 {
		return "nothing"
	}
	return strings.Join(methods, ", ")
}
