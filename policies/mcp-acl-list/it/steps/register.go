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

// Package steps holds the step definitions only the mcp-acl-list policy's scenarios need. The shared
// steps in tests/it/common/steps are bound before these, so search them first and do not repeat
// one here.
package steps

import (
	"context"

	"github.com/cucumber/godog"

	frameworkruntime "github.com/wso2/api-platform/tests/framework/core/runtime"

	sharedsteps "github.com/wso2/gateway-controllers/tests/it/common/steps"
)

// requestBase is the part of the shared steps these steps build on: where the gateway is, and the
// headers and Host override the scenario has set so far.
type requestBase interface {
	GatewayURL(path string) (string, error)
	ScenarioHeaders(ctx context.Context) map[string]string
	RequestHost(ctx context.Context) string
}

// Steps holds the policy's own step definitions.
type Steps struct {
	base requestBase
}

// Register binds the policy's own steps to the scenario.
func Register(sc *godog.ScenarioContext, base *sharedsteps.Base, _ *frameworkruntime.Topology) {
	s := &Steps{base: base}
	s.registerSDKClient(sc)
}
