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

// Package steps holds the step definitions only the mcp-ratelimit policy's scenarios need. The shared
// steps in tests/it/common/steps are bound before these, so search them first and do not repeat
// one here.
package steps

import (
	"context"
	"time"

	"github.com/cucumber/godog"

	frameworkruntime "github.com/wso2/api-platform/tests/framework/core/runtime"
	"github.com/wso2/api-platform/tests/framework/core/util/httpx"

	sharedsteps "github.com/wso2/gateway-controllers/tests/it/common/steps"
)

// requestTimeout bounds one request a step here sends.
const requestTimeout = 30 * time.Second

// requestBase is the part of the shared steps' base these steps use; tests replace it.
type requestBase interface {
	GatewayURL(path string) (string, error)
	ScenarioHeaders(ctx context.Context) map[string]string
	RequestHost(ctx context.Context) string
}

// Steps carries what the policy's own steps share.
type Steps struct {
	base   requestBase
	client *httpx.Client
}

func newSteps(base requestBase) *Steps {
	return &Steps{base: base, client: httpx.NewClient(httpx.Options{Timeout: requestTimeout})}
}

// Register binds the policy's own steps to the scenario. They build on the shared request steps, so
// suite_test.go hands this to the suite as RegisterWithBase.
func Register(sc *godog.ScenarioContext, base *sharedsteps.Base, _ *frameworkruntime.Topology) {
	newSteps(base).registerConcurrent(sc)
}
