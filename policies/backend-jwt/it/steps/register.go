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

// Package steps holds the step definitions only the backend-jwt policy's scenarios need. The shared
// steps in tests/it/common/steps are bound before these, so search them first and do not repeat
// one here.
package steps

import (
	"github.com/cucumber/godog"

	frameworkruntime "github.com/wso2/api-platform/tests/framework/core/runtime"

	sharedsteps "github.com/wso2/gateway-controllers/tests/it/common/steps"
)

// Register binds the policy's own steps to the scenario.
func Register(sc *godog.ScenarioContext, topo *frameworkruntime.Topology) {
	newPolicySteps(topo).register(sc)
}

// RegisterWithBase binds the policy's steps that send requests through the shared steps' base:
// the repeated requests of the token cache scenarios.
func RegisterWithBase(sc *godog.ScenarioContext, base *sharedsteps.Base, _ *frameworkruntime.Topology) {
	newTokenCacheSteps(base).register(sc)
}
