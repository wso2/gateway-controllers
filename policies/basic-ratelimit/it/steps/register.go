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

// Package steps holds the step definitions only the basic-ratelimit policy's scenarios need. The shared
// steps in tests/it/common/steps are bound before these, so search them first and do not repeat
// one here. The rate-limit and control-plane steps began as copies of the advanced-ratelimit
// policy's own steps.
package steps

import (
	"context"
	"time"

	"github.com/cucumber/godog"

	frameworkruntime "github.com/wso2/api-platform/tests/framework/core/runtime"
	"github.com/wso2/api-platform/tests/framework/core/util/httpx"

	sharedsteps "github.com/wso2/gateway-controllers/tests/it/common/steps"
)

const requestTimeout = 30 * time.Second

// requestBase is the part of the shared steps' base these steps send requests through.
type requestBase interface {
	GatewayURL(path string) (string, error)
	GatewayURLAt(ordinalWord, path string) (string, error)
	ScenarioHeaders(ctx context.Context) map[string]string
	RequestHost(ctx context.Context) string
}

// Steps carries what the policy's own steps share.
type Steps struct {
	base   requestBase
	topo   *frameworkruntime.Topology
	funnel *httpx.Funnel

	controlPlane controlPlane

	// now and sleep stand in for the clock in the window step; tests replace them.
	now   func() time.Time
	sleep func(ctx context.Context, d time.Duration) error
	// gatewayDate returns the gateway's Date header; tests replace it. Nil asks the gateway.
	gatewayDate func(ctx context.Context) (string, error)
	// clock is the gateway clock once the window step has measured it in this scenario.
	clock *gatewayClock
}

func newSteps(base requestBase, topo *frameworkruntime.Topology) *Steps {
	client := httpx.NewClient(httpx.Options{Timeout: requestTimeout, MaxRetries: 3, RetryDelay: 2 * time.Second})
	return &Steps{
		base:   base,
		topo:   topo,
		funnel: httpx.NewFunnel(client, 3, 2*time.Second),
	}
}

// Register binds the policy's own steps to the scenario.
func Register(sc *godog.ScenarioContext, base *sharedsteps.Base, topo *frameworkruntime.Topology) {
	s := newSteps(base, topo)
	s.registerConcurrent(sc)
	s.registerReplicas(sc)
	s.registerWindow(sc)
	s.registerControlPlane(sc)
}
