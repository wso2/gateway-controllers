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

package steps

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"

	"github.com/cucumber/godog"

	"github.com/wso2/api-platform/tests/framework/core/util/httpx"

	stepscommon "github.com/wso2/gateway-controllers/tests/it/common/steps/common"
)

// maxConcurrentRequests bounds one burst, so a mistyped count cannot open hundreds of connections.
const maxConcurrentRequests = 50

func (s *Steps) registerConcurrent(sc *godog.ScenarioContext) {
	sc.Step(`^I send (\d+) concurrent "([^"]*)" requests to "([^"]*)" with the body below, and some should return (\d+) while the rest return (\d+):$`,
		s.sendConcurrentSomeRest)
}

// sendConcurrentSomeRest sends n copies of one request at the same moment, with the scenario's
// headers and the given body, and requires every response to have one of the two statuses, each at
// least once. That is how a rate-limit window shorter than the poll interval of the until steps is
// shown to hold: the first calls of a window pass and the rest are rejected. A window can end in the
// middle of the burst, so the exact split is left open. Each request is sent once and never retried,
// because every request counts against the limit under test.
func (s *Steps) sendConcurrentSomeRest(
	ctx context.Context, n int, method, path string, someStatus, restStatus int, body *godog.DocString,
) error {
	if n < 2 || n > maxConcurrentRequests {
		return fmt.Errorf("the concurrent request count must be between 2 and %d, got %d", maxConcurrentRequests, n)
	}
	if someStatus == restStatus {
		return fmt.Errorf("the two statuses must differ, got %d twice", someStatus)
	}
	if body == nil {
		return fmt.Errorf("a request body is required")
	}
	resolved, err := stepscommon.Expand(ctx, path)
	if err != nil {
		return err
	}
	target, err := s.base.GatewayURL(resolved)
	if err != nil {
		return err
	}
	payload, err := stepscommon.Expand(ctx, body.Content)
	if err != nil {
		return err
	}
	headers := maps.Clone(s.base.ScenarioHeaders(ctx))
	if headers == nil {
		headers = map[string]string{}
	}
	if headers["Content-Type"] == "" {
		headers["Content-Type"] = "application/json"
	}
	host := s.base.RequestHost(ctx)
	method = strings.ToUpper(method)

	statuses := make([]int, n)
	errs := make([]error, n)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := range n {
		wg.Go(func() {
			<-start
			resp, requestErr := s.client.Do(ctx, httpx.Request{
				Method: method, URL: target, Headers: maps.Clone(headers), Host: host, Body: []byte(payload),
			}, 0, 0)
			if requestErr != nil {
				errs[i] = fmt.Errorf("concurrent request %d of %d: %w", i+1, n, requestErr)
				return
			}
			statuses[i] = resp.StatusCode
		})
	}
	// Every request waits for this, so they leave together rather than one by one as they are built.
	close(start)
	wg.Wait()
	if err := errors.Join(errs...); err != nil {
		return err
	}
	return checkSomeAndRest(statuses, someStatus, restStatus)
}

// checkSomeAndRest returns why the statuses are not a mix of the two wanted ones, or nil when
// every status is one of them and each appears at least once.
func checkSomeAndRest(statuses []int, some, rest int) error {
	counts := map[int]int{}
	for _, status := range statuses {
		counts[status]++
	}
	var problems []string
	for _, wanted := range []int{some, rest} {
		if counts[wanted] == 0 {
			problems = append(problems, fmt.Sprintf("none returned %d", wanted))
		}
	}
	observed := slices.Sorted(maps.Keys(counts))
	for _, status := range observed {
		if status != some && status != rest {
			problems = append(problems, fmt.Sprintf("%d returned %d, which is neither", counts[status], status))
		}
	}
	if len(problems) == 0 {
		return nil
	}
	parts := make([]string, 0, len(observed))
	for _, status := range observed {
		parts = append(parts, fmt.Sprintf("%d x %d", counts[status], status))
	}
	return fmt.Errorf("the %d concurrent responses were %s, want some %d and the rest %d: %s",
		len(statuses), strings.Join(parts, ", "), some, rest, strings.Join(problems, "; "))
}
