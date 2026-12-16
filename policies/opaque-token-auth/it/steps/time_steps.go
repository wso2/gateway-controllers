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
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/cucumber/godog"

	"github.com/wso2/api-platform/tests/framework/core/util/tcontext"
)

// timeSteps lets a scenario hand the mock introspection endpoint a token time (exp) relative to the
// moment the scenario runs. The introspection response is scripted as text, so the time has to be
// stored as Unix seconds first; no shared step or testbench service provides one.
type timeSteps struct {
	now func() time.Time
}

func newTimeSteps() *timeSteps {
	return &timeSteps{now: time.Now}
}

// register binds the steps below. Add a step here only when no shared step expresses the
// behaviour, and give it a unit test in steps_test.go.
func (s *timeSteps) register(sc *godog.ScenarioContext) {
	sc.Step(`^I store the Unix time (-?\d+) seconds from now as "([^"]*)"$`, s.storeUnixTime)
}

// storeUnixTime stores now plus offset seconds, as Unix seconds, under key.
func (s *timeSteps) storeUnixTime(ctx context.Context, offset int, key string) error {
	key = strings.TrimSpace(key)
	if key == "" {
		return fmt.Errorf("cannot store a Unix time with an empty key")
	}
	value := s.now().Add(time.Duration(offset) * time.Second).Unix()
	return tcontext.Set(ctx, key, strconv.FormatInt(value, 10))
}
