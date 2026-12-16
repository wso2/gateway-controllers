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
	"testing"
	"time"

	"github.com/wso2/api-platform/tests/framework/core/util/tcontext"
)

func scenario() context.Context {
	return tcontext.WithLocal(context.Background(), tcontext.NewLocal("runner"))
}

func fixedClock(unix int64) *timeSteps {
	return &timeSteps{now: func() time.Time { return time.Unix(unix, 0) }}
}

func TestStoreUnixTime(t *testing.T) {
	ctx := scenario()
	steps := fixedClock(1_000)

	if err := steps.storeUnixTime(ctx, 30, "exp"); err != nil {
		t.Fatalf("storing a future time: %v", err)
	}
	if err := steps.storeUnixTime(ctx, -5, "past"); err != nil {
		t.Fatalf("storing a past time: %v", err)
	}
	for key, want := range map[string]string{"exp": "1030", "past": "995"} {
		if got, err := tcontext.ResolveString(ctx, key); err != nil || got != want {
			t.Fatalf("%s = %q (%v), want %q", key, got, err, want)
		}
	}
	if err := steps.storeUnixTime(ctx, 1, "  "); err == nil {
		t.Fatal("an empty key was accepted")
	}
}
