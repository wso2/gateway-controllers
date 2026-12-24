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

package redis

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/wso2/api-platform/tests/framework/core/catalog/infrastructure"
)

// fakeRedis returns a component whose docker CLI answers with err and records its calls.
func fakeRedis(err error) (*Component, *[][]string) {
	calls := &[][]string{}
	return &Component{id: "abc123", docker: func(_ context.Context, args ...string) (string, error) {
		*calls = append(*calls, args)
		return "", err
	}}, calls
}

func TestStopAndStart(t *testing.T) {
	ctx := context.Background()
	c, calls := fakeRedis(nil)
	if err := c.start(ctx); err == nil {
		t.Fatal("starting Redis that was never stopped should fail")
	}
	if err := c.stop(ctx, ""); err != nil {
		t.Fatal(err)
	}
	if err := c.stop(ctx, ""); err == nil {
		t.Fatal("stopping Redis twice should fail")
	}
	if err := c.start(ctx); err != nil {
		t.Fatal(err)
	}
	if c.stopped != "" || len(*calls) != 2 || (*calls)[0][0] != "stop" || !slices.Equal((*calls)[1], []string{"start", "abc123"}) {
		t.Fatalf("unexpected state %q after calls %v", c.stopped, *calls)
	}
}

func TestStopKeepingDataSavesFirst(t *testing.T) {
	c, calls := fakeRedis(nil)
	if err := c.stop(context.Background(), " keeping its data"); err != nil {
		t.Fatal(err)
	}
	if len(*calls) != 2 || !slices.Contains((*calls)[0], "SAVE") || (*calls)[1][0] != "stop" {
		t.Fatalf("Redis should save before it stops: %v", *calls)
	}
	if slices.Contains((*calls)[0], infrastructure.RedisPassword) {
		t.Fatalf("the password must not be an argument of its own: %v", (*calls)[0])
	}
}

func TestRedisNeedsATopology(t *testing.T) {
	if err := (&Component{}).stop(context.Background(), ""); err == nil {
		t.Fatal("stopping Redis without a topology should fail")
	}
}

func TestFailedDockerCommandsAreReported(t *testing.T) {
	for _, keepData := range []string{"", " keeping its data"} {
		c, _ := fakeRedis(errors.New("docker is down"))
		if err := c.stop(context.Background(), keepData); err == nil || c.stopped != "" {
			t.Fatalf("a failed stop should be reported and not remembered: %v, %q", err, c.stopped)
		}
	}
}

func TestSoleContainerID(t *testing.T) {
	if id, err := soleContainerID("abc\n", 1); err != nil || id != "abc" {
		t.Fatalf("soleContainerID = %q, %v", id, err)
	}
	for _, out := range []string{"", "abc\ndef\n"} {
		if _, err := soleContainerID(out, 1); err == nil {
			t.Fatalf("%q should be rejected", out)
		}
	}
}
