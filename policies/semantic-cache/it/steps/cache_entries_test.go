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
	"errors"
	"testing"

	"github.com/wso2/api-platform/tests/framework/core/util/tcontext"
)

func TestEntriesNeverExpire(t *testing.T) {
	ctx := tcontext.WithLocal(context.Background(), tcontext.NewLocal("test-runner"))
	tests := []struct {
		name, out string
		err       error
		wantErr   bool
	}{
		{name: "none expires", out: "-1\n-1\n"},
		{name: "one expires", out: "-1\n30\n", wantErr: true},
		{name: "no entries", out: "\n", wantErr: true},
		{name: "a Redis error", out: "ERR unknown command\n", wantErr: true},
		{name: "a failed read", err: errors.New("docker is down"), wantErr: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var last string
			s := &Steps{redisCLI: func(_ context.Context, args ...string) (string, error) {
				last = args[len(args)-1]
				return tc.out, tc.err
			}}
			if err := s.entriesNeverExpire(ctx, "api"); (err != nil) != tc.wantErr {
				t.Fatalf("error = %v, want an error: %v", err, tc.wantErr)
			}
			if last != "api:" {
				t.Fatalf("the script should look for the API's own entries, got %q", last)
			}
		})
	}
}
