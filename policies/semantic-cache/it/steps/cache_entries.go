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

	"github.com/cucumber/godog"

	stepscommon "github.com/wso2/gateway-controllers/tests/it/common/steps/common"
)

const (
	// noExpiry is what Redis reports as the time to live of a key that never expires.
	noExpiry = -1

	// entryTTLScript returns the time to live, in seconds, of every cached entry of one API. An
	// entry's api_id starts with the API's name and a colon.
	entryTTLScript = `local ttls = {}
for _, key in ipairs(redis.call('KEYS', 'doc:*')) do
  local owner = redis.call('HGET', key, 'api_id')
  if owner and string.sub(owner, 1, #ARGV[1]) == ARGV[1] then
    ttls[#ttls + 1] = redis.call('TTL', key)
  end
end
return ttls`
)

func (s *Steps) registerCacheEntries(sc *godog.ScenarioContext) {
	sc.Step(`^the cached entries of API "([^"]*)" should never expire$`, s.entriesNeverExpire)
}

// entriesNeverExpire requires the API to have at least one entry, and none that expires. A cache hit
// only shows that an entry has not expired yet, so this reads Redis.
func (s *Steps) entriesNeverExpire(ctx context.Context, api string) error {
	name, err := stepscommon.Expand(ctx, api)
	if err != nil {
		return err
	}
	out, err := s.redisCLI(ctx, "EVAL", entryTTLScript, "0", name+":")
	if err != nil {
		return err
	}
	ttls, err := parseTTLs(out)
	if err != nil {
		return err
	}
	if len(ttls) == 0 {
		return fmt.Errorf("Redis holds no cached entry of API %q", name)
	}
	for _, ttl := range ttls {
		if ttl != noExpiry {
			return fmt.Errorf("API %q: want no entry to expire, got the times to live %v", name, ttls)
		}
	}
	return nil
}

// parseTTLs reads the integers redis-cli prints one to a line; it prints nothing or a blank line
// for an empty list.
func parseTTLs(out string) ([]int, error) {
	var ttls []int
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || line == "(empty array)" {
			continue
		}
		ttl, err := strconv.Atoi(line)
		if err != nil {
			return nil, fmt.Errorf("Redis answered %q, not a list of numbers", strings.TrimSpace(out))
		}
		ttls = append(ttls, ttl)
	}
	return ttls, nil
}
