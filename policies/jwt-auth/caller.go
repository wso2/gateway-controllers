/*
 *  Copyright (c) 2026, WSO2 LLC. (http://www.wso2.org) All Rights Reserved.
 *
 *  Licensed under the Apache License, Version 2.0 (the "License");
 *  you may not use this file except in compliance with the License.
 *  You may obtain a copy of the License at
 *
 *  http://www.apache.org/licenses/LICENSE-2.0
 *
 *  Unless required by applicable law or agreed to in writing, software
 *  distributed under the License is distributed on an "AS IS" BASIS,
 *  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 *  See the License for the specific language governing permissions and
 *  limitations under the License.
 *
 */

package jwtauth

import (
	"context"
	"log/slog"
	"sync"

	"github.com/golang-jwt/jwt/v5"
	"github.com/wso2/api-platform/sdk/core/callerctx"
	policy "github.com/wso2/api-platform/sdk/core/policy/v1alpha2"
)

// callerEntry is one key manager's compiled caller block. refused marks a block that failed
// validation or overlaps another key manager's (D14, D18): tokens it verifies are rejected.
type callerEntry struct {
	cfg     *callerctx.Config
	refused bool
}

// compiledCallerSet holds every key manager's entry for one key-manager config digest.
type compiledCallerSet map[string]callerEntry

const maxCompiledCallerSets = 64

// callerConfigInvalidReason is the reason reported with the deny when a key manager whose caller
// block was refused rejects a token (D14).
const callerConfigInvalidReason = "caller_config_invalid"

var (
	callerSetsMu    sync.RWMutex
	callerSets      = map[string]compiledCallerSet{} // kmDigest -> set
	callerSetsOrder []string                         // digests, oldest first
)

// compiledCallers compiles the caller blocks of a key-manager list once per digest. Lookups
// share a read lock. The cache is bounded: when full, the oldest set is evicted (its lookup
// caches go with it once no cached verdict still points at it). Compile errors are logged once
// per digest, with the key manager and field path and never a value.
func compiledCallers(kmDigest string, keyManagersRaw interface{}) compiledCallerSet {
	callerSetsMu.RLock()
	set, ok := callerSets[kmDigest]
	callerSetsMu.RUnlock()
	if ok {
		return set
	}
	callerSetsMu.Lock()
	defer callerSetsMu.Unlock()
	if set, ok := callerSets[kmDigest]; ok {
		return set
	}
	set = compileCallerSet(keyManagersRaw)
	if len(callerSetsOrder) >= maxCompiledCallerSets {
		delete(callerSets, callerSetsOrder[0])
		callerSetsOrder = callerSetsOrder[1:]
	}
	callerSets[kmDigest] = set
	callerSetsOrder = append(callerSetsOrder, kmDigest)
	return set
}

func compileCallerSet(keyManagersRaw interface{}) compiledCallerSet {
	set := compiledCallerSet{}
	list, _ := keyManagersRaw.([]interface{})
	type kmInfo struct{ name, issuer, digest string }
	var infos []kmInfo
	withCaller := map[string]int{} // name -> occurrences, for names whose any copy has a caller block
	occurrences := map[string]int{}
	for _, item := range list {
		kmMap, ok := item.(map[string]interface{})
		if !ok {
			continue
		}
		name := getString(kmMap["name"])
		if name == "" {
			continue
		}
		raw, present := kmMap["caller"]
		// An empty table defines no rules, the same as no table: treat it as absent, so the
		// D18 comparison below doesn't see "no rules" and "{}" as different rules.
		if m, ok := raw.(map[string]interface{}); ok && len(m) == 0 {
			raw = nil
		}
		occurrences[name]++
		if present && raw != nil {
			withCaller[name]++
		}
		entry := callerEntry{}
		if present && raw != nil {
			cfg, err := callerctx.Compile(name, raw)
			if err != nil {
				entry.refused = true
				if ce, ok := err.(*callerctx.ConfigError); ok {
					slog.Error("JWT Auth Policy: refusing key manager with an invalid caller configuration",
						"keyManager", name, "field", ce.Field, "reason", ce.Reason)
				} else {
					slog.Error("JWT Auth Policy: refusing key manager with an invalid caller configuration", "keyManager", name)
				}
			}
			entry.cfg = cfg
		}
		digest := ""
		if present && raw != nil {
			digest = callerctx.Digest(raw)
		}
		infos = append(infos, kmInfo{name: name, issuer: normaliseIssuer(getString(kmMap["issuer"])), digest: digest})
		set[name] = entry
	}
	// Two key managers with one name collapse into one at verification time, so a caller block
	// on either could apply to tokens of the other: refuse the name.
	for name, n := range occurrences {
		if n > 1 && withCaller[name] > 0 {
			e := set[name]
			e.refused = true
			set[name] = e
			slog.Error("JWT Auth Policy: refusing key managers that share a name and carry caller rules",
				"keyManager", name)
		}
	}
	// D18: two key managers that a token could select interchangeably must carry the same rules.
	for i := range infos {
		for j := i + 1; j < len(infos); j++ {
			a, b := infos[i], infos[j]
			if a.digest == b.digest {
				continue
			}
			if a.issuer == b.issuer || a.issuer == "" || b.issuer == "" {
				for _, n := range []string{a.name, b.name} {
					e := set[n]
					e.refused = true
					set[n] = e
				}
				slog.Error("JWT Auth Policy: refusing key managers whose issuers overlap but whose caller rules differ",
					"keyManagers", []string{a.name, b.name})
			}
		}
	}
	for _, info := range infos {
		callerctx.ReportConfig(policyName, info.name, set[info.name].refused)
	}
	return set
}

// policyName labels this policy's signals; it is the name the gateway registers it under.
const policyName = "jwt-auth"

func normaliseIssuer(s string) string {
	if len(s) > 0 && s[len(s)-1] == '/' {
		return s[:len(s)-1]
	}
	return s
}

// deriveCaller runs steps 1–6 for a verified token (stored with the verdict).
func deriveCaller(claims jwt.MapClaims, entry callerEntry, keyManager string) *callerctx.Derived {
	iss, _ := claims["iss"].(string)
	return callerctx.Derive(map[string]interface{}(claims), entry.cfg, iss, keyManager)
}

// attachCaller sets the caller on the auth layer this policy just wrote, after every check has
// passed, running the per-request lookup (step 7). Attach gives the caller the layer's own
// subject and issuer. It never changes the response.
func attachCaller(ctx context.Context, shared *policy.SharedContext, before *policy.AuthContext, action policy.RequestHeaderAction, d *callerctx.Derived, cfg *callerctx.Config) {
	if d == nil || shared == nil || shared.AuthContext == nil || shared.AuthContext == before {
		return
	}
	if _, rejected := action.(policy.ImmediateResponse); rejected {
		return
	}
	node := shared.AuthContext
	if !node.Authenticated {
		return
	}
	callerctx.Attach(node, callerctx.Finish(ctx, d, cfg))
}
