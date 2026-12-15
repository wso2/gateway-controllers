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

package ratelimit

import (
	"testing"
)

// Cost extraction that is enabled but names nothing to read a cost from used to be turned off
// silently, so a deployment that asked to measure cost got neither the measurement nor an
// error. The integration suite carries the scenario for this, tagged @known-issue: it expects
// a client error at deployment.
func TestParseCostExtractionConfigRefusesEnabledWithoutSources(t *testing.T) {
	cases := []map[string]interface{}{
		{"enabled": true},
		{"enabled": true, "default": 1},
		{"enabled": true, "sources": []interface{}{}},
		{"enabled": true, "sources": []interface{}{map[string]interface{}{}}},
		{"enabled": true, "sources": []interface{}{map[string]interface{}{"key": "x-api-cost"}}},
		{"enabled": true, "sources": []interface{}{map[string]interface{}{}, map[string]interface{}{"multiplier": 2}}},
	}

	for _, raw := range cases {
		cfg, err := parseCostExtractionConfig(raw)
		if err == nil {
			t.Fatalf("expected an error for %v, got config %+v", raw, cfg)
		}
		if cfg != nil {
			t.Fatalf("expected no config alongside the error for %v, got %+v", raw, cfg)
		}
	}
}

// A type the extractor does not handle is a deployment error, not a source that yields nothing.
// Without this the same silent non-measurement survives a typo in the type name.
func TestParseCostExtractionConfigRefusesUnknownSourceType(t *testing.T) {
	cases := []map[string]interface{}{
		{"enabled": true, "sources": []interface{}{map[string]interface{}{"type": "request_hdr"}}},
		{"enabled": true, "sources": []interface{}{map[string]interface{}{"type": "request_header"}, map[string]interface{}{"type": "response_body_v2"}}},
	}

	for _, raw := range cases {
		cfg, err := parseCostExtractionConfig(raw)
		if err == nil {
			t.Fatalf("expected an error for %v, got config %+v", raw, cfg)
		}
		if cfg != nil {
			t.Fatalf("expected no config alongside the error for %v, got %+v", raw, cfg)
		}
	}
}

// Disabled cost extraction needs no sources, and that has to keep working: it is the default
// shape of the parameter.
func TestParseCostExtractionConfigAllowsDisabledWithoutSources(t *testing.T) {
	cfg, err := parseCostExtractionConfig(map[string]interface{}{"enabled": false})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg == nil || cfg.Enabled {
		t.Fatalf("expected a disabled config, got %+v", cfg)
	}
}

// One usable source is enough, and an entry that names no type alongside it is skipped, so
// the refusal above is about a list with no usable source at all rather than any stray entry.
func TestParseCostExtractionConfigSkipsUnusableEntriesWhenOneIsUsable(t *testing.T) {
	cfg, err := parseCostExtractionConfig(map[string]interface{}{
		"enabled": true,
		"sources": []interface{}{map[string]interface{}{}, map[string]interface{}{"type": "request_header", "key": "x"}},
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg == nil || !cfg.Enabled || len(cfg.Sources) != 1 {
		t.Fatalf("expected one enabled source, got %+v", cfg)
	}
}

// One source is enough, so the refusal above must not reach a config that has one.
func TestParseCostExtractionConfigAcceptsOneSource(t *testing.T) {
	cfg, err := parseCostExtractionConfig(map[string]interface{}{
		"enabled": true,
		"sources": []interface{}{map[string]interface{}{"type": "request_header", "key": "x"}},
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg == nil || !cfg.Enabled || len(cfg.Sources) != 1 {
		t.Fatalf("expected one enabled source, got %+v", cfg)
	}
}
