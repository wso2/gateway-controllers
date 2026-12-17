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

package platformgateway

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"iter"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/a2aproject/a2a-go/v2/a2a"
	"github.com/a2aproject/a2a-go/v2/a2asrv"
	"github.com/cucumber/godog"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/stretchr/testify/require"

	"github.com/wso2/api-platform/tests/framework/core/catalog/shared"
	testbenchcatalog "github.com/wso2/api-platform/tests/framework/core/catalog/testbench"
	"github.com/wso2/api-platform/tests/framework/core/cleanup"
	"github.com/wso2/api-platform/tests/framework/core/components"
	frameworkruntime "github.com/wso2/api-platform/tests/framework/core/runtime"
	"github.com/wso2/api-platform/tests/framework/core/topology"
	"github.com/wso2/api-platform/tests/framework/core/util/a2ax"
	"github.com/wso2/api-platform/tests/framework/core/util/httpx"
	"github.com/wso2/api-platform/tests/framework/core/util/retry"
	"github.com/wso2/api-platform/tests/framework/core/util/tcontext"
	"github.com/wso2/api-platform/tests/framework/core/util/testpki"
	analyticsservice "github.com/wso2/api-platform/tests/framework/testbench/services/analytics"
	"github.com/wso2/api-platform/tests/framework/testbench/services/capture"
	"github.com/wso2/api-platform/tests/framework/testbench/services/faultinjection"
	stepscommon "github.com/wso2/gateway-controllers/tests/it/common/steps/common"
)

func TestAwaitMappedTestbenchServiceProbesMappedEndpoint(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		require.Equal(t, "/testbench/health", r.URL.Path)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(server.Close)

	port := server.Listener.Addr().(*net.TCPAddr).Port
	definition := &components.Definition{
		Name:  "testbench",
		Alias: "testbench",
		Endpoints: []components.Endpoint{{
			Name: "capture", Port: capture.Port, Scheme: "http",
		}},
	}
	instance, err := components.NewInstance(definition, 0, 1, "127.0.0.1", map[int]int{capture.Port: port})
	require.NoError(t, err)
	instances := components.NewSet()
	require.NoError(t, instances.Add(instance))

	gateway := &Gateway{
		topo:   &frameworkruntime.Topology{Instances: instances},
		funnel: httpx.NewFunnel(httpx.NewClient(httpx.Options{Timeout: time.Second}), 0, 0),
	}
	require.NoError(t, gateway.awaitMappedTestbenchService(context.Background(), "capture"))
}

func TestFaultInjectionServiceResolvesToTheBlockPartition(t *testing.T) {
	// The catalog's definition, so a renamed endpoint or component fails here.
	instance, err := components.NewInstance(testbenchcatalog.Testbench(), 0, 1, "127.0.0.1", map[int]int{faultinjection.Port: 41026})
	require.NoError(t, err)
	instances := components.NewSet()
	require.NoError(t, instances.Add(instance))
	block := &topology.ResolvedBlock{Name: "interceptor-service/sqlite"}
	gateway := &Gateway{topo: &frameworkruntime.Topology{Instances: instances, Block: block}}
	key := block.PartitionKey()
	require.NotEmpty(t, key)

	upstream, err := gateway.serviceUpstreamURL(context.Background(), "fault-injection", "")
	require.NoError(t, err)
	require.Equal(t, fmt.Sprintf("http://testbench:%d/%s", faultinjection.Port, key), upstream)

	scripts, err := gateway.serviceURL(context.Background(), "fault-injection", "/test/scripts/case-1")
	require.NoError(t, err)
	require.Equal(t, "http://127.0.0.1:41026/"+key+"/test/scripts/case-1", scripts)

	unpartitioned := &Gateway{topo: &frameworkruntime.Topology{Instances: instances}}
	_, err = unpartitioned.serviceUpstreamURL(context.Background(), "fault-injection", "")
	require.ErrorContains(t, err, "requires a block partition")
	_, err = unpartitioned.serviceURL(context.Background(), "fault-injection", "/test/scripts/case-1")
	require.ErrorContains(t, err, "requires a block partition")
}

func TestServiceUpstreamURLPreservesServiceBasePath(t *testing.T) {
	definition := &components.Definition{
		Name:  "platform-gateway",
		Alias: "platform-gateway",
		Endpoints: []components.Endpoint{{
			Name: "rest", Port: 9090, Scheme: "http",
		}},
	}
	instance, err := components.NewInstance(definition, 0, 1, "localhost", nil)
	require.NoError(t, err)
	instances := components.NewSet()
	require.NoError(t, instances.Add(instance))

	gateway := &Gateway{topo: &frameworkruntime.Topology{Instances: instances}}
	got, err := gateway.serviceUpstreamURL(context.Background(), "gateway-controller", "/secrets")
	require.NoError(t, err)
	require.Equal(t, "http://platform-gateway:9090/api/management/v1/secrets", got)
}

func TestAdminBasePathForVersion(t *testing.T) {
	for _, tt := range []struct {
		version string
		want    string
	}{
		{version: "1.0.0", want: adminBasePathV11},
		{version: "1.1.0", want: adminBasePathV11},
		{version: "v1.1.0", want: adminBasePathV11},
		{version: "1.2.0", want: adminBasePath},
		{version: "1.2.0-SNAPSHOT", want: adminBasePath},
		{version: "", want: adminBasePath},
	} {
		t.Run(tt.version, func(t *testing.T) {
			require.Equal(t, tt.want, adminBasePathForVersion(tt.version))
		})
	}
}

func TestManagementBasePathForVersion(t *testing.T) {
	for _, tt := range []struct {
		version string
		want    string
	}{
		{version: "1.0.0", want: managementBasePathV11},
		{version: "1.1.0", want: managementBasePathV11},
		{version: "v1.1.0", want: managementBasePathV11},
		{version: "1.2.0", want: ManagementBasePath},
		{version: "1.2.0-SNAPSHOT", want: ManagementBasePath},
		{version: "", want: ManagementBasePath},
	} {
		t.Run(tt.version, func(t *testing.T) {
			require.Equal(t, tt.want, ManagementBasePathForVersion(tt.version))
		})
	}
}

// Releases before 1.2.0 lose a freshly created resource's route when a deletion's snapshot
// rebuild finishes after it, so the framework waits there until the controller has applied the
// deletion, and nowhere else.
func TestAwaitDeletionAppliedPollsTheConfigDumpOnlyForReleasesWithTheRace(t *testing.T) {
	const handle = "compat-api-abc123"
	var mu sync.Mutex
	requests := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		requests++
		n := requests
		mu.Unlock()
		require.Equal(t, "/api/admin/v0.9/config_dump", r.URL.Path)
		require.Equal(t, "Basic token", r.Header.Get("Authorization"))
		if n < 3 {
			_, _ = io.WriteString(w, `{"apis":[{"configuration":{"metadata":{"name":"`+handle+`"}}}]}`)
			return
		}
		_, _ = io.WriteString(w, `{"apis":[{"configuration":{"metadata":{"name":"`+handle+`-other"}}}]}`)
	}))
	defer server.Close()
	client := httpx.NewClient(httpx.Options{})

	require.NoError(t, AwaitDeletionApplied(t.Context(), client, server.URL, "1.1.0", "Basic token", handle))
	require.Equal(t, 3, requests, "polls until the handle is gone, ignoring a longer handle that contains it")

	for _, version := range []string{"1.2.0", "2026.09.24", ""} {
		require.NoError(t, AwaitDeletionApplied(t.Context(), client, server.URL, version, "Basic token", handle))
	}
	require.Equal(t, 3, requests, "releases without the race are not polled")

	require.Error(t, AwaitDeletionApplied(t.Context(), nil, server.URL, "1.1.0", "", handle))
	require.Error(t, AwaitDeletionApplied(t.Context(), client, "", "1.1.0", "", handle))
	require.Error(t, AwaitDeletionApplied(t.Context(), client, server.URL, "1.1.0", "", " "))
}

func TestAwaitDeletionAppliedFailsWhenTheDumpKeepsTheHandle(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"apis":[{"configuration":{"metadata":{"name":"stuck"}}}]}`)
	}))
	defer server.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 300*time.Millisecond)
	defer cancel()

	err := AwaitDeletionApplied(ctx, httpx.NewClient(httpx.Options{}), server.URL, "1.1.0", "", "stuck")
	require.Error(t, err)
}

func TestConfigDumpContainsPolicy(t *testing.T) {
	const routePath = "/orders/v1/test"

	tests := []struct {
		name       string
		version    string
		body       string
		policyName string
		want       bool
	}{
		{
			name:    "gateway 1.0 links a policy chain directly to its route key",
			version: "1.0.0",
			body: `{
				"policy_chains":{"policy_chains":[
					{"route_key":"GET|/orders/v1/test|localhost","policies":[{"name":"set-headers"}]}
				]}
			}`,
			policyName: "set-headers",
			want:       true,
		},
		{
			name:    "gateway 1.2 links a policy chain directly to its route key",
			version: "1.2.0",
			body: `{
				"route_metadata":{"routes":[{"route_key":"GET|/orders/v1/test|localhost"}]},
				"policy_chains":{"policy_chains":[
					{"route_key":"GET|/orders/v1/test|localhost","policies":[{"name":"set-headers"}]}
				]}
			}`,
			policyName: "set-headers",
			want:       true,
		},
		{
			name:    "gateway 1.1 links a policy chain directly to its route key",
			version: "1.1.0",
			body: `{
				"policy_chains":{"policy_chains":[
					{"route_key":"GET|/orders/v1/test|localhost","policies":[{"name":"set-headers"}]}
				]}
			}`,
			policyName: "set-headers",
			want:       true,
		},
		{
			name:    "gateway 1.2 does not match a policy on another route",
			version: "v1.2.0",
			body: `{
				"policy_chains":{"policy_chains":[
					{"route_key":"GET|/orders/v1/other|localhost","policies":[{"name":"set-headers"}]}
				]}
			}`,
			policyName: "set-headers",
			want:       false,
		},
		{
			name:    "gateway 1.2 finds a policy on another method for the same path",
			version: "1.2.0",
			body: `{
				"policy_chains":{"policy_chains":[
					{"route_key":"GET|/orders/v1/test|localhost","policies":[{"name":"set-headers"}]},
					{"route_key":"POST|/orders/v1/test|localhost","policies":[{"name":"prompt-compressor"}]}
				]}
			}`,
			policyName: "prompt-compressor",
			want:       true,
		},
		{
			name:    "current gateway follows chain key from route metadata",
			version: "1.3.0",
			body: `{
				"route_metadata":{"routes":[{"route_key":"GET|/orders/v1/test|localhost","chain_key":"chain-123"}]},
				"policy_chains":{"policy_chains":[
					{"chain_key":"chain-123","policies":[{"name":"prompt-compressor"}]}
				]}
			}`,
			policyName: "prompt-compressor",
			want:       true,
		},
		{
			name:    "current gateway finds a policy on another method for the same path",
			version: "1.3.0",
			body: `{
				"route_metadata":{"routes":[
					{"route_key":"GET|/orders/v1/test|localhost","chain_key":"chain-get"},
					{"route_key":"POST|/orders/v1/test|localhost","chain_key":"chain-post"}
				]},
				"policy_chains":{"policy_chains":[
					{"chain_key":"chain-get","policies":[{"name":"set-headers"}]},
					{"chain_key":"chain-post","policies":[{"name":"prompt-compressor"}]}
				]}
			}`,
			policyName: "prompt-compressor",
			want:       true,
		},
		{
			name:    "gateway source snapshot follows chain key from route metadata",
			version: "1.2.0-SNAPSHOT",
			body: `{
				"route_metadata":{"routes":[{"route_key":"GET|/orders/v1/test|localhost","chain_key":"chain-123"}]},
				"policy_chains":{"policy_chains":[
					{"chain_key":"chain-123","policies":[{"name":"set-headers"}]}
				]}
			}`,
			policyName: "set-headers",
			want:       true,
		},
		{
			name:    "current gateway rejects an absent policy",
			version: "1.3.0",
			body: `{
				"route_metadata":{"routes":[{"route_key":"GET|/orders/v1/test|localhost","chain_key":"chain-123"}]},
				"policy_chains":{"policy_chains":[
					{"chain_key":"chain-123","policies":[{"name":"set-headers"}]}
				]}
			}`,
			policyName: "prompt-compressor",
			want:       false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var dump configDump
			require.NoError(t, json.Unmarshal([]byte(tt.body), &dump))
			require.Equal(t, tt.want,
				dump.containsPolicy(configDumpSchemaFor(tt.version), routePath, policyNamed(tt.policyName)))
		})
	}
}

func TestConfigDumpContainsPolicyWithParameter(t *testing.T) {
	const routePath = "/orders/v1/test"
	const current = `{
		"route_metadata":{"routes":[{"route_key":"GET|/orders/v1/test|localhost","chain_key":"chain-123"}]},
		"policy_chains":{"policy_chains":[
			{"chain_key":"chain-123","policies":[
				{"name":"set-headers","parameters":{"request":{"mode":"allow"}}},
				{"name":"analytics-header-filter","parameters":{"request":{"mode":"allow","headers":["x-first"]}}}
			]}
		]}
	}`
	const legacy = `{
		"policy_chains":{"policy_chains":[
			{"route_key":"GET|/orders/v1/test|localhost","policies":[
				{"name":"analytics-header-filter","parameters":{"request":{"mode":"deny","headers":["x-first"]}}}
			]}
		]}
	}`
	tests := []struct {
		name      string
		version   string
		body      string
		policy    string
		paramPath string
		want      string
		expected  bool
	}{
		{name: "current gateway matches a scalar parameter", version: "1.3.0", body: current,
			policy: "analytics-header-filter", paramPath: "request.mode", want: "allow", expected: true},
		{name: "current gateway matches an array element", version: "1.3.0", body: current,
			policy: "analytics-header-filter", paramPath: "request.headers.0", want: "x-first", expected: true},
		{name: "current gateway rejects a stale parameter value", version: "1.3.0", body: current,
			policy: "analytics-header-filter", paramPath: "request.headers.0", want: "x-second"},
		{name: "parameter on another policy does not match", version: "1.3.0", body: current,
			policy: "prompt-compressor", paramPath: "request.mode", want: "allow"},
		{name: "empty parameter path matches by name", version: "1.3.0", body: current,
			policy: "analytics-header-filter", expected: true},
		{name: "gateway 1.2 matches a parameter on the route-keyed chain", version: "1.2.0", body: legacy,
			policy: "analytics-header-filter", paramPath: "request.mode", want: "deny", expected: true},
		{name: "gateway 1.1 rejects a different parameter value", version: "1.1.0", body: legacy,
			policy: "analytics-header-filter", paramPath: "request.mode", want: "allow"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var dump configDump
			require.NoError(t, json.Unmarshal([]byte(tt.body), &dump))
			match := policyNamedWithParameter(tt.policy, tt.paramPath, tt.want)
			require.Equal(t, tt.expected, dump.containsPolicy(configDumpSchemaFor(tt.version), routePath, match))
		})
	}
}

func TestPolicyParameterValue(t *testing.T) {
	var parameters map[string]any
	require.NoError(t, json.Unmarshal([]byte(`{
		"request":{"mode":"deny","headers":["x-first","x-second"],"empty":null},
		"limits":[{"requests":3,"enabled":true}]
	}`), &parameters))
	tests := []struct {
		name  string
		path  string
		want  string
		found bool
	}{
		{name: "nested string", path: "request.mode", want: "deny", found: true},
		{name: "array element", path: "request.headers.1", want: "x-second", found: true},
		{name: "number inside an array object", path: "limits.0.requests", want: "3", found: true},
		{name: "boolean", path: "limits.0.enabled", want: "true", found: true},
		{name: "missing key", path: "response.mode"},
		{name: "index out of range", path: "request.headers.2"},
		{name: "negative index", path: "request.headers.-1"},
		{name: "non-numeric index", path: "request.headers.first"},
		{name: "path ends at an object", path: "request"},
		{name: "path ends at an array", path: "request.headers"},
		{name: "null value", path: "request.empty"},
		{name: "path descends through a scalar", path: "request.mode.value"},
		{name: "empty segment", path: "request..mode"},
		{name: "empty path", path: ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, found := policyParameterValue(parameters, tt.path)
			require.Equal(t, tt.found, found)
			require.Equal(t, tt.want, got)
		})
	}
	_, found := policyParameterValue(nil, "request.mode")
	require.False(t, found)
}

func TestCheckAllHealthUntilUnhealthyConvergesOnFailure(t *testing.T) {
	var routerUnhealthy atomic.Bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/ready") {
			if routerUnhealthy.Load() {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"healthy"}`))
	}))
	t.Cleanup(server.Close)

	port := server.Listener.Addr().(*net.TCPAddr).Port
	definition := &components.Definition{
		Name: "platform-gateway", Alias: "platform-gateway",
		Endpoints: []components.Endpoint{
			{Name: "admin", Port: port, Scheme: "http"},
			{Name: "envoy-admin", Port: port, Scheme: "http"},
			{Name: "policy-admin", Port: port, Scheme: "http"},
		},
	}
	instance, err := components.NewInstance(definition, 0, 1, "localhost", map[int]int{port: port})
	require.NoError(t, err)
	instances := components.NewSet()
	require.NoError(t, instances.Add(instance))

	steps := &Steps{
		topo:   &frameworkruntime.Topology{Instances: instances},
		funnel: httpx.NewFunnel(httpx.NewClient(httpx.Options{Timeout: 5 * time.Second}), 0, 0),
	}
	ctx := tcontext.WithLocal(context.Background(), tcontext.NewLocal("health-until-runner"))

	go func() {
		time.Sleep(200 * time.Millisecond)
		routerUnhealthy.Store(true)
	}()

	require.NoError(t, steps.checkAllHealthUntilUnhealthy(ctx, "router"))

	stored, ok := tcontext.Get(ctx, healthResultsKey)
	require.True(t, ok)
	results, ok := stored.(map[string]healthResult)
	require.True(t, ok)
	require.False(t, results["router"].healthy)
}

func TestHealthyStatus(t *testing.T) {
	tests := []struct {
		name string
		body string
		want bool
	}{
		{name: "health JSON", body: `{"status":"healthy"}`, want: true},
		{name: "health JSON case and whitespace", body: `{"status":" HEALTHY "}`, want: true},
		{name: "plain health response", body: "healthy", want: true},
		{name: "unhealthy JSON", body: `{"status":"unhealthy"}`},
		{name: "unrelated JSON", body: `{"message":"healthy eventually"}`},
		{name: "invalid JSON containing marker", body: "not healthy yet"},
		{name: "empty response", body: ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, healthyStatus([]byte(tt.body)))
		})
	}
}

func TestGatewayMetadataAndParsingHelpers(t *testing.T) {
	definition := "apiVersion: v1\nkind: RestApi\nmetadata: {name: api-name}\n"
	require.Equal(t, "api-name", apiNameFrom(definition))
	require.Equal(t, "RestApi", kindFromDefinition(definition))
	require.Equal(t, "api-name", handleFromDefinition(definition))
	require.Empty(t, apiNameFrom("metadata: [invalid"))
	seconds, err := parseSeconds(" 1.25 ")
	require.NoError(t, err)
	require.Equal(t, 1.25, seconds)
	for _, value := range []string{"", "-1", "NaN", "+Inf"} {
		_, err = parseSeconds(value)
		require.Error(t, err)
	}
}

func TestGatewaySpecVersionForVersion(t *testing.T) {
	require.Equal(t, gatewaySpecVersionV11, gatewaySpecVersionForVersion("1.0.0"))
	require.Equal(t, gatewaySpecVersionV11, gatewaySpecVersionForVersion("1.1.0"))
	require.Equal(t, gatewaySpecVersionV11, gatewaySpecVersionForVersion("v1.1.0"))
	require.Equal(t, gatewaySpecVersion, gatewaySpecVersionForVersion("1.2.0"))
	require.Equal(t, gatewaySpecVersion, gatewaySpecVersionForVersion("1.2.0-SNAPSHOT"))
	require.Equal(t, gatewaySpecVersion, gatewaySpecVersionForVersion(""))
}

func TestLegacyRestAPIUpstreamDefinitionMovesBasePathIntoURLs(t *testing.T) {
	definition := `apiVersion: gateway.api-platform.wso2.com/v1alpha1
kind: RestApi
metadata:
  name: sandbox-api
spec:
  upstreamDefinitions:
    - name: sandbox-upstream
      basePath: /sandbox
      upstreams:
        - url: http://testbench:3000
        - url: http://testbench:3001/first
`

	got, err := legacyRestAPIUpstreamDefinition(definition)
	require.NoError(t, err)
	require.NotContains(t, got, "basePath:")
	require.Contains(t, got, "url: http://testbench:3000/sandbox")
	require.Contains(t, got, "url: http://testbench:3001/sandbox/first")
}

func TestUsesLegacyUpstreamPath(t *testing.T) {
	for _, tt := range []struct {
		version string
		want    bool
	}{
		{version: "1.0.0", want: true},
		{version: "v1.1.0", want: true},
		{version: "1.1.1", want: false},
		{version: "1.2.0", want: false},
		{version: "", want: false},
	} {
		t.Run(tt.version, func(t *testing.T) {
			require.Equal(t, tt.want, usesLegacyUpstreamPath(tt.version))
		})
	}
}

func TestLegacyLLMProviderPolicyDefinition(t *testing.T) {
	const modernDefinition = `apiVersion: gateway.api-platform.wso2.com/v1alpha1
kind: LlmProvider
metadata:
  name: provider
spec:
  operationPolicies:
    - name: set-headers
      version: v1
      paths:
        - path: /chat/completions
          methods: [POST]
          params:
            request:
              headers:
                - name: x-custom-header
                  value: test-value
`

	definition, err := legacyLLMPolicyDefinition(modernDefinition)
	require.NoError(t, err)
	require.Contains(t, definition, "policies:")
	require.NotContains(t, definition, "operationPolicies:")
	require.Contains(t, definition, "x-custom-header")

	_, err = legacyLLMPolicyDefinition(strings.Replace(modernDefinition,
		"version: v1", "version: v1\n      executionCondition: request.headers['x-test'] == 'enabled'", 1))
	require.ErrorContains(t, err, "does not support spec.operationPolicies[].executionCondition")

	_, err = legacyLLMPolicyDefinition(strings.Replace(modernDefinition,
		"spec:\n", "spec:\n  policies: []\n", 1))
	require.ErrorContains(t, err, "cannot set both spec.operationPolicies and spec.policies")
}

func TestLegacySemanticCacheDefinitionRemovesUnsupportedParameter(t *testing.T) {
	definition := `apiVersion: gateway.api-platform.wso2.com/v1alpha1
kind: RestApi
metadata:
  name: cache
spec:
  operations:
    - method: POST
      path: /chat
      policies:
        - name: semantic-cache
          version: v1
          params:
            similarityThreshold: 0.9
            cacheUnauthenticated: true
            jsonPath: $.messages[0].content
        - name: set-headers
          version: v1
          params:
            header: value
`

	got, err := legacySemanticCacheDefinition(definition)
	require.NoError(t, err)
	require.NotContains(t, got, "cacheUnauthenticated")
	require.Contains(t, got, "similarityThreshold: 0.9")
	require.Contains(t, got, "jsonPath: $.messages[0].content")
	require.Contains(t, got, "name: set-headers")
}

func TestLegacySemanticCacheDefinitionPreservesDefinitionWithoutUnsupportedParameter(t *testing.T) {
	definition := `apiVersion: gateway.api-platform.wso2.com/v1alpha1
kind: RestApi
metadata:
  name: cache
spec:
  operations:
    - method: POST
      path: /chat
      policies:
        - name: semantic-cache
          version: v1
          params:
            similarityThreshold: 0.9
`

	got, err := legacySemanticCacheDefinition(definition)
	require.NoError(t, err)
	require.Equal(t, definition, got)
}

func TestLLMPolicyContractForVersion(t *testing.T) {
	for _, tt := range []struct {
		version string
		want    string
	}{
		{version: "1.0.0", want: "spec.policies"},
		{version: "v1.1.0", want: "spec.policies"},
		{version: "1.1.1", want: "spec.operationPolicies"},
		{version: "1.2.0", want: "spec.operationPolicies"},
		{version: "invalid", want: "spec.operationPolicies"},
	} {
		t.Run(tt.version, func(t *testing.T) {
			require.Equal(t, tt.want, llmPolicyFieldForVersion(tt.version))
		})
	}
}

func TestLegacyLLMPolicyDefinitionSupportsProviderAndProxy(t *testing.T) {
	for _, kind := range []struct {
		name string
		want bool
	}{
		{name: "LLM provider", want: true},
		{name: "LLM proxy", want: true},
		{name: "REST API", want: false},
	} {
		t.Run(kind.name, func(t *testing.T) {
			require.Equal(t, kind.want, usesLegacyLLMResource(kind.name, "1.1.0"))
			require.False(t, usesLegacyLLMResource(kind.name, "1.2.0"))
		})
	}
}

func TestGatewayMCPUpstreamPathForVersion(t *testing.T) {
	require.Empty(t, gatewayMCPUpstreamPathForVersion("1.0.0"))
	require.Empty(t, gatewayMCPUpstreamPathForVersion("1.1.0"))
	require.Empty(t, gatewayMCPUpstreamPathForVersion("v1.1.0"))
	require.Equal(t, "/mcp", gatewayMCPUpstreamPathForVersion("1.1.1"))
	require.Equal(t, "/mcp", gatewayMCPUpstreamPathForVersion("1.2.0"))
	require.Equal(t, "/mcp", gatewayMCPUpstreamPathForVersion("1.2.0-SNAPSHOT"))
	require.Equal(t, "/mcp", gatewayMCPUpstreamPathForVersion("1.1.-1"))
	require.Equal(t, "/mcp", gatewayMCPUpstreamPathForVersion("invalid"))
	require.Equal(t, "/mcp", gatewayMCPUpstreamPathForVersion(""))
	require.Equal(t, "/mcp", gatewayMCPUpstreamPathForVersion("2026.09.24"))
}

func TestUsesResourceStatus(t *testing.T) {
	require.False(t, usesResourceStatus("0.9.0"))
	require.False(t, usesResourceStatus("1.0.0"))
	require.False(t, usesResourceStatus("v1.0.3"))
	require.False(t, usesResourceStatus("1.0.0-SNAPSHOT"))
	require.True(t, usesResourceStatus("1.1.0"))
	require.True(t, usesResourceStatus("v1.1.0"))
	require.True(t, usesResourceStatus("1.2.0"))
	require.True(t, usesResourceStatus("1.2.0-SNAPSHOT"))
	require.True(t, usesResourceStatus("2.0.0"))
	require.True(t, usesResourceStatus("2026.09.24"))
	require.True(t, usesResourceStatus("1.0"))
	require.True(t, usesResourceStatus("1.0.-1"))
	require.True(t, usesResourceStatus("invalid"))
	require.True(t, usesResourceStatus(""))
}

func TestGatewayContractsForCalendarVersion(t *testing.T) {
	require.False(t, usesLegacyGatewayContract("2026.09.24"))
	require.Equal(t, ManagementBasePath, ManagementBasePathForVersion("2026.09.24"))
	require.Equal(t, gatewaySpecVersion, gatewaySpecVersionForVersion("2026.09.24"))
	require.Equal(t, "spec.operationPolicies", llmPolicyFieldForVersion("2026.09.24"))
}

func TestGatewaySpecVersionExpandsFromScenarioContext(t *testing.T) {
	ctx := tcontext.WithLocal(
		tcontext.WithShared(context.Background(), tcontext.NewShared("block")),
		tcontext.NewLocal("runner"),
	)
	require.NoError(t, tcontext.Set(ctx, keyGatewaySpecVersion, gatewaySpecVersionForVersion("1.1.0")))
	actual, err := stepscommon.Expand(ctx, "${CTX:gatewaySpecVersion}")
	require.NoError(t, err)
	require.Equal(t, gatewaySpecVersionV11, actual)
}

func TestGatewayMCPUpstreamPathExpandsFromScenarioContext(t *testing.T) {
	ctx := tcontext.WithLocal(
		tcontext.WithShared(context.Background(), tcontext.NewShared("block")),
		tcontext.NewLocal("runner"),
	)
	require.NoError(t, tcontext.Set(ctx, keyGatewayMCPUpstreamPath, gatewayMCPUpstreamPathForVersion("1.1.0")))
	actual, err := stepscommon.Expand(ctx, "http://testbench:3009${CTX:gatewayMCPUpstreamPath}")
	require.NoError(t, err)
	require.Equal(t, "http://testbench:3009", actual)
}

func TestGatewayHTTPAndMCPParsing(t *testing.T) {
	status, err := parseHTTPStatusLine("HTTP/1.1 408 Request Timeout\r\n")
	require.NoError(t, err)
	require.Equal(t, 408, status)
	_, err = parseHTTPStatusLine("HTTP/1.1 nope")
	require.Error(t, err)
	payload := []byte(`{"jsonrpc":"2.0","id":2}`)
	require.Equal(t, payload, mcpJSONPayload([]byte("event: message\ndata: "+string(payload)+"\n\n")))
	require.Equal(t, []byte("event: message\ndata: not-json\n"), mcpJSONPayload([]byte("event: message\ndata: not-json\n")))
}

func TestGatewayLazyAndAnalyticsHelpers(t *testing.T) {
	body := []byte(`{"lazy_resources":{"resources_by_type":{"LlmProviderTemplate":[{"id":"template-b","resource":{"spec":{"displayName":"Updated"}}}],"ProviderTemplateMapping":[{"id":"provider-b","resource":{"template_handle":"custom"}}]}}}`)
	require.True(t, lazyDisplayNameMatches(body, "template-b", "Updated"))
	require.True(t, providerTemplateMappingMatches(body, "provider-b", "custom"))
	require.True(t, lazyResourceAbsent(body, "missing", "ProviderTemplateMapping"))
	require.Equal(t, "application/json", func() string {
		value, _ := analyticsHeaderValue(map[string][]string{"Content-Type": {"application/json"}}, "content-type")
		return value
	}())
	require.True(t, analyticsEventMatchesPath("/test", "/analytics/v1.0/test"))
}

// An event matches its request path with or without a query string on either side, since gateway
// versions differ in whether the recorded URI keeps it.
func TestAnalyticsEventMatchesPathIgnoresQueryStrings(t *testing.T) {
	const path = "/ctx/openai/deployments/d1/chat/completions"
	require.True(t, analyticsEventMatchesPath(path, path))
	require.True(t, analyticsEventMatchesPath(path+"?api-version=2024-10-21", path+"?api-version=2024-10-21"))
	require.True(t, analyticsEventMatchesPath(path, path+"?api-version=2024-10-21"))
	require.True(t, analyticsEventMatchesPath(path+"?api-version=2024-10-21", path))
	require.True(t, analyticsEventMatchesPath("/openai/deployments/d1/chat/completions?x=1", path))

	require.False(t, analyticsEventMatchesPath(path, "/ctx/openai/deployments/d2/chat/completions?api-version=1"))
	require.False(t, analyticsEventMatchesPath("?x=1", path))
	require.False(t, analyticsEventMatchesPath(path, "?x=1"))
	require.False(t, analyticsEventMatchesPath("/completions", "/ctx/chat-completions"))
}

// A line counts only when it contains every fragment, so a message logged for many keys is counted
// for one key alone.
func TestLinesContainingAll(t *testing.T) {
	logs := strings.Join([]string{
		`time=1 level=WARN msg="deployment not found in modelMappings" deployment=stray-deployment`,
		`time=2 level=WARN msg="deployment not found in modelMappings" deployment=other-deployment`,
		`time=3 level=INFO msg="request served" deployment=stray-deployment`,
		`time=4 level=WARN msg="deployment not found in modelMappings" deployment=stray-deployment`,
		``,
	}, "\n")
	require.Len(t, linesContainingAll(logs, []string{"not found in modelMappings", "deployment=stray-deployment"}), 2)
	require.Len(t, linesContainingAll(logs, []string{"not found in modelMappings"}), 3)
	require.Len(t, linesContainingAll(logs, []string{"deployment=other-deployment"}), 1)
	require.Empty(t, linesContainingAll(logs, []string{"not found in modelMappings", "deployment=missing"}))
	require.Empty(t, linesContainingAll(logs, nil))
	require.Empty(t, linesContainingAll("", []string{"anything"}))
}

// A zero count is rejected before any log is read: an unreadable log matches no fragment, so a zero
// count would pass without checking anything.
func TestServiceLogLinesCountRejectsZero(t *testing.T) {
	g := &Gateway{}
	table := analyticsTable(t, []string{"not found in modelMappings"})
	for _, want := range []int{0, -1} {
		err := g.serviceLogLinesCount(context.Background(), "gateway-runtime", want, table)
		require.ErrorContains(t, err, "must be at least 1")
	}
}

// The absence check passes only for a log that was read: a note written in place of an unread log
// would otherwise pass for any text.
func TestCheckLogsNotContain(t *testing.T) {
	readable := "───── gateway-runtime ─────\nlevel=INFO msg=\"request served\"\n"
	require.NoError(t, checkLogsNotContain(readable, "gateway-runtime", "secret-value"))
	require.ErrorContains(t, checkLogsNotContain(readable+"secret-value\n", "gateway-runtime", "secret-value"),
		"unexpectedly contain")

	for _, note := range []string{
		"(no stack to read logs from)",
		"───── gateway-runtime ─────\n(could not locate service: no such service)\n",
		"───── gateway-runtime ─────\n(could not read logs: connection refused)\n",
		"───── gateway-runtime ─────\n(log read failed: runtime: output exceeds the 67108864-byte limit)\n",
	} {
		require.ErrorContains(t, checkLogsNotContain(note, "gateway-runtime", "secret-value"), "cannot check")
	}
}

func TestLogFragmentsFromTable(t *testing.T) {
	local := tcontext.NewLocal("runner")
	local.Set("deployment", "stray-deployment-run1")
	ctx := tcontext.WithLocal(context.Background(), local)

	fragments, err := logFragments(ctx, analyticsTable(t, []string{"not found in modelMappings"}, []string{"deployment=${CTX:deployment}"}))
	require.NoError(t, err)
	require.Equal(t, []string{"not found in modelMappings", "deployment=stray-deployment-run1"}, fragments)

	_, err = logFragments(ctx, nil)
	require.Error(t, err)
	_, err = logFragments(ctx, &godog.Table{})
	require.Error(t, err)
	_, err = logFragments(ctx, analyticsTable(t, []string{"  "}))
	require.Error(t, err)
	_, err = logFragments(ctx, analyticsTable(t, []string{"a", "b"}))
	require.Error(t, err)
}

func TestAnalyticsHeaderValuesMatch(t *testing.T) {
	headers := map[string][]string{
		"X-Multi-Response":  {"first", "second"},
		"X-Joined-Response": {"first, second"},
		"X-Empty":           {},
		"Content-Type":      {"application/json"},
	}
	tests := []struct {
		name    string
		header  string
		want    string
		joined  bool
		wantErr string
	}{
		{name: "exact values", header: "X-Multi-Response", want: "first,second"},
		{name: "case-insensitive name and trimmed values", header: "x-multi-response", want: " first , second "},
		{name: "single value", header: "content-type", want: "application/json"},
		{name: "wrong order", header: "X-Multi-Response", want: "second,first", wantErr: "has values"},
		{name: "missing value", header: "X-Multi-Response", want: "first", wantErr: "has values"},
		{name: "extra value", header: "X-Multi-Response", want: "first,second,third", wantErr: "has values"},
		{name: "joined value is not split", header: "X-Multi-Response", want: "first, second, extra", wantErr: "has values"},
		{name: "separate values rejected as joined", header: "X-Joined-Response", want: "first,second", wantErr: "has values"},
		{name: "empty recorded values", header: "X-Empty", want: "first", wantErr: "has values"},
		{name: "absent header", header: "X-Absent", want: "first", wantErr: "is absent"},
		{name: "no expected values", header: "X-Multi-Response", want: " , ", wantErr: "no expected values"},
		{name: "empty expectation", header: "X-Multi-Response", want: "", wantErr: "no expected values"},
		{name: "joined: exact values", header: "X-Joined-Response", want: "first,second", joined: true},
		{name: "joined: trimmed values", header: "x-joined-response", want: " first , second ", joined: true},
		{name: "joined: single value", header: "content-type", want: "application/json", joined: true},
		{name: "joined: separate values rejected", header: "X-Multi-Response", want: "first,second", joined: true, wantErr: "has values"},
		{name: "joined: wrong order", header: "X-Joined-Response", want: "second,first", joined: true, wantErr: "has values"},
		{name: "joined: missing value", header: "X-Joined-Response", want: "first", joined: true, wantErr: "has values"},
		{name: "joined: extra value", header: "X-Joined-Response", want: "first,second,third", joined: true, wantErr: "has values"},
		{name: "joined: absent header", header: "X-Absent", want: "first", joined: true, wantErr: "is absent"},
		{name: "joined: no expected values", header: "X-Joined-Response", want: " , ", joined: true, wantErr: "no expected values"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := analyticsHeaderValuesMatch(headers, tt.header, tt.want, tt.joined)
			if tt.wantErr == "" {
				require.NoError(t, err)
				return
			}
			require.ErrorContains(t, err, tt.wantErr)
		})
	}
	require.ErrorContains(t, analyticsHeaderValuesMatch(nil, "X-Multi-Response", "first", false), "is absent")
	require.ErrorContains(t, analyticsHeaderValuesMatch(nil, "X-Multi-Response", "first", true), "is absent")
}

func TestAnalyticsJoinsRepeatedHeaderValues(t *testing.T) {
	for _, version := range []string{"1.0.0", "1.1.0", "v1.1.0", "1.2.0", "1.2.0-SNAPSHOT", " 1.2.0 "} {
		require.False(t, analyticsJoinsRepeatedHeaderValues(version), version)
	}
	for _, version := range []string{"1.2.1", "1.3.0", "2.0.0", "2026.09.24", "latest", "", "invalid", "1.2", "1.-2.0"} {
		require.True(t, analyticsJoinsRepeatedHeaderValues(version), version)
	}
}

func analyticsTable(t *testing.T, rows ...[]string) *godog.Table {
	t.Helper()
	type cell struct {
		Value string `json:"value"`
	}
	type row struct {
		Cells []cell `json:"cells"`
	}
	payload := struct {
		Rows []row `json:"rows"`
	}{}
	for _, values := range rows {
		r := row{}
		for _, v := range values {
			r.Cells = append(r.Cells, cell{Value: v})
		}
		payload.Rows = append(payload.Rows, r)
	}
	raw, err := json.Marshal(payload)
	require.NoError(t, err)
	table := &godog.Table{}
	require.NoError(t, json.Unmarshal(raw, table))
	return table
}

func TestPerRequestAnalyticsHeaders(t *testing.T) {
	local := tcontext.NewLocal("runner")
	local.Set("uid", "run")
	ctx := tcontext.WithLocal(context.Background(), local)

	got, err := perRequestAnalyticsHeaders(ctx, analyticsTable(t,
		[]string{"request", "x-tenant-data", "contain", "${CTX:uid}-data"},
		[]string{"response", "x-denied-response", "not contain", ""}))
	require.NoError(t, err)
	require.Equal(t, []perRequestAnalyticsHeader{
		{plane: "request", header: "x-tenant-data", present: true, prefix: "run-data"},
		{plane: "response", header: "x-denied-response"},
	}, got)

	tests := []struct {
		name  string
		table *godog.Table
		want  string
	}{
		{name: "nil table", want: "table is required"},
		{name: "empty table", table: &godog.Table{}, want: "table is required"},
		{name: "wrong cell count", table: analyticsTable(t, []string{"request", "x-a", "contain"}), want: "must contain"},
		{name: "bad plane", table: analyticsTable(t, []string{"body", "x-a", "contain", "p"}), want: "plane must be"},
		{name: "empty header", table: analyticsTable(t, []string{"request", " ", "contain", "p"}), want: "header name is empty"},
		{name: "bad presence", table: analyticsTable(t, []string{"request", "x-a", "have", "p"}), want: "presence must be"},
		{name: "contain without prefix", table: analyticsTable(t, []string{"request", "x-a", "contain", ""}), want: "needs a value prefix"},
		{name: "absent with prefix", table: analyticsTable(t, []string{"request", "x-a", "not contain", "p"}), want: "takes no value prefix"},
		{name: "missing context", table: analyticsTable(t, []string{"request", "x-a", "contain", "${CTX:missing}"}), want: "missing"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := perRequestAnalyticsHeaders(ctx, tt.table)
			require.ErrorContains(t, err, tt.want)
		})
	}
}

func perRequestEvent(uri string, index int, secret bool) analyticsEvent {
	event := analyticsEvent{}
	event.Request.URI = uri
	event.Request.Headers = map[string][]string{
		"X-Correlation-Id": {fmt.Sprintf("run-%d", index)},
		"X-Tenant-Data":    {fmt.Sprintf("data-%d", index)},
	}
	if secret {
		event.Request.Headers["X-Secret-Token"] = []string{"leaked"}
	}
	event.Response.Headers = map[string][]string{"X-Correlation-Response": {fmt.Sprintf("run-%d", index)}}
	return event
}

func TestVerifyPerRequestAnalyticsEvents(t *testing.T) {
	expectations := []perRequestAnalyticsHeader{
		{plane: "request", header: "x-tenant-data", present: true, prefix: "data"},
		{plane: "request", header: "x-secret-token"},
		{plane: "response", header: "x-correlation-response", present: true, prefix: "run"},
	}
	valid := func() []analyticsEvent {
		return []analyticsEvent{perRequestEvent("/p", 2, false), perRequestEvent("/p", 1, false)}
	}
	require.NoError(t, verifyPerRequestAnalyticsEvents(valid(), 2, "X-Correlation-Id", "run", expectations))

	leaked := valid()
	leaked[0].Request.Headers["X-Tenant-Data"] = []string{"data-1"}
	missing := valid()
	delete(missing[1].Response.Headers, "X-Correlation-Response")
	noKey := valid()
	delete(noKey[0].Request.Headers, "X-Correlation-Id")
	tests := []struct {
		name   string
		events []analyticsEvent
		n      int
		want   string
	}{
		{name: "too few events", events: valid()[:1], n: 2, want: "expected 2 analytics events, got 1"},
		{name: "too many events", events: valid(), n: 1, want: "expected 1 analytics events, got 2"},
		{name: "zero count", events: nil, n: 0, want: "must be positive"},
		{name: "duplicate request", events: []analyticsEvent{perRequestEvent("/p", 1, false), perRequestEvent("/p", 1, false)}, n: 2, want: "more than one"},
		{name: "out of range key", events: []analyticsEvent{perRequestEvent("/p", 3, false), perRequestEvent("/p", 1, false)}, n: 2, want: "unexpected value"},
		{name: "missing key", events: noKey, n: 2, want: "has no request header"},
		{name: "cross-request value", events: leaked, n: 2, want: `value "data-1", want "data-2"`},
		{name: "denied header present", events: []analyticsEvent{perRequestEvent("/p", 1, true)}, n: 1, want: "contains denied request header"},
		{name: "expected header absent", events: missing, n: 2, want: "does not contain response header"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := verifyPerRequestAnalyticsEvents(tt.events, tt.n, "X-Correlation-Id", "run", expectations)
			require.ErrorContains(t, err, tt.want)
		})
	}

	badPrefix := []analyticsEvent{perRequestEvent("/p", 1, false)}
	require.ErrorContains(t, verifyPerRequestAnalyticsEvents(badPrefix, 1, "X-Correlation-Id", "other", expectations),
		"unexpected value")
}

func TestAnalyticsEventsForPath(t *testing.T) {
	events := []analyticsEvent{perRequestEvent("/a/v1/p", 1, false), perRequestEvent("/other", 2, false), perRequestEvent("/a/v1/p", 3, false)}
	matched := analyticsEventsForPath(events, "/a/v1/p")
	require.Len(t, matched, 2)
	require.Empty(t, analyticsEventsForPath(nil, "/a/v1/p"))
	require.Empty(t, analyticsEventsForPath(events, ""))
}

func TestAnalyticsPathKeyIgnoresTheQueryAndATrailingSlash(t *testing.T) {
	require.Equal(t, "/a/v1/p", analyticsPathKey("/a/v1/p"))
	require.Equal(t, "/a/v1/p", analyticsPathKey(" /a/v1/p/?x=1 "))
	require.Equal(t, "/a/v1/p", analyticsPathKey("/a/v1/p?x=1"))
}

func TestSetAsideAnalyticsCountReadsTheScenarioRecord(t *testing.T) {
	ctx := tcontext.WithLocal(tcontext.WithShared(context.Background(), tcontext.NewShared("block")),
		tcontext.NewLocal("runner"))
	require.Zero(t, setAsideAnalyticsCount(ctx, "/a/v1/p"))

	require.NoError(t, tcontext.Set(ctx, keyAnalyticsSetAside, map[string][]string{"/a/v1/p": {`{"a":1}`, `{"a":2}`}}))
	require.Equal(t, 2, setAsideAnalyticsCount(ctx, "/a/v1/p"))
	require.Equal(t, []string{`{"a":1}`, `{"a":2}`}, setAsideAnalyticsDocuments(ctx, "/a/v1/p"))
	require.Equal(t, 2, setAsideAnalyticsCount(ctx, "/a/v1/p/?x=1"))
	require.Zero(t, setAsideAnalyticsCount(ctx, "/a/v1/other"))
}

func TestSetAsideSkipSkipsOnlyTheEventsSetAside(t *testing.T) {
	doc := func(marker string) json.RawMessage {
		return json.RawMessage(fmt.Sprintf(`{"request": {"uri": "/p", "headers": {"X-Marker": [%q]}}}`, marker))
	}
	documents := []json.RawMessage{doc("first"), doc("second"), doc("third")}
	setAside := func(docs ...json.RawMessage) []string {
		recorded := make([]string, len(docs))
		for i, d := range docs {
			recorded[i] = compactDocument(d)
		}
		return recorded
	}

	skip, err := setAsideSkip(documents, nil, "/p")
	require.NoError(t, err)
	require.Zero(t, skip)

	skip, err = setAsideSkip(documents, setAside(doc("first"), doc("second")), "/p")
	require.NoError(t, err)
	require.Equal(t, 2, skip)

	skip, err = setAsideSkip(documents, setAside(documents...), "/p")
	require.NoError(t, err)
	require.Equal(t, 3, skip)

	// The collector dropped older events: what follows the set-aside point is unknown.
	_, err = setAsideSkip(documents, setAside(doc("zero"), doc("first"), doc("second"), doc("third")), "/p")
	require.ErrorContains(t, err, `holds 3 events for path "/p", fewer than the 4 set aside`)

	// The collector dropped "first", and a newer event of the path took its place. The path still
	// holds as many events as were set aside, but "second" now leads.
	replaced := []json.RawMessage{doc("second"), doc("third"), doc("fourth")}
	_, err = setAsideSkip(replaced, setAside(doc("first"), doc("second")), "/p")
	require.ErrorContains(t, err, `event 1 of the 2 set aside for path "/p" is no longer the collector's event 1`)
}

func TestJudgeAnalyticsEventsText(t *testing.T) {
	documents := []json.RawMessage{
		json.RawMessage(`{"request":{"uri":"/p","headers":{"X-Visible":["visible-value"]}}}`),
		json.RawMessage(`{"request":{"uri":"/p","headers":{"Authorization":["Bearer secret-value"]}}}`),
	}
	require.NoError(t, judgeAnalyticsEventsText(documents, "/p", true, "visible-value"))
	require.NoError(t, judgeAnalyticsEventsText(documents, "/p", false, "absent-value"))

	tests := []struct {
		name        string
		documents   []json.RawMessage
		wantPresent bool
		text        string
		want        string
	}{
		{name: "text absent", documents: documents, wantPresent: true, text: "absent-value",
			want: `none of the 2 analytics events for path "/p" contains "absent-value"`},
		{name: "text present", documents: documents, wantPresent: false, text: "secret-value",
			want: `analytics event 2 of the 2 for path "/p" contains "secret-value"`},
		{name: "no events to find the text in", documents: nil, wantPresent: true, text: "visible-value",
			want: `no analytics events for path "/p" to search for "visible-value"`},
		{name: "no events to search", documents: nil, wantPresent: false, text: "secret-value",
			want: `no analytics events for path "/p" to search for "secret-value"`},
		{name: "empty text", documents: documents, wantPresent: false, text: "",
			want: "is empty"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.ErrorContains(t, judgeAnalyticsEventsText(tt.documents, "/p", tt.wantPresent, tt.text), tt.want)
		})
	}
}

// The steps reach the block's partition of the collector, read only the path's own events after
// the ones set aside, and search the documents the collector served.
// fakeAnalyticsCollectorGateway returns a Gateway whose block's analytics collector serves the
// events JSON held in served, and a scenario context for it.
func fakeAnalyticsCollectorGateway(t *testing.T, served *atomic.Value) (*Gateway, context.Context) {
	t.Helper()
	block := &topology.ResolvedBlock{Name: "analytics-header-filter/sqlite"}
	key := block.PartitionKey()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/"+key+"/test/events" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, served.Load().(string))
	}))
	t.Cleanup(server.Close)

	port := server.Listener.Addr().(*net.TCPAddr).Port
	instance, err := components.NewInstance(testbenchcatalog.Testbench(), 0, 1, "127.0.0.1",
		map[int]int{analyticsservice.Port: port})
	require.NoError(t, err)
	instances := components.NewSet()
	require.NoError(t, instances.Add(instance))
	gateway := &Gateway{
		topo:   &frameworkruntime.Topology{Instances: instances, Block: block},
		funnel: httpx.NewFunnel(httpx.NewClient(httpx.Options{Timeout: 5 * time.Second}), 0, time.Millisecond),
		base:   stubBase{},
	}
	ctx := tcontext.WithLocal(tcontext.WithShared(context.Background(), tcontext.NewShared("block")),
		tcontext.NewLocal("runner"))
	return gateway, ctx
}

// A duplicate event can arrive after the n the scenario expects. The step counts only once the
// path's events have stopped arriving, so the duplicate fails it.
func TestAnalyticsPerRequestHeadersCountsALateDuplicate(t *testing.T) {
	event := func(i int) string {
		return fmt.Sprintf(`{"request":{"uri":"/a/v1/p","headers":{"X-Correlation-Id":["run-%d"],"X-Data":["data-%d"]}},`+
			`"response":{"status":200}}`, i, i)
	}
	var served atomic.Value
	served.Store("[" + event(1) + "," + event(2) + "]")
	gateway, ctx := fakeAnalyticsCollectorGateway(t, &served)
	table := analyticsTable(t, []string{"request", "x-data", "contain", "data"})

	require.NoError(t, gateway.analyticsPerRequestHeaders(ctx, "/a/v1/p", 2, "X-Correlation-Id", "run", table))

	go func() {
		time.Sleep(time.Second)
		served.Store("[" + event(1) + "," + event(2) + "," + event(2) + "]")
	}()
	require.ErrorContains(t, gateway.analyticsPerRequestHeaders(ctx, "/a/v1/p", 2, "X-Correlation-Id", "run", table),
		"expected 2 analytics events, got 3")
}

func TestSetAsideAnalyticsEventsHidesTheEarlierEventsOfThePath(t *testing.T) {
	event := func(uri, marker string) string {
		return fmt.Sprintf(`{"request":{"uri":%q,"headers":{"X-Marker":[%q]}},"response":{"status":200}}`, uri, marker)
	}
	var served atomic.Value
	served.Store("[" + event("/a/v1/p", "before-1") + "," + event("/other", "other") + "," +
		event("/a/v1/p", "before-2") + "]")

	gateway, ctx := fakeAnalyticsCollectorGateway(t, &served)

	require.NoError(t, gateway.setAsideAnalyticsEvents(ctx, "/a/v1/p"))
	require.Equal(t, 2, setAsideAnalyticsCount(ctx, "/a/v1/p"))

	// No event of the path has arrived since, so the step keeps waiting instead of reading one
	// set aside. The deadline only ends the wait.
	waiting, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	defer cancel()
	_, err := gateway.latestAnalyticsEvent(waiting, "/a/v1/p")
	require.ErrorContains(t, err, `reading analytics event for path "/a/v1/p"`)

	served.Store("[" + event("/a/v1/p", "before-1") + "," + event("/other", "other") + "," +
		event("/a/v1/p", "before-2") + "," + event("/a/v1/p", "after") + "," + event("/other", "other-later") + "]")

	latest, err := gateway.latestAnalyticsEvent(ctx, "/a/v1/p")
	require.NoError(t, err)
	require.Equal(t, []string{"after"}, latest.Request.Headers["X-Marker"])

	require.NoError(t, gateway.analyticsEventsText(ctx, "/a/v1/p", "contain", "after"))
	require.ErrorContains(t, gateway.analyticsEventsText(ctx, "/a/v1/p", "contain", "before-1"),
		`none of the 1 analytics events for path "/a/v1/p" contains "before-1"`)
	require.NoError(t, gateway.analyticsEventsText(ctx, "/a/v1/p", "not contain", "other-later"))
}

// The warm-up requests of a scenario have answered before their events arrive. Setting aside on a
// quiet window alone would then set aside nothing, and the late warm-up event would be read as the
// scenario's own. The status-gated step waits for the warm-up's event first.
func TestSetAsideAnalyticsEventsAfterStatusWaitsForTheLateEvent(t *testing.T) {
	event := func(uri, marker string, status int) string {
		return fmt.Sprintf(`{"request":{"uri":%q,"headers":{"X-Marker":[%q]}},"response":{"status":%d}}`,
			uri, marker, status)
	}
	var served atomic.Value
	served.Store("[" + event("/other", "other", 200) + "]")

	gateway, ctx := fakeAnalyticsCollectorGateway(t, &served)

	// The warm-up's events arrive more than a quiet window apart: a 404 while the API deploys, then
	// the 200.
	go func() {
		time.Sleep(analyticsQuietWindow + time.Second)
		served.Store("[" + event("/other", "other", 200) + "," + event("/a/v1/p", "probe", 404) + "]")
		time.Sleep(analyticsQuietWindow + time.Second)
		served.Store("[" + event("/other", "other", 200) + "," + event("/a/v1/p", "probe", 404) + "," +
			event("/a/v1/p", "warm-up", 200) + "]")
	}()
	require.NoError(t, gateway.setAsideAnalyticsEventsAfterStatus(ctx, "/a/v1/p", 200))
	require.Equal(t, 2, setAsideAnalyticsCount(ctx, "/a/v1/p"))

	// A second phase waits for an event after the ones set aside: the warm-up's 200 does not count.
	waiting, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	defer cancel()
	require.ErrorContains(t, gateway.setAsideAnalyticsEventsAfterStatus(waiting, "/a/v1/p", 200),
		`waiting for an analytics event for path "/a/v1/p" with response status 200`)
}

// Overriding a mirrored header is how the negative MCP scenarios make a header disagree with its
// body, so the scenario's value has to win outright. Without canonicalising, two spellings of one
// header survive the merge as two map entries and collapse later inside Header.Set, leaving map
// iteration order to choose - which reads as flakiness rather than as a wrong answer.
func TestScenarioHeadersWinWhateverTheirSpelling(t *testing.T) {
	stepLayer := map[string]string{
		"MCP-Protocol-Version": "2026-07-28",
		"Mcp-Name":             "add",
	}
	// The spellings a feature would plausibly write: Go's canonical form of the first, and a
	// lowercase second.
	scenarioLayer := map[string]string{
		"Mcp-Protocol-Version": "2025-06-18",
		"mcp-name":             "echo",
	}

	merged := mergeCanonicalHeaders(stepLayer, scenarioLayer)

	require.Len(t, merged, 2, "one entry per header, whatever spelling reached it")
	require.Equal(t, "2025-06-18", merged["Mcp-Protocol-Version"])
	require.Equal(t, "echo", merged["Mcp-Name"])
}

// A 2026-07-28 server answers -32602 when any of the three _meta members is missing, so the
// envelope is asserted here rather than discovered as a puzzling failure inside a scenario.
func TestMcpModernBodyCarriesTheRequiredMetaMembers(t *testing.T) {
	var named map[string]any
	require.NoError(t, json.Unmarshal([]byte(mcpModernBody("tools/call", "echo", "2026-07-28")), &named))

	params := named["params"].(map[string]any)
	require.Equal(t, "echo", params["name"])
	require.Equal(t, "Hello, World!", params["arguments"].(map[string]any)["message"])

	meta := params["_meta"].(map[string]any)
	require.Equal(t, "2026-07-28", meta["io.modelcontextprotocol/protocolVersion"])
	require.Contains(t, meta, "io.modelcontextprotocol/clientInfo")
	require.Contains(t, meta, "io.modelcontextprotocol/clientCapabilities")

	// A resource is identified by uri, never by name, and that member is what a conformant
	// server compares the mirrored Mcp-Name against.
	var resource map[string]any
	require.NoError(t, json.Unmarshal(
		[]byte(mcpModernBody("resources/read", "file:///a.txt", "2026-07-28")), &resource))
	resourceParams := resource["params"].(map[string]any)
	require.Equal(t, "file:///a.txt", resourceParams["uri"])
	require.NotContains(t, resourceParams, "name")

	// A method that names no capability carries the same _meta and no name, which is what keeps
	// Mcp-Name off the request as well.
	var unnamed map[string]any
	require.NoError(t, json.Unmarshal([]byte(mcpModernBody("tools/list", "", "2026-07-28")), &unnamed))
	unnamedParams := unnamed["params"].(map[string]any)
	require.NotContains(t, unnamedParams, "name")
	require.Contains(t, unnamedParams["_meta"], "io.modelcontextprotocol/protocolVersion")
}

// MCP analytics nests its fields under mcpAnalytics, so the metadata step resolves a dotted path.
// A name with no dot must keep working, since every other event's fields are flat.
func TestAnalyticsMetadataResolvesNestedPaths(t *testing.T) {
	metadata := map[string]any{
		"apiName": "mcp-proxy",
		"mcpAnalytics": map[string]any{
			"jsonRpcMethod":  "tools/call",
			"capabilityName": "add",
			"capability":     "TOOL",
		},
	}

	value, ok := traverseJSON(metadata, "mcpAnalytics.jsonRpcMethod")
	require.True(t, ok)
	require.Equal(t, "tools/call", value)

	value, ok = traverseJSON(metadata, "apiName")
	require.True(t, ok)
	require.Equal(t, "mcp-proxy", value)

	_, ok = traverseJSON(metadata, "mcpAnalytics.missing")
	require.False(t, ok)
	_, ok = traverseJSON(metadata, "apiName.jsonRpcMethod")
	require.False(t, ok)
}

// The numeric metadata step absorbs floating-point rounding, but no real difference, and reads
// numbers published either as JSON numbers or as numeric strings.
func TestNumericMatches(t *testing.T) {
	const eq, atLeast = "equal to", "at least"
	// Variables, not constants: Go adds constants exactly, so 0.1+0.2 would be 0.3 with no rounding.
	a, b := 0.1, 0.2
	require.NoError(t, numericMatches("cost", a+b, eq, "0.3"))
	require.NoError(t, numericMatches("cost", 4.2e-05, eq, "0.000042"))
	require.NoError(t, numericMatches("cost", "0.0000420000", eq, "4.2e-5"))
	require.NoError(t, numericMatches("cost", float64(0), eq, "0"))
	require.NoError(t, numericMatches("tokens", float64(272001), eq, " 272001 "))
	require.NoError(t, numericMatches("cost", float64(0), atLeast, "0"))
	require.NoError(t, numericMatches("cost", 9.2e12, atLeast, "0"))

	require.Error(t, numericMatches("cost", 0.000042, eq, "0.000043"))
	require.Error(t, numericMatches("cost", 0.3000000006, eq, "0.3"))
	for _, want := range []string{"Inf", "-Inf", "NaN"} {
		require.Error(t, numericMatches("cost", float64(0), eq, want))
		require.Error(t, numericMatches("cost", float64(0), atLeast, want))
	}
	require.Error(t, numericMatches("cost", 1e-12, eq, "0"))
	require.Error(t, numericMatches("cost", -0.5, eq, "0.5"))
	require.Error(t, numericMatches("cost", -0.143, atLeast, "0"))
	require.Error(t, numericMatches("cost", math.Inf(1), atLeast, "0"))
	require.Error(t, numericMatches("cost", math.NaN(), eq, "1"))
	require.Error(t, numericMatches("cost", math.NaN(), atLeast, "0"))
	require.Error(t, numericMatches("cost", "abc", eq, "1"))
	require.Error(t, numericMatches("cost", nil, eq, "1"))
	require.Error(t, numericMatches("cost", map[string]any{}, eq, "1"))
	require.Error(t, numericMatches("cost", 1.0, eq, "one"))
	require.Error(t, numericMatches("cost", 1.0, eq, ""))
	require.Error(t, numericMatches("cost", 1.0, "at most", "2"))
}

func TestGatewayTemplatePathAndLiteralHelpers(t *testing.T) {
	root := t.TempDir()
	gateway := &Gateway{featureRoot: root}
	path, err := gateway.templatePath("resources/templates/custom.yaml")
	require.NoError(t, err)
	require.Equal(t, filepath.Join(root, "resources/templates/custom.yaml"), path)
	for _, name := range []string{"", "/tmp/api.yaml", "../api.yaml", "resources/templates/../../../api.yaml"} {
		_, err = gateway.templatePath(name)
		require.Error(t, err)
	}
	outside := filepath.Join(t.TempDir(), "outside.yaml")
	require.NoError(t, os.WriteFile(outside, []byte("kind: RestApi\n"), 0o600))
	link := filepath.Join(root, "resources", "templates", "link.yaml")
	require.NoError(t, os.MkdirAll(filepath.Dir(link), 0o755))
	require.NoError(t, os.Symlink(outside, link))
	_, err = gateway.templatePath("resources/templates/link.yaml")
	require.ErrorContains(t, err, "escapes")
	require.True(t, containsLiteralOrJSONEscaped(`Bearer {{ secret "token" }}`, `{{ secret "token" }}`))
}

func TestGatewayElapsedTolerance(t *testing.T) {
	require.Equal(t, 1900*time.Millisecond, time.Duration(2*(1-elapsedTolerance)*float64(time.Second)))
	require.Equal(t, 2100*time.Millisecond, time.Duration(2*(1+elapsedTolerance)*float64(time.Second)))
}

func TestAssertAPICreationSucceeded(t *testing.T) {
	tests := []struct {
		name     string
		version  string
		response *httpx.Response
		wantErr  string
	}{
		{
			name:     "current resource status",
			version:  "1.2.0-SNAPSHOT",
			response: &httpx.Response{StatusCode: http.StatusCreated, Body: []byte(`{"status":{"id":"api-1","state":"deployed","createdAt":"now","updatedAt":"now"}}`)},
		},
		{
			name:     "pre-resource-status legacy response",
			version:  "1.0.0",
			response: &httpx.Response{StatusCode: http.StatusCreated, Body: []byte(`{"status":"success"}`)},
		},
		{
			name:     "1.1 resource status",
			version:  "1.1.0",
			response: &httpx.Response{StatusCode: http.StatusCreated, Body: []byte(`{"status":{"id":"api-1","state":"deployed","createdAt":"now","updatedAt":"now"}}`)},
		},
		{
			name:     "missing resource status field",
			version:  "1.2.0",
			response: &httpx.Response{StatusCode: http.StatusCreated, Body: []byte(`{"status":{"id":"api-1","state":"deployed","createdAt":"now"}}`)},
			wantErr:  "status.updatedAt",
		},
		{
			name:     "wrong resource state",
			version:  "1.2.0",
			response: &httpx.Response{StatusCode: http.StatusCreated, Body: []byte(`{"status":{"id":"api-1","state":"pending","createdAt":"now","updatedAt":"now"}}`)},
			wantErr:  "want deployed",
		},
		{
			name:     "wrong status shape for current version",
			version:  "1.2.0",
			response: &httpx.Response{StatusCode: http.StatusCreated, Body: []byte(`{"status":"success"}`)},
			wantErr:  "want resource status",
		},
		{
			name:     "unsuccessful response",
			version:  "1.2.0",
			response: &httpx.Response{StatusCode: http.StatusBadRequest, Body: []byte(`{"status":"error"}`)},
			wantErr:  "was not successful",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := assertSuccessfulAPIResponse(tt.response, tt.version, "creation")
			if tt.wantErr == "" {
				require.NoError(t, err)
				return
			}
			require.ErrorContains(t, err, tt.wantErr)
		})
	}
}

func TestAssertRetrievedAPIDetails(t *testing.T) {
	response := &httpx.Response{
		StatusCode: http.StatusOK,
		Body:       []byte(`{"kind":"RestApi","metadata":{"name":"api-1"},"spec":{"context":"/api-1"},"status":{"id":"api-1","state":"deployed","createdAt":"now","updatedAt":"now"}}`),
	}
	document, err := assertSuccessfulAPIResponse(response, "1.2.0-SNAPSHOT", "retrieval")
	require.NoError(t, err)
	require.NoError(t, assertRetrievedAPIDetails(document, "1.2.0-SNAPSHOT", "api-1", "/api-1", response))
	require.ErrorContains(t,
		assertRetrievedAPIDetails(document, "1.2.0-SNAPSHOT", "different", "/api-1", response),
		"metadata.name")
	require.ErrorContains(t,
		assertRetrievedAPIDetails(document, "1.2.0-SNAPSHOT", "api-1", "/different", response),
		"spec.context")
}

func TestAssertSuccessfulAPIUpdateResponse(t *testing.T) {
	response := &httpx.Response{
		StatusCode: http.StatusOK,
		Body:       []byte(`{"status":{"id":"api-1","state":"deployed","createdAt":"now","updatedAt":"now"}}`),
	}
	_, err := assertSuccessfulAPIResponse(response, "1.2.0-SNAPSHOT", "update")
	require.NoError(t, err)
}

func TestResponseIsHealthy(t *testing.T) {
	tests := []struct {
		name    string
		service string
		resp    *httpx.Response
		want    bool
		detail  string
	}{
		{name: "controller health payload", service: "gateway-controller", resp: &httpx.Response{StatusCode: http.StatusOK, Body: []byte(`{"status":"healthy"}`)}, want: true, detail: "status healthy"},
		{name: "policy health payload", service: "policy-engine", resp: &httpx.Response{StatusCode: http.StatusOK, Body: []byte(`{"status":"healthy"}`)}, want: true, detail: "status healthy"},
		{name: "router status is its contract", service: "router", resp: &httpx.Response{StatusCode: http.StatusOK, Body: []byte("ready")}, want: true, detail: "status 200"},
		{name: "unhealthy payload", service: "policy-engine", resp: &httpx.Response{StatusCode: http.StatusOK, Body: []byte(`{"status":"unhealthy"}`)}, detail: "body does not report status healthy"},
		{name: "malformed payload", service: "gateway-controller", resp: &httpx.Response{StatusCode: http.StatusOK, Body: []byte("not-json")}, detail: "body does not report status healthy"},
		{name: "empty payload", service: "gateway-controller", resp: &httpx.Response{StatusCode: http.StatusOK}, detail: "body does not report status healthy"},
		{name: "server failure", service: "policy-engine", resp: &httpx.Response{StatusCode: http.StatusServiceUnavailable}, detail: "status 503"},
		{name: "missing response", service: "policy-engine", detail: "no response"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, detail := responseIsHealthy(tt.service, tt.resp)
			require.Equal(t, tt.want, got)
			require.Equal(t, tt.detail, detail)
		})
	}
}

func TestAllServicesHealthy(t *testing.T) {
	local := tcontext.NewLocal("health-runner")
	ctx := tcontext.WithLocal(context.Background(), local)
	steps := &Steps{}

	require.ErrorContains(t, steps.allServicesHealthy(ctx), "no health check")

	local.Set(healthResultsKey, map[string]healthResult{
		"router":             {status: http.StatusOK, healthy: true, detail: "status 200"},
		"gateway-controller": {status: http.StatusOK, healthy: true, detail: "status healthy"},
		"policy-engine":      {status: http.StatusOK, healthy: true, detail: "status healthy"},
	})
	require.NoError(t, steps.allServicesHealthy(ctx))

	local.Set(healthResultsKey, map[string]healthResult{
		"router":        {status: http.StatusServiceUnavailable, detail: "status 503"},
		"policy-engine": {err: errors.New("connection refused")},
	})
	err := steps.allServicesHealthy(ctx)
	require.Error(t, err)
	require.ErrorContains(t, err, "router (status 503)")
	require.ErrorContains(t, err, "policy-engine (connection refused)")

	local.Set(healthResultsKey, map[string]bool{"router": true})
	require.ErrorContains(t, steps.allServicesHealthy(ctx), "stored as map[string]bool")
}

func TestServiceUnhealthy(t *testing.T) {
	local := tcontext.NewLocal("health-failure-runner")
	ctx := tcontext.WithLocal(context.Background(), local)
	steps := &Steps{}

	local.Set(healthResultsKey, map[string]healthResult{
		"policy-engine": {err: errors.New("connection refused")},
	})
	require.NoError(t, steps.serviceUnhealthy(ctx, "policy-engine"))

	local.Set(healthResultsKey, map[string]healthResult{
		"policy-engine": {healthy: true, detail: "status healthy"},
	})
	require.ErrorContains(t, steps.serviceUnhealthy(ctx, "policy-engine"), "is healthy")
	require.ErrorContains(t, steps.serviceUnhealthy(ctx, "router"), "did not include service")

	emptyCtx := tcontext.WithLocal(context.Background(), tcontext.NewLocal("empty-health-runner"))
	require.ErrorContains(t, steps.serviceUnhealthy(emptyCtx, "policy-engine"), "no health check")

	local.Set(healthResultsKey, map[string]bool{"policy-engine": false})
	require.ErrorContains(t, steps.serviceUnhealthy(ctx, "policy-engine"), "stored as map[string]bool")
}

// Every controller collection a step can create into has a cleanup kind, so a created resource
// is always registered; the Agent collection maps to the gateway's own Agent kind.
func TestControllerResourceKindsHaveCleanupKinds(t *testing.T) {
	for stepKind, spec := range resourceKinds {
		if spec.collection == "" {
			continue // the API handlers register and deregister their own cleanup
		}
		_, ok := cleanupKindForCollection(spec.collection)
		require.Truef(t, ok, "resource kind %q (collection %q) has no cleanup kind", stepKind, spec.collection)
	}

	agent, ok := resourceKinds["Agent"]
	require.True(t, ok, "the Agent step kind is registered")
	require.Equal(t, "Agent", agent.declared)
	require.Equal(t, "/agents", agent.collection)
	kind, ok := cleanupKindForCollection(agent.collection)
	require.True(t, ok)
	require.Equal(t, cleanup.KindAgent, kind)

	_, ok = cleanupKindForCollection("/not-a-collection")
	require.False(t, ok)
}

// Every kind the register-for-cleanup step accepts has a deleter for the sweep, on the same
// collection the step's own compensating delete uses.
func TestAdminResourceKindsHaveDeleters(t *testing.T) {
	for name, entry := range adminResourceKinds {
		collection, ok := managementCollections[entry.kind]
		require.Truef(t, ok, "cleanup kind %q has no deleter", name)
		require.Equalf(t, entry.collection, collection, "cleanup kind %q", name)
	}
	plan, ok := adminResourceKinds["subscription-plan"]
	require.True(t, ok, "subscription plans can be registered for cleanup")
	require.Equal(t, cleanup.KindSubscriptionPlan, plan.kind)
}

// A gateway-wide Backend is created through its own collection, swept by the management API, and
// swept after every API: the gateway refuses to delete a Backend a deployed API names as a fixed
// target.
func TestBackendResourceKindIsSweptAfterAPIs(t *testing.T) {
	backend, ok := resourceKinds["Backend"]
	require.True(t, ok, "the Backend step kind is registered")
	require.Equal(t, "Backend", backend.declared)
	require.Equal(t, "/backends", backend.collection)

	kind, ok := cleanupKindForCollection(backend.collection)
	require.True(t, ok)
	require.Equal(t, KindBackend, kind)
	require.Equal(t, "/backends", managementCollections[KindBackend])
	require.Greater(t, KindBackend.Order, cleanup.KindAPI.Order)
	require.Less(t, KindBackend.Order, cleanup.KindGateway.Order)
}

// agentTestBase is a Base whose data plane is one test server.
type agentTestBase struct {
	url     string
	headers map[string]string
}

func (b *agentTestBase) FeatureRoot() string                    { return "" }
func (b *agentTestBase) GatewayURL(path string) (string, error) { return b.url + path, nil }
func (b *agentTestBase) GatewayURLAt(_, path string) (string, error) {
	return b.url + path, nil
}
func (b *agentTestBase) ScenarioHeaders(context.Context) map[string]string {
	out := map[string]string{}
	for k, v := range b.headers {
		out[k] = v
	}
	return out
}
func (b *agentTestBase) InvokeWith(context.Context, string, string, map[string]string, []byte) error {
	return nil
}
func (b *agentTestBase) RequestHost(context.Context) string { return "" }
func (b *agentTestBase) ResetRequest(context.Context) error { return nil }
func (b *agentTestBase) SendUntilHeader(context.Context, string, string, string, string) error {
	return nil
}

func agentTestContext() context.Context {
	return tcontext.WithLocal(context.Background(), tcontext.NewLocal("agent-runner"))
}

func agentTestGateway(url string, headers map[string]string) *Gateway {
	return &Gateway{
		base:   &agentTestBase{url: url, headers: headers},
		funnel: httpx.NewFunnel(httpx.NewClient(httpx.Options{Timeout: 5 * time.Second}), 0, 0),
	}
}

func TestA2ASSEData(t *testing.T) {
	for line, want := range map[string]string{"data: {\"a\":1}": `{"a":1}`, "data:x": "x"} {
		data, ok := a2aSSEData(line)
		require.True(t, ok, line)
		require.Equal(t, want, data)
	}
	for _, framing := range []string{"", ": ping", "event: message", "id: 3", "data:   ", "retry: 10"} {
		_, ok := a2aSSEData(framing)
		require.False(t, ok, framing)
	}
}

func TestOpenA2AStreamCapturesPacedEventsAndPublishes(t *testing.T) {
	var gotAccept, gotType, gotAuth, gotBody string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAccept, gotType, gotAuth = r.Header.Get("Accept"), r.Header.Get("Content-Type"), r.Header.Get("Authorization")
		raw, _ := io.ReadAll(r.Body)
		gotBody = string(raw)
		w.Header().Set("Content-Type", "text/event-stream")
		flusher := w.(http.Flusher)
		for i, state := range []string{"TASK_STATE_WORKING", "TASK_STATE_WORKING", "TASK_STATE_COMPLETED"} {
			if i > 0 {
				time.Sleep(60 * time.Millisecond)
			}
			_, _ = w.Write([]byte(": ping\ndata: {\"state\":\"" + state + "\"}\n\n"))
			flusher.Flush()
		}
	}))
	t.Cleanup(server.Close)

	ctx := agentTestContext()
	require.NoError(t, tcontext.Set(ctx, "task", "t-1"))
	g := agentTestGateway(server.URL, map[string]string{"Authorization": "Bearer x"})

	require.NoError(t, g.openA2AStream(ctx, "", "post", "/agent/v1/tasks/${CTX:task}:subscribe",
		&godog.DocString{Content: `{"id":"${CTX:task}"}`}))
	require.Equal(t, "text/event-stream", gotAccept)
	require.Equal(t, "application/json", gotType)
	require.Equal(t, "Bearer x", gotAuth)
	require.Equal(t, `{"id":"t-1"}`, gotBody)

	require.NoError(t, g.a2aStreamAtLeast(ctx, 3))
	require.ErrorContains(t, g.a2aStreamAtLeast(ctx, 4), "expected at least 4")
	require.NoError(t, g.a2aStreamFirstBeforeLast(ctx))
	require.NoError(t, g.a2aStreamLastContains(ctx, "COMPLETED"))
	require.ErrorContains(t, g.a2aStreamLastContains(ctx, "WORKING"), "last stream event did not contain")

	published, err := httpx.Published(ctx)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, published.StatusCode)
	require.Contains(t, published.Headers.Get("Transfer-Encoding"), "chunked")
	require.Contains(t, published.Text(), "TASK_STATE_COMPLETED")

	require.NoError(t, g.openA2AStream(ctx, "1", "GET", "/agent/v1/tasks", nil))
	require.Empty(t, gotType, "a stream without a body sends no content type")
	stream, err := a2aStreamOf(ctx)
	require.NoError(t, err)
	require.Len(t, stream.Events, 1, "a bounded read stops at the requested count")
	require.ErrorContains(t, g.a2aStreamFirstBeforeLast(ctx), "need at least 2 events")
}

func TestOpenA2AStreamRejectsBadInputAndFailures(t *testing.T) {
	ctx := agentTestContext()
	g := agentTestGateway("http://127.0.0.1:1", nil)
	for _, count := range []string{"0", "-2", "many"} {
		require.ErrorContains(t, g.openA2AStream(ctx, count, "GET", "/x", nil), "positive integer")
	}
	require.Error(t, g.openA2AStream(ctx, "", "GET", "/x", nil))
	_, err := a2aStreamOf(ctx)
	require.ErrorContains(t, err, "no A2A stream has been opened")
	require.Error(t, g.a2aStreamAtLeast(ctx, 1))
	require.Error(t, g.a2aStreamFirstBeforeLast(ctx))
	require.Error(t, g.a2aStreamLastContains(ctx, "x"))
	require.Error(t, g.openA2AStream(ctx, "", "GET", "${CTX:missing}", nil))
}

func TestA2AStreamDetectsABufferedResponse(t *testing.T) {
	ctx := agentTestContext()
	g := &Gateway{}
	require.NoError(t, tcontext.Set(ctx, keyA2AStream, &a2aStream{Events: []a2aStreamEvent{
		{Data: "a", Offset: time.Second}, {Data: "b", Offset: time.Second},
	}}))
	require.ErrorContains(t, g.a2aStreamFirstBeforeLast(ctx), "one buffered unit")
	require.NoError(t, tcontext.Set(ctx, keyA2AStream, &a2aStream{}))
	require.ErrorContains(t, g.a2aStreamLastContains(ctx, "a"), "no events")
	require.Equal(t, "stream delivered no events", (&a2aStream{}).summary())
	require.NoError(t, tcontext.Set(ctx, keyA2AStream, "not a stream"))
	_, err := a2aStreamOf(ctx)
	require.ErrorContains(t, err, "not a stream")
}

func TestA2AAnalyticsAssertions(t *testing.T) {
	block := map[string]any{
		"operation": "SendMessage", "transport": "JSONRPC", "agent_id": "a", "agent_name": "n",
		"response": map[string]any{"task_state": "TASK_STATE_COMPLETED", "task_id": "t-1", "empty": ""},
		"request":  map[string]any{"input_part_count": float64(2)},
	}
	require.NoError(t, a2aAnalyticsAssert(block, "have", "operation", "SendMessage"))
	require.NoError(t, a2aAnalyticsAssert(block, "have", "request.input_part_count", "2"))
	require.ErrorContains(t, a2aAnalyticsAssert(block, "have", "operation", "GetTask"), `to be "GetTask"`)
	require.ErrorContains(t, a2aAnalyticsAssert(block, "have", "response.missing", "x"), "not found")
	require.ErrorContains(t, a2aAnalyticsAssert(block, "have", "nope.task_state", "x"), `no "nope" sub-block`)
	require.NoError(t, a2aAnalyticsAssert(block, "not have", "request.history_length", ""))
	require.ErrorContains(t, a2aAnalyticsAssert(block, "not have", "operation", ""), "present with value")
	require.NoError(t, a2aAnalyticsAssert(block, "have a non-empty", "response.task_id", ""))
	require.ErrorContains(t, a2aAnalyticsAssert(block, "have a non-empty", "response.empty", ""), "present but empty")
	require.Error(t, a2aAnalyticsAssert(block, "have a non-empty", "response.absent", ""))
	require.ErrorContains(t, a2aAnalyticsAssert(block, "count", "operation", ""), "unsupported")

	card := map[string]any{"operation": "Unknown", "transport": "UNKNOWN", "agent_id": "a", "agent_name": "n", "request_type": "agentCard"}
	require.NoError(t, a2aAnalyticsAssert(card, "carry only", "request_type", ""))
	require.ErrorContains(t, a2aAnalyticsAssert(block, "carry only", "request_type", ""), "catch-all")
	leaky := map[string]any{"operation": "Unknown", "transport": "UNKNOWN", "agent_id": "a", "agent_name": "n",
		"request_type": "agentCard", "outcome": "SUCCESS"}
	require.ErrorContains(t, a2aAnalyticsAssert(leaky, "carry only", "request_type", ""), "carry only")
	anonymous := map[string]any{"operation": "Unknown", "transport": "UNKNOWN", "agent_id": "", "agent_name": "n", "request_type": "x"}
	require.ErrorContains(t, a2aAnalyticsAssert(anonymous, "carry only", "request_type", ""), "agent identity")
	missing := map[string]any{"operation": "Unknown", "transport": "UNKNOWN", "agent_id": "a", "agent_name": "n"}
	require.Error(t, a2aAnalyticsAssert(missing, "carry only", "request_type", ""))
}

func TestA2AAnalyticsBlockRejectsRetiredShapes(t *testing.T) {
	_, err := a2aAnalyticsBlock(&analyticsEvent{Metadata: map[string]any{"agentAnalytics": map[string]any{}}, A2A: map[string]any{}})
	require.ErrorContains(t, err, "retired metadata key")
	_, err = a2aAnalyticsBlock(&analyticsEvent{Metadata: map[string]any{"apiName": "x"}})
	require.ErrorContains(t, err, "no a2a block (metadata keys: apiName)")
	block, err := a2aAnalyticsBlock(&analyticsEvent{A2A: map[string]any{"operation": "GetTask"}})
	require.NoError(t, err)
	require.Equal(t, "GetTask", block["operation"])
	require.Equal(t, "none", sortedAnyKeys(nil))
}

func TestAnalyticsA2AFieldValidatesTheValueClause(t *testing.T) {
	g := &Gateway{}
	ctx := agentTestContext()
	require.ErrorContains(t, g.analyticsA2AField(ctx, "/p", "have", "operation", ""), "requires a value")
	require.ErrorContains(t, g.analyticsA2AField(ctx, "/p", "not have", "operation", "x"), "takes no value")
}

func TestA2ACredentialsCarryOnlyCredentialHeaders(t *testing.T) {
	got := a2aCredentials(map[string]string{
		"authorization": "Bearer t", "API-KEY": "k", "Accept": "application/json",
		"A2A-Version": "0.3", "X-API-Key": "", "Content-Type": "text/plain",
	})
	require.Equal(t, a2ax.Headers{"Authorization": "Bearer t", "API-Key": "k"}, got)
	require.Empty(t, a2aCredentials(nil))
}

func TestA2ASessionBookkeeping(t *testing.T) {
	session := newA2ASession()
	_, err := session.client("rpc")
	require.ErrorContains(t, err, "created: none")
	_, err = session.requireTaskID()
	require.ErrorContains(t, err, "no A2A task")

	first, err := a2ax.NewClient(context.Background(), a2ax.BindingJSONRPC, "http://127.0.0.1:1/a", a2ax.Options{ProtocolVersion: "1.0"})
	require.NoError(t, err)
	require.NoError(t, session.put("rpc", first))
	second, err := a2ax.NewClient(context.Background(), a2ax.BindingHTTPJSON, "http://127.0.0.1:1/a/v1", a2ax.Options{ProtocolVersion: "1.0"})
	require.NoError(t, err)
	require.NoError(t, session.put("rpc", second), "a reused name replaces the earlier client")
	require.Equal(t, []string{"rpc"}, session.names())

	client, err := session.client("rpc")
	require.NoError(t, err)
	_, _, err = session.outcome("rpc")
	require.ErrorContains(t, err, "has not made a call")

	session.record(client, &a2ax.Outcome{Method: "SendMessage", Task: &a2ax.Task{ID: "t-1"}})
	taskID, err := session.requireTaskID()
	require.NoError(t, err)
	require.Equal(t, "t-1", taskID)
	session.record(client, &a2ax.Outcome{Method: "ListTasks", Tasks: []a2ax.Task{}})
	taskID, _ = session.requireTaskID()
	require.Equal(t, "t-1", taskID, "a call naming no task keeps the scenario's task")

	session.record(client, &a2ax.Outcome{Method: "GetTask", Err: errors.New("refused")})
	_, err = session.succeeded("rpc")
	require.ErrorContains(t, err, "GetTask over HTTP+JSON through http://127.0.0.1:1/a/v1 failed: refused")

	require.NoError(t, session.close())
	require.Empty(t, session.names())
	_, err = session.requireTaskID()
	require.Error(t, err)

	ctx := agentTestContext()
	_, err = a2aSessionOf(ctx)
	require.ErrorContains(t, err, "no A2A session")
	require.NoError(t, tcontext.Set(ctx, keyA2ASession, "wrong"))
	_, err = a2aSessionOf(ctx)
	require.ErrorContains(t, err, "not an A2A session")
}

func TestA2AGatewayEndpointAcceptsOnlyGatewayPaths(t *testing.T) {
	ctx := agentTestContext()
	require.NoError(t, tcontext.Set(ctx, "agentContext", "/agent-x"))
	g := agentTestGateway("http://gateway:8080", nil)
	url, err := g.a2aGatewayEndpoint(ctx, "${CTX:agentContext}/v1")
	require.NoError(t, err)
	require.Equal(t, "http://gateway:8080/agent-x/v1", url)
	_, err = g.a2aGatewayEndpoint(ctx, "http://a2a-trip-planner:9099")
	require.ErrorContains(t, err, "must be a gateway path")
	_, err = g.a2aGatewayEndpoint(ctx, "${CTX:missing}")
	require.Error(t, err)
}

// tripAgent is a minimal in-process agent on the reference server SDK: every message completes
// with an artifact echoing its text, and every call is made by one authenticated user.
func tripAgent(t *testing.T) (*httptest.Server, *[]string) {
	t.Helper()
	executor := a2asrv.AgentExecutorFunc(func(_ context.Context, execCtx *a2asrv.ExecutorContext) iter.Seq2[a2a.Event, error] {
		return func(yield func(a2a.Event, error) bool) {
			if !yield(a2a.NewSubmittedTask(execCtx, execCtx.Message), nil) {
				return
			}
			text := ""
			for _, part := range execCtx.Message.Parts {
				text += part.Text()
			}
			if !yield(a2a.NewArtifactEvent(execCtx, a2a.NewTextPart("plan: "+text)), nil) {
				return
			}
			yield(a2a.NewStatusUpdateEvent(execCtx, a2a.TaskStateCompleted, nil), nil)
		}
	})
	handler := a2asrv.NewHandler(executor,
		a2asrv.WithExtendedAgentCard(&a2a.AgentCard{Name: "Trip Planner", Skills: []a2a.AgentSkill{{ID: "plan_trip"}}}))
	mux := http.NewServeMux()
	mux.Handle("/agent", a2asrv.NewJSONRPCHandler(handler))
	mux.Handle("/agent/v1/", http.StripPrefix("/agent/v1", a2asrv.NewRESTHandler(handler)))
	var auth []string
	var mu sync.Mutex
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/agent/.well-known/agent-card.json" {
			_, _ = w.Write([]byte(`{"name":"Trip Planner","supportedInterfaces":[` +
				`{"protocolBinding":"JSONRPC","protocolVersion":"1.0","url":"` + "http://" + r.Host + `/agent"}]}`))
			return
		}
		mu.Lock()
		auth = append(auth, r.Header.Get("Authorization"))
		mu.Unlock()
		mux.ServeHTTP(w, r)
	}))
	t.Cleanup(server.Close)
	return server, &auth
}

func TestA2AClientStepsDriveBothBindingsWithoutPublishingResponses(t *testing.T) {
	server, auth := tripAgent(t)
	ctx := agentTestContext()
	require.NoError(t, tcontext.Set(ctx, keyA2ASession, newA2ASession()))
	require.NoError(t, tcontext.Set(ctx, "agentContext", "/agent"))
	g := agentTestGateway(server.URL, map[string]string{"Authorization": "Bearer jwt", "A2A-Version": "0.3"})

	require.NoError(t, g.createA2AClient(ctx, "rpc", a2ax.BindingJSONRPC, "${CTX:agentContext}"))
	require.NoError(t, g.createA2AClient(ctx, "rest", a2ax.BindingHTTPJSON, "${CTX:agentContext}/v1"))
	require.ErrorContains(t, g.createA2AClient(ctx, " ", a2ax.BindingJSONRPC, "/agent"), "needs a name")
	require.NoError(t, g.a2aClientTalksTo(ctx, "rest", "${CTX:agentContext}/v1"))
	require.ErrorContains(t, g.a2aClientTalksTo(ctx, "rest", "/elsewhere"), "is talking to")

	require.NoError(t, tcontext.Set(ctx, httpx.ResponseKey, &httpx.Response{StatusCode: 200}))
	for _, name := range []string{"rpc", "rest"} {
		require.NoError(t, g.a2aSendMessage(ctx, name, "Kandy", ""))
		require.NoError(t, g.a2aCallResult(ctx, name, "succeeded"))
		require.ErrorContains(t, g.a2aCallResult(ctx, name, "failed"), "to be refused")
		require.NoError(t, g.a2aTaskState(ctx, name, "TASK_STATE_COMPLETED"))
		require.ErrorContains(t, g.a2aTaskState(ctx, name, "TASK_STATE_WORKING"), "to be in state")
		require.ErrorContains(t, g.a2aTaskRunning(ctx, name), "terminal state")
		require.NoError(t, g.a2aArtifactContains(ctx, name, "plan: Kandy"))
		require.ErrorContains(t, g.a2aArtifactContains(ctx, name, "Galle"), "expected an artifact")
	}
	_, err := httpx.Published(ctx)
	require.Error(t, err, "an SDK call must clear the published response")
	require.NoError(t, g.a2aSameArtifact(ctx, "rpc", "rest"))
	require.Contains(t, *auth, "Bearer jwt")

	require.NoError(t, g.a2aActOnTask(ctx, "rest", "gets"))
	require.NoError(t, g.a2aTaskState(ctx, "rest", "TASK_STATE_COMPLETED"))
	require.NoError(t, g.a2aStreamMessage(ctx, "rpc", "Ella"))
	require.NoError(t, g.a2aStreamEventCount(ctx, "rpc", 2))
	require.ErrorContains(t, g.a2aStreamEventCount(ctx, "rpc", 50), "expected at least 50")
	require.NoError(t, g.a2aStreamEndState(ctx, "rpc", "TASK_STATE_COMPLETED"))
	require.ErrorContains(t, g.a2aStreamEndState(ctx, "rpc", "TASK_STATE_FAILED"), "to end in state")
	require.NoError(t, g.a2aStreamContains(ctx, "rpc", "plan: Ella"))
	require.ErrorContains(t, g.a2aStreamContains(ctx, "rpc", "Galle"), "no stream event contained")
	require.ErrorContains(t, g.a2aTaskState(ctx, "rpc", "x"), "returned no task")

	require.NoError(t, g.a2aExtendedCard(ctx, "rest"))
	require.NoError(t, g.a2aCardName(ctx, "rest", "Trip Planner"))
	require.ErrorContains(t, g.a2aCardName(ctx, "rest", "Other"), "named")
	require.NoError(t, g.a2aCardSkill(ctx, "rest", "with", "plan_trip"))
	require.NoError(t, g.a2aCardSkill(ctx, "rest", "without", "extended_only"))
	require.ErrorContains(t, g.a2aCardSkill(ctx, "rest", "with", "extended_only"), "to declare skill")
	require.ErrorContains(t, g.a2aCardSkill(ctx, "rest", "without", "plan_trip"), "must not")

	require.NoError(t, g.a2aPushConfig(ctx, "rest", "creates", "push-1"))
	require.NoError(t, g.a2aCallResult(ctx, "rest", "failed"), "the agent was built without push support")
	require.ErrorContains(t, g.a2aSubscribe(ctx, "rest", 0), "must be positive")
	require.ErrorContains(t, g.a2aSendMessage(ctx, "missing", "x", ""), "no A2A client named")
	require.ErrorContains(t, g.a2aPushConfigIs(ctx, "rpc", "push-1"), "no push notification config")
	require.ErrorContains(t, g.a2aPushConfigCount(ctx, "rpc", 0), "no push notification config list")
	require.ErrorContains(t, g.a2aCardName(ctx, "rpc", "Trip Planner"), "no Agent Card")
	require.ErrorContains(t, g.a2aStreamPaced(ctx, "rest"), "push") // the failed call is reported first

	require.NoError(t, g.createA2AClientFromCard(ctx, "card", a2ax.BindingJSONRPC, "${CTX:agentContext}/.well-known/agent-card.json"))
	require.NoError(t, g.a2aClientTalksTo(ctx, "card", "/agent"))
	require.Error(t, g.createA2AClientFromCard(ctx, "card", a2ax.BindingHTTPJSON, "/agent/.well-known/agent-card.json"))
	require.Error(t, g.createA2AClientFromCard(ctx, "card", a2ax.BindingJSONRPC, "/missing"))

	session, err := a2aSessionOf(ctx)
	require.NoError(t, err)
	require.NoError(t, session.close())
}

func TestA2ATaskListedAndPushConfigAssertions(t *testing.T) {
	ctx := agentTestContext()
	session := newA2ASession()
	require.NoError(t, tcontext.Set(ctx, keyA2ASession, session))
	client, err := a2ax.NewClient(context.Background(), a2ax.BindingJSONRPC, "http://127.0.0.1:1", a2ax.Options{ProtocolVersion: "1.0"})
	require.NoError(t, err)
	require.NoError(t, session.put("rpc", client))
	t.Cleanup(func() { _ = session.close() })
	entry, _ := session.client("rpc")
	g := &Gateway{}

	session.record(entry, &a2ax.Outcome{Method: "SendMessage", Task: &a2ax.Task{ID: "t-2", State: "TASK_STATE_WORKING"}})
	require.NoError(t, g.a2aTaskRunning(ctx, "rpc"))
	session.record(entry, &a2ax.Outcome{Method: "ListTasks", Tasks: []a2ax.Task{{ID: "t-1"}, {ID: "t-2"}}})
	require.NoError(t, g.a2aTaskListed(ctx, "rpc"))
	session.record(entry, &a2ax.Outcome{Method: "ListTasks", Tasks: []a2ax.Task{{ID: "t-1"}}})
	require.ErrorContains(t, g.a2aTaskListed(ctx, "rpc"), "absent from the 1 listed")

	session.record(entry, &a2ax.Outcome{Method: "GetTaskPushNotificationConfig", PushConfig: &a2ax.PushConfig{ID: "p-1"}})
	require.NoError(t, g.a2aPushConfigIs(ctx, "rpc", "p-1"))
	require.ErrorContains(t, g.a2aPushConfigIs(ctx, "rpc", "p-2"), `expected push notification config "p-2"`)
	session.record(entry, &a2ax.Outcome{Method: "ListTaskPushNotificationConfigs", PushConfigs: []a2ax.PushConfig{{ID: "p-1"}}})
	require.NoError(t, g.a2aPushConfigCount(ctx, "rpc", 1))
	require.ErrorContains(t, g.a2aPushConfigCount(ctx, "rpc", 0), "expected 0")

	session.record(entry, &a2ax.Outcome{Method: "SubscribeToTask", Events: []a2ax.Event{{Offset: time.Second}, {Offset: time.Second}}})
	require.ErrorContains(t, g.a2aStreamPaced(ctx, "rpc"), "one buffered unit")
	session.record(entry, &a2ax.Outcome{Method: "SubscribeToTask", Events: []a2ax.Event{{Offset: 0}, {Offset: time.Second}}})
	require.NoError(t, g.a2aStreamPaced(ctx, "rpc"))
	session.record(entry, &a2ax.Outcome{Method: "SubscribeToTask", Events: []a2ax.Event{{Offset: 0}}})
	require.ErrorContains(t, g.a2aStreamPaced(ctx, "rpc"), "need at least 2")
}

// scriptedBase counts InvokeWith calls and answers each one from a script, so a test can say
// what the socket did without standing up a component.
type scriptedBase struct {
	Base
	errs  []error
	calls int
}

func (s *scriptedBase) InvokeWith(context.Context, string, string, map[string]string, []byte) error {
	s.calls++
	if s.calls <= len(s.errs) {
		return s.errs[s.calls-1]
	}
	return nil
}

// refused is what reaches a step when a live component's published port is briefly not
// forwarding: the transport error, wrapped the way httpx wraps it. The inner errno differs
// by platform, so the tests below cover both the value Unix reports and the one Windows
// does, to pin that neither is what the check depends on.
func refused(errno syscall.Errno) error {
	return fmt.Errorf("httpx: GET http://127.0.0.1:46383/x: %w",
		&net.OpError{Op: "dial", Net: "tcp", Err: &os.SyscallError{Syscall: "connect", Err: errno}})
}

func TestInvokeServiceRidesOutARefusedConnection(t *testing.T) {
	t.Run("re-dials until the port answers", func(t *testing.T) {
		stub := &scriptedBase{errs: []error{refused(syscall.ECONNREFUSED), refused(wsaeconnrefused)}}
		gateway := &Gateway{base: stub}

		require.NoError(t, gateway.invokeService(context.Background(), http.MethodGet, "http://x", nil, nil))
		require.Equal(t, 3, stub.calls,
			"should have re-dialled twice — once past a Unix refusal, once past a Winsock one")
	})

	t.Run("gives up rather than waiting forever", func(t *testing.T) {
		stub := &scriptedBase{errs: []error{refused(wsaeconnrefused), refused(wsaeconnrefused), refused(wsaeconnrefused), refused(wsaeconnrefused), refused(wsaeconnrefused)}}
		gateway := &Gateway{base: stub}

		err := gateway.invokeService(context.Background(), http.MethodGet, "http://x", nil, nil)
		require.ErrorIs(t, err, wsaeconnrefused)
		require.Equal(t, serviceDialAttempts, stub.calls)
	})

	t.Run("does not spend the step's patience on a host that is not answering", func(t *testing.T) {
		// A dial that timed out is not a moment's gap in forwarding. Retrying it
		// would buy three more request timeouts to arrive at the same answer.
		timedOut := fmt.Errorf("httpx: GET http://127.0.0.1:46383/x: %w",
			&net.OpError{Op: "dial", Net: "tcp", Err: os.ErrDeadlineExceeded})
		stub := &scriptedBase{errs: []error{timedOut}}
		gateway := &Gateway{base: stub}

		require.ErrorIs(t, gateway.invokeService(context.Background(), http.MethodGet, "http://x", nil, nil), os.ErrDeadlineExceeded)
		require.Equal(t, 1, stub.calls, "a timed-out dial should not be repeated")
	})

	t.Run("reports anything that is not a refused connection at once", func(t *testing.T) {
		// A component that answers has answered. Re-dialling past its reply would turn a
		// scenario's real failure into a slow one, and could hide it behind a later success.
		wanted := errors.New("httpx: GET http://127.0.0.1:46383/x: 500 Internal Server Error")
		stub := &scriptedBase{errs: []error{wanted}}
		gateway := &Gateway{base: stub}

		require.ErrorIs(t, gateway.invokeService(context.Background(), http.MethodGet, "http://x", nil, nil), wanted)
		require.Equal(t, 1, stub.calls, "an answered request should not be repeated")
	})
}

func TestManagementEndpointDeleteSweepsAResourceThroughTheManagementAPI(t *testing.T) {
	var method, path, authorization string
	status := http.StatusNoContent
	rest := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		method, path, authorization = r.Method, r.URL.Path, r.Header.Get("Authorization")
		w.WriteHeader(status)
	}))
	t.Cleanup(rest.Close)
	endpoint := managementEndpoint{restURL: rest.URL, version: "1.2.0", authorization: "Basic token"}
	client := httpx.NewClient(httpx.Options{MaxRetries: 1})

	require.NoError(t, endpoint.delete(t.Context(), client, "/llm-proxies", "proxy-1"))
	require.Equal(t, http.MethodDelete, method)
	require.Equal(t, ManagementBasePathForVersion("1.2.0")+"/llm-proxies/proxy-1", path)
	require.Equal(t, "Basic token", authorization)

	status = http.StatusNotFound
	require.NoError(t, endpoint.delete(t.Context(), client, "/llm-proxies", "gone"), "an absent resource is deleted")

	status = http.StatusInternalServerError
	require.Error(t, endpoint.delete(t.Context(), client, "/llm-proxies", "stuck"))
}

func TestManagementEndpointDeleteWaitsForTheControllerOnReleasesWithTheRace(t *testing.T) {
	rest := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(rest.Close)
	var dumps atomic.Int32
	admin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		require.Equal(t, "/api/admin/v0.9/config_dump", r.URL.Path)
		if dumps.Add(1) == 1 {
			_, _ = io.WriteString(w, `{"apis":[{"configuration":{"metadata":{"name":"api-1"}}}]}`)
			return
		}
		_, _ = io.WriteString(w, `{"apis":[]}`)
	}))
	t.Cleanup(admin.Close)
	endpoint := managementEndpoint{restURL: rest.URL, adminURL: admin.URL, version: "1.1.0", authorization: "Basic token"}

	require.NoError(t, endpoint.delete(t.Context(), httpx.NewClient(httpx.Options{MaxRetries: 1}), "/rest-apis", "api-1"))
	require.GreaterOrEqual(t, dumps.Load(), int32(2), "the sweep returned before the controller applied the deletion")
}

// TestGatewaySatisfies holds the scenario-level version guard to the runner tag's rules: a
// release compares on major.minor.patch, and the latest or a source-built gateway is newer
// than every release, so it satisfies only ">" and ">=".
func TestGatewaySatisfies(t *testing.T) {
	topoFor := func(version string, fromSource bool) *frameworkruntime.Topology {
		return &frameworkruntime.Topology{Block: &topology.ResolvedBlock{Components: []topology.ResolvedComponent{
			{Def: &components.Definition{Name: "testbench"}},
			{Def: &components.Definition{Name: "platform-gateway"}, Version: version, BuildFromSource: fromSource},
		}}}
	}
	cases := []struct {
		name       string
		version    string
		fromSource bool
		operator   string
		want       string
		ok         bool
	}{
		{"older release", "1.1.0", false, ">=", "1.2.0", false},
		{"equal release", "1.2.0", false, ">=", "1.2.0", true},
		{"newer release", "1.2.0", false, ">", "1.1.0", true},
		{"four-part tag", "1.2.0.6", false, "==", "1.2.0", true},
		{"less than", "1.1.0", false, "<", "1.2.0", true},
		{"latest is newer", "latest", false, ">", "1.2.0", true},
		{"latest fails a less-than", "latest", false, "<=", "1.2.0", false},
		{"source build is newer", "", true, ">=", "1.2.0", true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ok, err := gatewaySatisfies(topoFor(c.version, c.fromSource), c.operator, c.want)
			require.NoError(t, err)
			require.Equal(t, c.ok, ok)
		})
	}

	_, err := gatewaySatisfies(topoFor("main-abc123", false), ">=", "1.2.0")
	require.Error(t, err, "an unparseable gateway version is an error, never a guess")
	_, err = gatewaySatisfies(topoFor("1.2.0", false), ">=", "1.2")
	require.Error(t, err, "the constraint needs major.minor.patch")
	_, err = gatewaySatisfies(nil, ">=", "1.2.0")
	require.Error(t, err)
	_, err = gatewaySatisfies(&frameworkruntime.Topology{Block: &topology.ResolvedBlock{}}, ">=", "1.2.0")
	require.Error(t, err, "a block without a gateway has no version to check")

	g := &Gateway{topo: topoFor("1.1.0", false)}
	require.ErrorIs(t, g.requireGatewayVersion(context.Background(), ">=", "1.2.0"), godog.ErrSkip)
	require.NoError(t, g.requireGatewayVersion(context.Background(), ">=", "1.1.0"))
}

// fakeMTLSGateway answers the controller, policy engine and Envoy admin reads the mutual TLS
// steps make, from state a test sets.
type fakeMTLSGateway struct {
	mu                sync.Mutex
	pool              map[string][]string // controller and policy engine: name -> certificate PEMs
	engineOmits       string
	attachesMTLSAuth  bool
	controllerVersion string
	engineVersion     string
	listenerNamesCA   bool
	listenerWarming   bool
	secret            []byte
	clusterWarming    bool
	uploadStatus      int
	uploads           []map[string]any
	extraCerts        []map[string]any
	deletedIDs        []string
	deleteStatus      int
	engineCountDelta  int
	controllerStatus  int
}

func (f *fakeMTLSGateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if r.Header.Get("Authorization") != BasicAuthHeader("admin", "secret") {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	write := func(v any) { _ = json.NewEncoder(w).Encode(v) }
	switch {
	case r.URL.Path == "/api/management/v1/certificates" && r.Method == http.MethodPost:
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		f.uploads = append(f.uploads, body)
		w.WriteHeader(f.uploadStatus)
		write(map[string]string{"id": "cert-1"})
	case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/api/management/v1/certificates/"):
		f.deletedIDs = append(f.deletedIDs, strings.TrimPrefix(r.URL.Path, "/api/management/v1/certificates/"))
		if f.deleteStatus != 0 {
			w.WriteHeader(f.deleteStatus)
		}
		write(map[string]string{"status": "success"})
	case r.URL.Path == "/api/management/v1/certificates" && f.controllerStatus != 0:
		w.WriteHeader(f.controllerStatus)
	case r.URL.Path == "/api/management/v1/certificates":
		var certs []map[string]any
		for _, name := range sortedKeys(f.pool) {
			certs = append(certs, map[string]any{"name": name, "role": "client", "count": len(f.pool[name])})
		}
		certs = append(certs, f.extraCerts...)
		write(map[string]any{"certificates": certs})
	case r.URL.Path == "/api/admin/v1/xds_sync_status":
		write(map[string]string{"policy_chain_version": f.controllerVersion})
	case r.URL.Path == "/api/admin/v1/config_dump":
		var policies []map[string]string
		if f.attachesMTLSAuth {
			policies = []map[string]string{{"name": "mtls-auth"}}
		}
		write(map[string]any{"apis": []any{map[string]any{"configuration": map[string]any{
			"spec": map[string]any{"operations": []any{map[string]any{"policies": policies}}},
		}}}})
	case r.URL.Path == "/xds_sync_status":
		write(map[string]string{"policy_chain_version": f.engineVersion})
	case r.URL.Path == "/config_dump" && r.URL.Query().Get("resource") == "":
		var resources []any
		for name, certs := range f.pool {
			if name != f.engineOmits {
				held := append([]string(nil), certs...)
				for i := 0; i < f.engineCountDelta; i++ {
					held = append(held, certs[0])
				}
				resources = append(resources, map[string]any{"id": name, "resource": map[string]any{"certificates": held, "role": "client"}})
			}
		}
		write(map[string]any{"lazy_resources": map[string]any{"resources_by_type": map[string]any{clientAuthorityResourceType: resources}}})
	case r.URL.Query().Get("resource") == "dynamic_listeners":
		listener := map[string]any{"name": "https", "active_state": map[string]any{"listener": map[string]any{}}}
		if f.listenerNamesCA {
			listener["active_state"] = map[string]any{"listener": map[string]any{"name": downstreamClientCASecret}}
		}
		if f.listenerWarming {
			listener["warming_state"] = map[string]any{"version_info": "2"}
		}
		write(map[string]any{"configs": []any{listener}})
	case r.URL.Query().Get("resource") == "dynamic_active_secrets":
		var configs []any
		if f.secret != nil {
			configs = append(configs, map[string]any{"name": downstreamClientCASecret, "secret": map[string]any{
				"validation_context": map[string]any{"trusted_ca": map[string]any{"inline_bytes": f.secret}},
			}})
		}
		write(map[string]any{"configs": configs})
	case r.URL.Query().Get("resource") == "dynamic_warming_clusters":
		var configs []any
		if f.clusterWarming {
			configs = append(configs, map[string]any{"cluster": map[string]string{"name": "backend"}})
		}
		write(map[string]any{"configs": configs})
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

// consistentMTLSGateway holds one pooled authority, attached by an API, applied everywhere.
func consistentMTLSGateway(t *testing.T) *fakeMTLSGateway {
	t.Helper()
	caA := mtlsFixture(t, "ca-a")
	return &fakeMTLSGateway{
		pool:              map[string][]string{"pool-a": {string(caA.CertPEM)}},
		attachesMTLSAuth:  true,
		controllerVersion: "7", engineVersion: "7",
		listenerNamesCA: true,
		secret:          caA.CertPEM,
		uploadStatus:    http.StatusCreated,
	}
}

func mtlsFixture(t *testing.T, name string) *testpki.Fixture {
	t.Helper()
	set, err := testpki.Default()
	require.NoError(t, err)
	fixture, err := set.Get(name)
	require.NoError(t, err)
	return fixture
}

// mtlsGatewayUnderTest serves fake on every plain endpoint and https on the HTTPS endpoint.
func mtlsGatewayUnderTest(t *testing.T, fake http.Handler, https *httptest.Server) (*Gateway, context.Context) {
	t.Helper()
	plain := httptest.NewServer(fake)
	t.Cleanup(plain.Close)
	port := func(raw string) int {
		parsed, err := url.Parse(raw)
		require.NoError(t, err)
		p, err := strconv.Atoi(parsed.Port())
		require.NoError(t, err)
		return p
	}
	mapped := map[int]int{9090: port(plain.URL), 9092: port(plain.URL), 9002: port(plain.URL), 9901: port(plain.URL)}
	if https != nil {
		mapped[8443] = port(https.URL)
	}
	definition := &components.Definition{
		Name: "platform-gateway", Alias: "platform-gateway",
		Endpoints: []components.Endpoint{
			{Name: "rest", Port: 9090, Scheme: "http"},
			{Name: "admin", Port: 9092, Scheme: "http"},
			{Name: "policy-admin", Port: 9002, Scheme: "http"},
			{Name: "envoy-admin", Port: 9901, Scheme: "http"},
			{Name: "https", Port: 8443, Scheme: "https"},
		},
	}
	instance, err := components.NewInstance(definition, 0, 1, "127.0.0.1", mapped)
	require.NoError(t, err)
	instances := components.NewSet()
	require.NoError(t, instances.Add(instance))

	shared := tcontext.NewShared("block")
	shared.Set(frameworkruntime.KeyAdminUser, "admin")
	shared.Set(frameworkruntime.KeyAdminPass, "secret")
	ctx := tcontext.WithLocal(tcontext.WithShared(context.Background(), shared), tcontext.NewLocal("runner"))
	require.NoError(t, cleanup.Install(ctx, cleanup.NewRegistry(nil)))
	client := httpx.NewClient(httpx.Options{Timeout: 5 * time.Second})
	return &Gateway{topo: &frameworkruntime.Topology{Instances: instances}, funnel: httpx.NewFunnel(client, 0, time.Millisecond), base: stubBase{}}, ctx
}

// stubBase supplies admin credentials as the scenario's headers, no Host override, and a
// data plane at dataPlane.
type stubBase struct {
	Base
	dataPlane string
}

func (b stubBase) GatewayURL(path string) (string, error) { return b.dataPlane + path, nil }

func (stubBase) ScenarioHeaders(context.Context) map[string]string {
	return map[string]string{"Authorization": BasicAuthHeader("admin", "secret")}
}

func (stubBase) RequestHost(context.Context) string { return "" }

func TestParsePresentation(t *testing.T) {
	for phrase, want := range map[string]presentation{
		`with no client certificate`:                                         {},
		`with client certificate "client-valid"`:                             {fixture: "client-valid"},
		`with client certificate "client-via-intermediate" and its chain`:    {fixture: "client-via-intermediate", withChain: true},
		`with client certificate "client-valid" on a resumable TLS session`:  {fixture: "client-valid", resumable: true},
		`on a new connection from the same TLS session cache`:                {reuseSession: true},
		`with client certificate "client-valid" and bearer token "${CTX:t}"`: {fixture: "client-valid", bearer: "${CTX:t}"},
		`with no client certificate and bearer token "abc"`:                  {bearer: "abc"},
		`with client certificate "edge-lb" and header "X-WSO2-CLIENT-CERTIFICATE" carrying certificate "client-valid"`: {
			fixture: "edge-lb",
			relayed: relayedCertificate{header: "X-WSO2-CLIENT-CERTIFICATE", fixture: "client-valid"},
		},
		`with client certificate "edge-lb" and header "X-WSO2-CLIENT-CERTIFICATE" carrying certificate "client-valid" encoded as "base64"`: {
			fixture: "edge-lb",
			relayed: relayedCertificate{header: "X-WSO2-CLIENT-CERTIFICATE", fixture: "client-valid", encoding: "base64"},
		},
		`with no client certificate and header "X-WSO2-CLIENT-CERTIFICATE" carrying certificate "client-valid" encoded as "pem" and bearer token "abc"`: {
			bearer:  "abc",
			relayed: relayedCertificate{header: "X-WSO2-CLIENT-CERTIFICATE", fixture: "client-valid", encoding: "pem"},
		},
	} {
		got, err := parsePresentation(phrase)
		require.NoError(t, err, phrase)
		require.Equal(t, want, got, phrase)
	}
	for _, phrase := range []string{``, `with client certificate ""`, `with a certificate "x"`, `with no client certificate and its chain`} {
		_, err := parsePresentation(phrase)
		require.Error(t, err, phrase)
	}
}

// outcome classifies an observation: "" satisfied, "tolerated" polled through, "fail" fatal.
func outcome(err error) string {
	switch {
	case err == nil:
		return ""
	case retry.IsTransient(err):
		return "tolerated"
	default:
		return "fail"
	}
}

func TestObserveGatewayApplied(t *testing.T) {
	for _, tc := range []struct {
		name    string
		shape   func(*fakeMTLSGateway)
		outcome string
		message string
	}{
		{name: "applied everywhere", shape: func(*fakeMTLSGateway) {}},
		{name: "empty pool and a listener that does not ask", shape: func(f *fakeMTLSGateway) {
			f.pool, f.listenerNamesCA, f.secret = map[string][]string{}, false, nil
		}},
		{name: "policy chain versions are left to the policy snapshot wait", shape: func(f *fakeMTLSGateway) { f.engineVersion = "6" }},
		{name: "policy engine lags the pool", shape: func(f *fakeMTLSGateway) { f.engineOmits = "pool-a" },
			outcome: "tolerated", message: `the policy engine does not hold client authority "pool-a" yet`},
		{name: "listener still warming", shape: func(f *fakeMTLSGateway) { f.listenerWarming = true },
			outcome: "tolerated", message: "Envoy listeners [https] are still warming"},
		{name: "listener asks although no API attaches mtls-auth", shape: func(f *fakeMTLSGateway) { f.attachesMTLSAuth = false },
			outcome: "tolerated", message: "the HTTPS listener requests a client certificate: true, the controller's configuration requires false"},
		{name: "listener does not ask yet", shape: func(f *fakeMTLSGateway) { f.listenerNamesCA = false },
			outcome: "tolerated", message: "the HTTPS listener requests a client certificate: false, the controller's configuration requires true"},
		{name: "secret not served", shape: func(f *fakeMTLSGateway) { f.secret = nil },
			outcome: "tolerated", message: "Envoy serves no downstream_client_ca secret yet"},
		{name: "secret holds another authority", shape: func(f *fakeMTLSGateway) { f.secret = mtlsFixture(t, "ca-b").CertPEM },
			outcome: "tolerated", message: "Envoy's downstream_client_ca holds"},
		{name: "cluster still warming", shape: func(f *fakeMTLSGateway) { f.clusterWarming = true },
			outcome: "tolerated", message: "Envoy clusters [backend] are still warming"},
		{name: "policy engine holds another certificate count", shape: func(f *fakeMTLSGateway) { f.engineCountDelta = 1 },
			outcome: "fail", message: `the policy engine holds "pool-a" with role "client" and 2 certificates, the controller with role "client" and 1`},
		{name: "controller rejects the admin", shape: func(f *fakeMTLSGateway) { f.controllerStatus = http.StatusForbidden },
			outcome: "fail", message: "-> 403"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fake := consistentMTLSGateway(t)
			tc.shape(fake)
			g, ctx := mtlsGatewayUnderTest(t, fake, nil)
			err := g.observeGatewayApplied(ctx)
			require.Equal(t, tc.outcome, outcome(err), "%v", err)
			if tc.message != "" {
				require.ErrorContains(t, err, tc.message)
			}
		})
	}
}

func TestAwaitGatewayAppliedFailsAtOnceOnAContradiction(t *testing.T) {
	fake := consistentMTLSGateway(t)
	fake.engineCountDelta = 1
	g, ctx := mtlsGatewayUnderTest(t, fake, nil)
	started := time.Now()
	require.ErrorContains(t, g.awaitGatewayApplied(ctx), "non-retryable")
	require.Less(t, time.Since(started), 5*time.Second)
}

func TestReadJSONToleratesOnlyAnUnreadyComponent(t *testing.T) {
	for status, want := range map[int]string{http.StatusServiceUnavailable: "tolerated", http.StatusUnauthorized: "fail", http.StatusInternalServerError: "fail", http.StatusNotFound: "fail"} {
		g, ctx := mtlsGatewayUnderTest(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(status)
			_, _ = w.Write([]byte(`{"error":"x"}`))
		}), nil)
		var out map[string]any
		err := g.readJSON(ctx, "policy-engine", "/config_dump", &out)
		require.Equal(t, want, outcome(err), "status %d: %v", status, err)
		require.ErrorContains(t, err, strconv.Itoa(status))
	}
	g, ctx := mtlsGatewayUnderTest(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`not json`))
	}), nil)
	var out map[string]any
	require.Equal(t, "fail", outcome(g.readJSON(ctx, "policy-engine", "/config_dump", &out)))
}

func TestPolicySyncObserve(t *testing.T) {
	for _, tc := range []struct {
		sync     policySync
		baseline string
		want     string
	}{
		{sync: policySync{controller: "8", engine: "8"}, baseline: "7", want: ""},
		{sync: policySync{controller: "8", engine: "8"}, baseline: "", want: ""},
		{sync: policySync{controller: "7", engine: "7"}, baseline: "7", want: "tolerated"},
		{sync: policySync{controller: "8", engine: "7"}, baseline: "7", want: "tolerated"},
		{sync: policySync{controller: "8", engine: "9"}, baseline: "7", want: "fail"},
		{sync: policySync{controller: "", engine: "9"}, baseline: "", want: "fail"},
		{sync: policySync{controller: "b", engine: "a"}, baseline: "", want: "tolerated"},
	} {
		require.Equal(t, tc.want, outcome(tc.sync.observe(tc.baseline)), "%s past %q", tc.sync, tc.baseline)
	}
}

func TestRequireCleanGatewayNamesALeftoverAuthority(t *testing.T) {
	g, ctx := mtlsGatewayUnderTest(t, consistentMTLSGateway(t), nil)
	err := g.requireCleanGateway(ctx)
	require.ErrorContains(t, err, "the gateway still holds client authorities [pool-a] from an earlier scenario")
}

func TestPolicySnapshotSyncMovesPastTheBaselineAndForgetsIt(t *testing.T) {
	fake := consistentMTLSGateway(t)
	g, ctx := mtlsGatewayUnderTest(t, fake, nil)
	require.NoError(t, tcontext.Set(ctx, keyMTLSScenario, true))
	require.NoError(t, g.beforeAPIMutation(ctx))
	baseline, _ := tcontext.Get(ctx, keyPolicyBaseline)
	require.Equal(t, "7", baseline)

	fake.mu.Lock()
	fake.controllerVersion, fake.engineVersion = "8", "8"
	fake.mu.Unlock()
	require.NoError(t, g.awaitPolicySnapshotSync(ctx))
	require.False(t, tcontext.Contains(ctx, keyPolicyBaseline))

	require.NoError(t, tcontext.Set(ctx, keyMTLSScenario, false))
	require.NoError(t, g.beforeAPIMutation(ctx))
	require.False(t, tcontext.Contains(ctx, keyPolicyBaseline))
}

func TestUploadFixturesRegistersAnAcceptedCertificate(t *testing.T) {
	fake := consistentMTLSGateway(t)
	g, ctx := mtlsGatewayUnderTest(t, fake, nil)
	require.NoError(t, stepscommon.GenerateResourceAndStore(ctx, "pool-a", "poolA"))

	require.ErrorContains(t, g.poolCertificateFixtures(ctx, "ca-a", "literal-name", "downstream"), "is not generated")
	require.ErrorContains(t, g.poolCertificateFixtures(ctx, "no-such-fixture", "${CTX:poolA}", "downstream"), "unknown fixture")
	require.NoError(t, g.poolCertificateFixtures(ctx, "ca-a-intermediate,ca-a", "${CTX:poolA}", "downstream"))

	name, err := stepscommon.StoredValue(ctx, "poolA")
	require.NoError(t, err)
	require.Len(t, fake.uploads, 1)
	require.Equal(t, name, fake.uploads[0]["name"])
	require.Equal(t, "downstream", fake.uploads[0]["usage"])
	require.Equal(t, string(mtlsFixture(t, "ca-a-intermediate").CertPEM)+"\n"+string(mtlsFixture(t, "ca-a").CertPEM),
		fake.uploads[0]["certificate"])
	registry, err := cleanup.Of(ctx)
	require.NoError(t, err)
	pending := registry.Pending()
	require.Len(t, pending, 1)
	require.Equal(t, cleanup.KindCertificate.Name, pending[0].Kind.Name)
	require.Equal(t, "cert-1", pending[0].ID)
}

func TestARejectedUploadIsPublishedAndNotRegistered(t *testing.T) {
	fake := consistentMTLSGateway(t)
	fake.uploadStatus = http.StatusConflict
	g, ctx := mtlsGatewayUnderTest(t, fake, nil)
	require.NoError(t, stepscommon.GenerateResourceAndStore(ctx, "pool-a", "poolA"))

	require.NoError(t, g.uploadCertificateFixtures(ctx, "ca-a", "${CTX:poolA}", ""))
	_, hasUsage := fake.uploads[0]["usage"]
	require.False(t, hasUsage)
	published, err := httpx.Published(ctx)
	require.NoError(t, err)
	require.Equal(t, http.StatusConflict, published.StatusCode)
	registry, err := cleanup.Of(ctx)
	require.NoError(t, err)
	require.Empty(t, registry.Pending())
	require.ErrorContains(t, g.poolCertificateFixtures(ctx, "ca-a", "${CTX:poolA}", "downstream"), "status 201")
}

func TestSendHTTPSPresentsTheFixtureAndPublishesTheHandshake(t *testing.T) {
	var authorization atomic.Value
	https := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		authorization.Store(r.Header.Get("Authorization"))
		subject := "none"
		if len(r.TLS.PeerCertificates) > 0 {
			subject = r.TLS.PeerCertificates[0].Subject.CommonName + "/" + strconv.Itoa(len(r.TLS.PeerCertificates))
		}
		_, _ = w.Write([]byte(subject))
	}))
	https.TLS = &tls.Config{ClientAuth: tls.RequestClientCert}
	https.StartTLS()
	t.Cleanup(https.Close)
	g, ctx := mtlsGatewayUnderTest(t, consistentMTLSGateway(t), https)
	require.NoError(t, tcontext.Set(ctx, "token", "abc"))

	require.NoError(t, g.sendHTTPS(ctx, "get", "/anything", `with client certificate "client-via-intermediate" and its chain and bearer token "${CTX:token}"`))
	published, err := httpx.Published(ctx)
	require.NoError(t, err)
	require.Equal(t, "client-via-intermediate/2", published.Text())
	require.Equal(t, "Bearer abc", authorization.Load())
	require.True(t, published.TLS.ClientCertificateRequested)
	require.Equal(t, gatewaySNI, published.TLS.ServerName)
	require.NoError(t, g.fullTLSHandshake(ctx))

	require.NoError(t, g.sendHTTPS(ctx, "GET", "anything", "with no client certificate"))
	published, err = httpx.Published(ctx)
	require.NoError(t, err)
	require.Equal(t, "none", published.Text())
	require.Equal(t, BasicAuthHeader("admin", "secret"), authorization.Load())

	require.ErrorContains(t, g.sendHTTPS(ctx, "GET", "/anything", "on a new connection from the same TLS session cache"),
		"send a request on a resumable TLS session first")
	require.NoError(t, g.sendHTTPS(ctx, "GET", "/anything", `with client certificate "client-valid" on a resumable TLS session`))
	require.NoError(t, g.sendHTTPS(ctx, "GET", "/anything", "on a new connection from the same TLS session cache"))
	published, err = httpx.Published(ctx)
	require.NoError(t, err)
	require.Equal(t, "client-valid/1", published.Text())
	require.ErrorContains(t, g.sendHTTPS(ctx, "GET", "/anything", "with a certificate"), "unknown HTTPS request phrasing")
}

func TestFullTLSHandshakeRejectsResumedAndPlainResponses(t *testing.T) {
	g, ctx := mtlsGatewayUnderTest(t, consistentMTLSGateway(t), nil)
	funnel := httpx.NewFunnel(httpx.NewClient(httpx.Options{}), 0, time.Millisecond)
	require.NoError(t, funnel.Publish(ctx, &httpx.Response{StatusCode: 200, TLS: &httpx.TLSState{DidResume: true}}))
	require.ErrorContains(t, g.fullTLSHandshake(ctx), "resumed the cached TLS session")
	require.NoError(t, funnel.Publish(ctx, &httpx.Response{StatusCode: 200}))
	require.ErrorContains(t, g.fullTLSHandshake(ctx), "did not arrive over an HTTPS request step")
}

func TestMTLSHelpers(t *testing.T) {
	require.True(t, hasTag([]string{"@a", "@mtls"}, tagMTLS))
	require.False(t, hasTag(nil, tagMTLS))

	caA, caB := mtlsFixture(t, "ca-a"), mtlsFixture(t, "ca-b")
	bundle := append(append(append([]byte{}, caA.CertPEM...), mtlsFixture(t, "client-valid").KeyPEM...), caB.CertPEM...)
	require.Equal(t, []string{caA.Thumbprint, caB.Thumbprint}, pemThumbprints(bundle))
	require.Empty(t, pemThumbprints(nil))

	require.True(t, sameSet(map[string]bool{"a": true}, map[string]bool{"a": true}))
	require.False(t, sameSet(map[string]bool{"a": true}, map[string]bool{"b": true}))
	require.False(t, sameSet(map[string]bool{"a": true}, map[string]bool{}))
	require.Equal(t, []string{"a", "b"}, sortedKeys(map[string]int{"b": 1, "a": 2}))

	want := map[string]clientAuthority{"a": {role: "client", count: 1}}
	require.NoError(t, compareClientAuthorities(want, map[string]clientAuthority{"a": {role: "client", count: 1}}))
	relay := compareClientAuthorities(want, map[string]clientAuthority{"a": {role: "relay", count: 1}})
	require.Equal(t, "fail", outcome(relay))
	require.ErrorContains(t, relay, `with role "relay"`)
	removed := compareClientAuthorities(map[string]clientAuthority{}, want)
	require.Equal(t, "tolerated", outcome(removed))
	require.ErrorContains(t, removed, `still holds removed client authority "a"`)
	require.Equal(t, "fixture.client-valid.thumbprint", fixtureThumbprintKey("client-valid"))
}

// scriptedDataPlane answers each request with the next reply, repeating the last one.
type scriptedDataPlane struct {
	mu      sync.Mutex
	replies []scriptedReply
	served  int
}

type scriptedReply struct {
	status   int
	upstream bool
	body     string
}

func (d *scriptedDataPlane) ServeHTTP(w http.ResponseWriter, _ *http.Request) {
	d.mu.Lock()
	reply := d.replies[min(d.served, len(d.replies)-1)]
	d.served++
	d.mu.Unlock()
	if reply.upstream {
		w.Header().Set(headerUpstreamServiceTime, "3")
	}
	w.WriteHeader(reply.status)
	_, _ = w.Write([]byte(reply.body))
}

func TestSendUntilRouteAnswers(t *testing.T) {
	noRoute := scriptedReply{status: http.StatusNotFound, body: noRouteBody}
	warming := scriptedReply{status: http.StatusServiceUnavailable, body: "no healthy upstream"}
	policyChainMissing := scriptedReply{status: http.StatusInternalServerError, body: policyChainMissingBody}
	for _, tc := range []struct {
		name    string
		want    int
		replies []scriptedReply
		err     string
		served  int
	}{
		{name: "200 after no route and a warming upstream", want: 200,
			replies: []scriptedReply{noRoute, warming, {status: 200, upstream: true}}, served: 3},
		{name: "401 after no route", want: 401, replies: []scriptedReply{noRoute, {status: 401}}, served: 2},
		{name: "a 200 while waiting for a rejection fails at once", want: 401,
			replies: []scriptedReply{noRoute, {status: 200, upstream: true}}, err: "expected 401 once the route is live", served: 2},
		{name: "a warming upstream is no rejection", want: 401, replies: []scriptedReply{warming}, err: "got GET", served: 1},
		{name: "a backend 404 fails at once", want: 200,
			replies: []scriptedReply{{status: 404, upstream: true, body: "not here"}}, err: "not here", served: 1},
		{name: "a 404 with another body fails at once", want: 401,
			replies: []scriptedReply{{status: 404, body: "gone"}}, err: "gone", served: 1},
		{name: "a 403 fails at once", want: 200, replies: []scriptedReply{{status: 403}}, err: "-> 403", served: 1},
		{name: "503 after no route", want: 503, replies: []scriptedReply{noRoute, warming}, served: 2},
		{name: "a 200 while waiting for an unreachable upstream fails at once", want: 503,
			replies: []scriptedReply{noRoute, {status: 200, upstream: true}}, err: "expected 503 once the route is live", served: 2},
		{name: "200 after the policy chain is missing", want: 200,
			replies: []scriptedReply{noRoute, policyChainMissing, {status: 200, upstream: true}}, served: 3},
		{name: "401 after the policy chain is missing", want: 401, replies: []scriptedReply{policyChainMissing, {status: 401}}, served: 2},
		{name: "a 500 with another body fails at once", want: 200,
			replies: []scriptedReply{{status: 500, body: `{"error":"boom"}`}}, err: "boom", served: 1},
		{name: "a 500 from the upstream fails at once", want: 200,
			replies: []scriptedReply{{status: 500, upstream: true, body: policyChainMissingBody}}, err: "-> 500", served: 1},
		{name: "a 500 fails at once", want: 200, replies: []scriptedReply{{status: 500, upstream: true}}, err: "-> 500", served: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dataPlane := &scriptedDataPlane{replies: tc.replies}
			server := httptest.NewServer(dataPlane)
			t.Cleanup(server.Close)
			g, ctx := mtlsGatewayUnderTest(t, consistentMTLSGateway(t), nil)
			g.base = stubBase{dataPlane: server.URL}

			err := g.sendUntilRouteAnswers(ctx, "get", "/anything", tc.want)
			if tc.err == "" {
				require.NoError(t, err)
				published, pubErr := httpx.Published(ctx)
				require.NoError(t, pubErr)
				require.Equal(t, tc.want, published.StatusCode)
			} else {
				require.ErrorContains(t, err, tc.err)
				require.ErrorContains(t, err, "non-retryable")
			}
			require.Equal(t, tc.served, dataPlane.served)
		})
	}
	g, ctx := mtlsGatewayUnderTest(t, consistentMTLSGateway(t), nil)
	require.ErrorContains(t, g.sendUntilRouteAnswers(ctx, "GET", "/x", 404), "supports status 200, 401 or 503")
}

func TestRelayedCertificateValue(t *testing.T) {
	fixture := mtlsFixture(t, "client-valid")
	urlValue, err := (&relayedCertificate{fixture: "client-valid"}).value()
	require.NoError(t, err)
	require.Equal(t, url.PathEscape(string(fixture.CertPEM)), urlValue)

	pemValue, err := (&relayedCertificate{fixture: "client-valid", encoding: relayEncodingPEM}).value()
	require.NoError(t, err)
	require.Equal(t, strings.ReplaceAll(string(fixture.CertPEM), "\n", " "), pemValue)
	require.NotContains(t, pemValue, "\n")

	encoded, err := (&relayedCertificate{fixture: "client-valid", encoding: relayEncodingBase64}).value()
	require.NoError(t, err)
	raw, err := base64.StdEncoding.DecodeString(encoded)
	require.NoError(t, err)
	require.Equal(t, fixture.Certificate.Raw, raw)

	_, err = (&relayedCertificate{fixture: "client-valid", encoding: "der"}).value()
	require.ErrorContains(t, err, `unknown certificate header encoding "der"`)
	_, err = (&relayedCertificate{fixture: "missing"}).value()
	require.ErrorContains(t, err, "unknown fixture")
}

func TestSendHTTPSRelaysACertificateHeader(t *testing.T) {
	var got atomic.Value
	https := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got.Store(r.Header.Get("X-WSO2-CLIENT-CERTIFICATE"))
		w.WriteHeader(http.StatusOK)
	}))
	https.TLS = &tls.Config{ClientAuth: tls.RequestClientCert}
	https.StartTLS()
	t.Cleanup(https.Close)
	g, ctx := mtlsGatewayUnderTest(t, consistentMTLSGateway(t), https)

	phrase := `with client certificate "edge-lb" and header "X-WSO2-CLIENT-CERTIFICATE" carrying certificate "client-valid" encoded as "pem"`
	require.NoError(t, g.sendHTTPS(ctx, "GET", "/anything", phrase))
	header, _ := got.Load().(string)
	require.Contains(t, header, "BEGIN CERTIFICATE")
	require.NotContains(t, header, "\n")

	require.ErrorContains(t, g.sendHTTPS(ctx, "GET", "/anything",
		`with client certificate "edge-lb" and header "X-WSO2-CLIENT-CERTIFICATE" carrying certificate "client-valid" encoded as "der"`),
		`unknown certificate header encoding "der"`)
}

func TestForwardedCertificateNames(t *testing.T) {
	valid := mtlsFixture(t, "client-valid")
	other := mtlsFixture(t, "client-wrong-ca")
	xfcc := fmt.Sprintf(`Hash=%s;Subject="CN=client-valid",Hash=%s;Subject="CN=client-wrong-ca"`, valid.Thumbprint, other.Thumbprint)
	g, ctx := mtlsGatewayUnderTest(t, consistentMTLSGateway(t), nil)
	publish := func(value any) {
		t.Helper()
		body, err := json.Marshal(map[string]any{"headers": map[string]any{"X-Forwarded-Client-Cert": value}})
		require.NoError(t, err)
		require.NoError(t, g.funnel.Publish(ctx, &httpx.Response{StatusCode: 200, Body: body}))
	}

	publish(xfcc)
	require.NoError(t, g.forwardedCertificateNames(ctx, "name", "client-valid"))
	require.ErrorContains(t, g.forwardedCertificateNames(ctx, "not name", "client-wrong-ca"), "not to name")
	require.NoError(t, g.forwardedCertificateNames(ctx, "not name", "edge-lb"))

	secondOnly := fmt.Sprintf(`Hash=%s;Subject="CN=client-wrong-ca",Hash=%s;Subject="CN=client-valid"`, other.Thumbprint, valid.Thumbprint)
	publish([]any{secondOnly})
	require.ErrorContains(t, g.forwardedCertificateNames(ctx, "name", "client-valid"), "Hash")
	require.ErrorContains(t, g.forwardedCertificateNames(ctx, "not name", "client-valid"), "not to name")

	publish("")
	require.ErrorContains(t, g.forwardedCertificateNames(ctx, "name", "client-valid"), "got none")
	require.NoError(t, g.forwardedCertificateNames(ctx, "not name", "client-valid"))
}

func TestCertificateUploadOptions(t *testing.T) {
	fake := consistentMTLSGateway(t)
	g, ctx := mtlsGatewayUnderTest(t, fake, nil)
	require.NoError(t, stepscommon.GenerateResourceAndStore(ctx, "relay-edge-lb", "edgeLB"))

	require.NoError(t, g.uploadFixtureWithRole(ctx, "edge-lb-ca", "${CTX:edgeLB}", "downstream", "relay", ""))
	require.Equal(t, "relay", fake.uploads[0]["role"])
	require.Equal(t, "downstream", fake.uploads[0]["usage"])
	_, hasMatch := fake.uploads[0]["match"]
	require.False(t, hasMatch)
	_, hasKey := fake.uploads[0]["privateKey"]
	require.False(t, hasKey)

	require.NoError(t, g.uploadFixtureWithRole(ctx, "corp-ca", "${CTX:edgeLB}", "downstream", "relay", "lb.corp.test"))
	match, ok := fake.uploads[1]["match"].(map[string]any)
	require.True(t, ok)
	require.Equal(t, []any{"lb.corp.test"}, match["dnsSANs"])

	require.NoError(t, g.storeIdentity(ctx, "gw-identity-a", "${CTX:edgeLB}"))
	require.Equal(t, "identity", fake.uploads[2]["usage"])
	require.Contains(t, fake.uploads[2]["privateKey"], "PRIVATE KEY")
	require.Contains(t, fake.uploads[2]["certificate"], "BEGIN CERTIFICATE")
	registry, err := cleanup.Of(ctx)
	require.NoError(t, err)
	require.Len(t, registry.Pending(), 1)
	require.Equal(t, "cert-1", registry.Pending()[0].ID)

	fake.uploadStatus = http.StatusBadRequest
	require.ErrorContains(t, g.storeIdentity(ctx, "gw-identity-a", "${CTX:edgeLB}"), "status 201")
}

func TestDeleteCertificateNamed(t *testing.T) {
	fake := consistentMTLSGateway(t)
	g, ctx := mtlsGatewayUnderTest(t, fake, nil)
	require.NoError(t, stepscommon.GenerateResourceAndStore(ctx, "relay-edge-lb", "edgeLB"))
	require.NoError(t, stepscommon.GenerateResourceAndStore(ctx, "missing-cert", "missing"))
	name, err := stepscommon.StoredValue(ctx, "edgeLB")
	require.NoError(t, err)
	fake.extraCerts = []map[string]any{{"id": "cert-9", "name": name}}

	require.NoError(t, g.deleteCertificateNamed(ctx, "${CTX:edgeLB}"))
	require.Equal(t, []string{"cert-9"}, fake.deletedIDs)
	published, err := httpx.Published(ctx)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, published.StatusCode)

	require.NoError(t, g.poolCertificateFixtures(ctx, "edge-lb-ca", "${CTX:edgeLB}", "downstream"))
	registry, err := cleanup.Of(ctx)
	require.NoError(t, err)
	require.Equal(t, "cert-1", registry.Pending()[0].ID)
	fake.deleteStatus = http.StatusConflict
	fake.extraCerts = []map[string]any{{"id": "cert-1", "name": name}}
	require.NoError(t, g.deleteCertificateNamed(ctx, "${CTX:edgeLB}"))
	require.Equal(t, http.StatusConflict, mustPublished(t, ctx).StatusCode)
	require.Equal(t, "cert-1", registry.Pending()[0].ID)

	started := time.Now()
	err = g.deleteCertificateNamed(ctx, "${CTX:missing}")
	require.ErrorContains(t, err, "no certificate named")
	require.Less(t, time.Since(started), 5*time.Second)
}

func mustPublished(t *testing.T, ctx context.Context) *httpx.Response {
	t.Helper()
	resp, err := httpx.Published(ctx)
	require.NoError(t, err)
	return resp
}

func TestValidationErrorAndMetricText(t *testing.T) {
	g, ctx := mtlsGatewayUnderTest(t, consistentMTLSGateway(t), nil)
	require.NoError(t, stepscommon.GenerateResourceAndStore(ctx, "relay-edge-lb", "edgeLB"))
	name, err := stepscommon.StoredValue(ctx, "edgeLB")
	require.NoError(t, err)
	body := `{"errors":[{"field":"spec.policies[0].params.accept[0].ca","message":"` + name + ` is a relay (front proxy) entry and cannot be accepted as a client"}]}`
	require.NoError(t, g.funnel.Publish(ctx, &httpx.Response{StatusCode: 400, Body: []byte(body)}))
	require.NoError(t, validationErrorListed(ctx, "spec.policies[0].params.accept[0].ca", "with message",
		"${CTX:edgeLB} is a relay (front proxy) entry and cannot be accepted as a client"))
	require.ErrorContains(t, validationErrorListed(ctx, "spec.policies[0].params.accept[0].ca", "with message", "other"), "no validation error")

	require.NoError(t, g.funnel.Publish(ctx, &httpx.Response{StatusCode: 200, Body: []byte("policy_executions_total 1\n")}))
	require.NoError(t, g.responseOmitsMetric(ctx, "mtls_auth_"))
	require.NoError(t, g.funnel.Publish(ctx, &httpx.Response{StatusCode: 200, Body: []byte("# TYPE mtls_auth_total counter\n")}))
	require.ErrorContains(t, g.responseOmitsMetric(ctx, `mtls_auth_`), `has the metric "mtls_auth_total"`)
}

func TestObservabilityHelpers(t *testing.T) {
	valid := mtlsFixture(t, "client-valid")
	require.Equal(t, "urn:partner-a:payments", certificateSubjectIdentity(valid.Certificate))
	require.Equal(t, "edge-lb.internal", certificateSubjectIdentity(mtlsFixture(t, "edge-lb").Certificate))
	require.Contains(t, certificateSubjectIdentity(mtlsFixture(t, "client-no-san").Certificate), "CN=client-no-san")

	labels, err := parseLabels(`{policy_name="mtls-auth",status="denied"}`)
	require.NoError(t, err)
	require.Equal(t, map[string]string{"policy_name": "mtls-auth", "status": "denied"}, labels)
	_, err = parseLabels(`{usage=downstream}`)
	require.Error(t, err)
	_, err = parseLabels(`{usage="downstream",usage="upstream"}`)
	require.ErrorContains(t, err, "appears twice")

	samples := parseSamples("# HELP gateway_controller_certificates_total\ngateway_controller_certificates_total{usage=\"downstream\"} 2\n")
	require.Len(t, samples, 1)
	require.Equal(t, "gateway_controller_certificates_total", samples[0].name)
	require.Equal(t, "downstream", samples[0].labels["usage"])
	require.Equal(t, "2", samples[0].value)

	line := `{"path":"/obs/v1/anything","peerSubj":"CN=client-valid","peerFp":"` + valid.Thumbprint + `"}`
	expectations := []logExpectation{{describe: "subject", shownIn: func(s string) bool { return strings.Contains(s, `"peerSubj":"CN=client-valid"`) }}}
	require.NoError(t, observeAccessLogLine("noise\n"+line, "/obs/v1/anything", expectations))
	require.Equal(t, "tolerated", outcome(observeAccessLogLine("no line yet", "/obs/v1/anything", expectations)))
	wrong := observeAccessLogLine(line, "/obs/v1/anything", []logExpectation{{describe: "tls", shownIn: func(string) bool { return false }}})
	require.Equal(t, "fail", outcome(wrong))
	require.ErrorContains(t, wrong, "does not show tls")

	require.NoError(t, observeCounterGrowth("policy_executions_total", `{status="denied"}`, 1, 2, 1))
	require.Equal(t, "tolerated", outcome(observeCounterGrowth("policy_executions_total", `{status="denied"}`, 1, 1, 1)))
	fell := observeCounterGrowth("policy_executions_total", `{status="denied"}`, 4, 3, 1)
	require.Equal(t, "fail", outcome(fell))
	require.ErrorContains(t, fell, "was reset")
}

func TestParsePresentationCarriesARelayedCertificate(t *testing.T) {
	for phrase, want := range map[string]presentation{
		`with no client certificate and header "X-WSO2-CLIENT-CERTIFICATE" carrying certificate "client-valid"`: {
			relayed: relayedCertificate{header: "X-WSO2-CLIENT-CERTIFICATE", fixture: "client-valid"},
		},
		`with client certificate "client-wrong-ca" and header "X-WSO2-CLIENT-CERTIFICATE" carrying certificate "client-valid" encoded as "base64"`: {
			fixture: "client-wrong-ca",
			relayed: relayedCertificate{header: "X-WSO2-CLIENT-CERTIFICATE", fixture: "client-valid", encoding: "base64"},
		},
		`with no client certificate and header "X-Client-Cert" carrying certificate "client-valid" encoded as "pem" and bearer token "abc"`: {
			relayed: relayedCertificate{header: "X-Client-Cert", fixture: "client-valid", encoding: "pem"},
			bearer:  "abc",
		},
		`with client certificate "client-valid" and its chain and header "X-Client-Cert" carrying certificate "ca-a" encoded as "url"`: {
			fixture:   "client-valid",
			withChain: true,
			relayed:   relayedCertificate{header: "X-Client-Cert", fixture: "ca-a", encoding: "url"},
		},
	} {
		got, err := parsePresentation(phrase)
		require.NoError(t, err, phrase)
		require.Equal(t, want, got, phrase)
	}
	plain, err := parsePresentation(`with no client certificate`)
	require.NoError(t, err)
	require.Zero(t, plain.relayed)
}

func TestEncodeRelayedCertificate(t *testing.T) {
	fixture := mtlsFixture(t, "client-valid")
	urlEncoded, err := encodeRelayedCertificate("client-valid", "")
	require.NoError(t, err)
	require.Equal(t, url.PathEscape(string(fixture.CertPEM)), urlEncoded)
	named, err := encodeRelayedCertificate("client-valid", "url")
	require.NoError(t, err)
	require.Equal(t, urlEncoded, named)

	pemText, err := encodeRelayedCertificate("client-valid", "pem")
	require.NoError(t, err)
	require.Equal(t, strings.ReplaceAll(string(fixture.CertPEM), "\n", " "), pemText)
	require.NotContains(t, pemText, "\n")

	der, err := encodeRelayedCertificate("client-valid", "base64")
	require.NoError(t, err)
	require.Equal(t, base64.StdEncoding.EncodeToString(fixture.Certificate.Raw), der)

	_, err = encodeRelayedCertificate("client-valid", "der")
	require.ErrorContains(t, err, "unknown certificate header encoding")
	_, err = encodeRelayedCertificate("no-such-fixture", "")
	require.ErrorContains(t, err, "unknown fixture")
}

func TestSendRelayingCertificateSetsTheHeaderOnPlainHTTP(t *testing.T) {
	var got atomic.Value
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		require.Nil(t, r.TLS)
		got.Store(r.Header.Get("X-WSO2-CLIENT-CERTIFICATE"))
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(server.Close)
	g, ctx := mtlsGatewayUnderTest(t, consistentMTLSGateway(t), nil)
	g.base = stubBase{dataPlane: server.URL}

	require.NoError(t, g.sendRelayingCertificate(ctx, "get", "/anything", "X-WSO2-CLIENT-CERTIFICATE", "client-valid", ""))
	want, err := encodeRelayedCertificate("client-valid", "url")
	require.NoError(t, err)
	require.Equal(t, want, got.Load())
	published, err := httpx.Published(ctx)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, published.StatusCode)
	require.Nil(t, published.TLS)

	require.NoError(t, g.sendRelayingCertificate(ctx, "GET", "/anything", "X-WSO2-CLIENT-CERTIFICATE", "client-valid", "pem"))
	wantPEM, err := encodeRelayedCertificate("client-valid", "pem")
	require.NoError(t, err)
	// An HTTP parser drops the trailing space that the PEM's final newline becomes.
	require.Equal(t, strings.TrimRight(wantPEM, " "), got.Load())
	require.NotContains(t, got.Load(), "\n")
	require.ErrorContains(t, g.sendRelayingCertificate(ctx, "GET", "/anything", "X-WSO2-CLIENT-CERTIFICATE", "client-valid", "der"),
		"unknown certificate header encoding")
}

func TestSendHTTPSAppliesTheRelayedHeaderBesideTheClientCertificate(t *testing.T) {
	var gotHeader, gotSubject atomic.Value
	https := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotHeader.Store(r.Header.Get("X-WSO2-CLIENT-CERTIFICATE"))
		subject := "none"
		if len(r.TLS.PeerCertificates) > 0 {
			subject = r.TLS.PeerCertificates[0].Subject.CommonName
		}
		gotSubject.Store(subject)
		w.WriteHeader(http.StatusOK)
	}))
	https.TLS = &tls.Config{ClientAuth: tls.RequestClientCert}
	https.StartTLS()
	t.Cleanup(https.Close)
	g, ctx := mtlsGatewayUnderTest(t, consistentMTLSGateway(t), https)

	phrase := `with client certificate "client-wrong-ca" and header "X-WSO2-CLIENT-CERTIFICATE" carrying certificate "client-valid" encoded as "base64"`
	require.NoError(t, g.sendHTTPS(ctx, "GET", "/anything", phrase))
	want, err := encodeRelayedCertificate("client-valid", "base64")
	require.NoError(t, err)
	require.Equal(t, want, gotHeader.Load())
	require.Equal(t, "client-wrong-ca", gotSubject.Load())
}

func TestForwardedCertificateNamesFromEcho(t *testing.T) {
	fixture := mtlsFixture(t, "client-valid")
	cn := fixture.Certificate.Subject.CommonName
	named := "Hash=" + fixture.Thumbprint + `;Subject="CN=` + cn + `"`
	g, ctx := mtlsGatewayUnderTest(t, consistentMTLSGateway(t), nil)
	publishEcho := func(headers map[string]any) {
		t.Helper()
		body, err := json.Marshal(map[string]any{"headers": headers})
		require.NoError(t, err)
		require.NoError(t, g.funnel.Publish(ctx, &httpx.Response{StatusCode: http.StatusOK, Body: body}))
	}

	publishEcho(map[string]any{"X-Forwarded-Client-Cert": named})
	require.NoError(t, g.forwardedCertificateNames(ctx, "name", "client-valid"))
	publishEcho(map[string]any{"x-forwarded-client-cert": []any{named}})
	require.NoError(t, g.forwardedCertificateNames(ctx, "name", "client-valid"))

	publishEcho(map[string]any{"X-Forwarded-Client-Cert": "Hash=" + strings.Repeat("ab", 32) + `;Subject="CN=` + cn + `"`})
	require.ErrorContains(t, g.forwardedCertificateNames(ctx, "name", "client-valid"), fixture.Thumbprint)
	publishEcho(map[string]any{"X-Forwarded-Client-Cert": "Hash=" + fixture.Thumbprint})
	require.ErrorContains(t, g.forwardedCertificateNames(ctx, "name", "client-valid"), "CN="+cn)
	publishEcho(map[string]any{})
	require.ErrorContains(t, g.forwardedCertificateNames(ctx, "name", "client-valid"), "got none")
	publishEcho(map[string]any{"X-Forwarded-Client-Cert": 7})
	require.ErrorContains(t, g.forwardedCertificateNames(ctx, "name", "client-valid"), "not a string or an array")
	require.NoError(t, g.funnel.Publish(ctx, &httpx.Response{StatusCode: http.StatusOK, Body: []byte("not json")}))
	require.ErrorContains(t, g.forwardedCertificateNames(ctx, "name", "client-valid"), "no echoed headers")
}

func TestUploadWithRoleAndPoolWithoutUsage(t *testing.T) {
	fake := consistentMTLSGateway(t)
	g, ctx := mtlsGatewayUnderTest(t, fake, nil)
	require.NoError(t, stepscommon.GenerateResourceAndStore(ctx, "listener-edge-lb", "edgeLb"))
	require.NoError(t, stepscommon.GenerateResourceAndStore(ctx, "listener-backend-trust", "backendTrust"))

	require.NoError(t, g.uploadFixtureWithRole(ctx, "edge-lb-ca", "${CTX:edgeLb}", "downstream", "relay", ""))
	require.Equal(t, "relay", fake.uploads[0]["role"])
	require.Equal(t, "downstream", fake.uploads[0]["usage"])
	require.Contains(t, fake.uploads[0]["certificate"], string(mtlsFixture(t, "edge-lb-ca").CertPEM))

	require.NoError(t, g.poolCertificateFixturesWithoutUsage(ctx, "backend-ca", "${CTX:backendTrust}"))
	_, hasUsage := fake.uploads[1]["usage"]
	require.False(t, hasUsage)
	require.Equal(t, string(mtlsFixture(t, "backend-ca").CertPEM), fake.uploads[1]["certificate"])
	require.NotContains(t, fake.uploads[1], "role")
}

func TestValidationErrorMatchesFieldAndMessage(t *testing.T) {
	g, ctx := mtlsGatewayUnderTest(t, consistentMTLSGateway(t), nil)
	require.NoError(t, stepscommon.GenerateResourceAndStore(ctx, "listener-partner-b", "partnerB"))
	name, err := stepscommon.StoredValue(ctx, "partnerB")
	require.NoError(t, err)
	body, err := json.Marshal(map[string]any{"errors": []map[string]string{{
		"field":   "spec.policies[0]",
		"message": "no client-CA authority named " + name + " exists on this gateway",
	}}})
	require.NoError(t, err)
	require.NoError(t, g.funnel.Publish(ctx, &httpx.Response{StatusCode: http.StatusBadRequest, Body: body}))

	require.NoError(t, validationErrorListed(ctx, "spec.policies[0]", "with message", "no client-CA authority named ${CTX:partnerB} exists on this gateway"))
	require.NoError(t, validationErrorListed(ctx, "spec.policies[0]", "containing", "no client-CA authority named"))
	require.ErrorContains(t, validationErrorListed(ctx, "spec.policies[0]", "with message", "no client-CA authority named"), "with message")
	require.ErrorContains(t, validationErrorListed(ctx, "spec.policies[1]", "containing", "no client-CA authority named"), "containing")
	require.NoError(t, g.funnel.Publish(ctx, &httpx.Response{StatusCode: http.StatusBadRequest, Body: []byte("not json")}))
	require.ErrorContains(t, validationErrorListed(ctx, "spec.policies[0]", "with message", "x"), "not a JSON error response")
}

func TestResponseWarningsPreferTheStatusList(t *testing.T) {
	g, ctx := mtlsGatewayUnderTest(t, consistentMTLSGateway(t), nil)
	publish := func(body string) {
		t.Helper()
		require.NoError(t, g.funnel.Publish(ctx, &httpx.Response{StatusCode: http.StatusOK, Body: []byte(body)}))
	}
	statusWarning := `{"code":"MTLS_ACCEPT_INHERITS_POOL","field":"spec.policies[0].params.accept","message":"inherited"}`
	topWarning := `{"code":"HEADER_CERT_BYPASS_ACTIVE","message":"bypass"}`

	publish(`{"status":{"warnings":[` + statusWarning + `]},"warnings":[` + topWarning + `]}`)
	require.NoError(t, responseWarnsForField(ctx, "MTLS_ACCEPT_INHERITS_POOL", "spec.policies[0].params.accept"))
	require.ErrorContains(t, responseWarnsForField(ctx, "HEADER_CERT_BYPASS_ACTIVE", ""), "no warning with code")

	publish(`{"status":{"warnings":[]},"warnings":[` + topWarning + `]}`)
	require.NoError(t, responseHasNoWarnings(ctx))

	publish(`{"warnings":[` + topWarning + `]}`)
	require.NoError(t, responseWarnsForField(ctx, "HEADER_CERT_BYPASS_ACTIVE", ""))
	publish(`{"status":{"warnings":null},"warnings":[` + topWarning + `]}`)
	require.NoError(t, responseWarnsForField(ctx, "HEADER_CERT_BYPASS_ACTIVE", ""))
	publish(`{"status":"success","warnings":[` + topWarning + `]}`)
	require.NoError(t, responseWarnsForField(ctx, "HEADER_CERT_BYPASS_ACTIVE", ""))
	publish(`{"status":"success"}`)
	require.NoError(t, responseHasNoWarnings(ctx))

	publish(`{"status":{"warnings":{"code":"MTLS_ACCEPT_UNNARROWED"}}}`)
	_, err := responseWarnings(ctx)
	require.ErrorContains(t, err, "status.warnings is not a list")
	publish(`{"warnings":{"code":"HEADER_CERT_BYPASS_ACTIVE"}}`)
	_, err = responseWarnings(ctx)
	require.ErrorContains(t, err, "the response warnings are not a list")
	publish(`not json`)
	_, err = responseWarnings(ctx)
	require.ErrorContains(t, err, "not JSON")
	publish(`{}`)
	require.NoError(t, responseHasNoWarnings(ctx))
}

func TestListenerProbeAndHold(t *testing.T) {
	requesting := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	requesting.TLS = &tls.Config{ClientAuth: tls.RequestClientCert}
	requesting.StartTLS()
	t.Cleanup(requesting.Close)
	g, ctx := mtlsGatewayUnderTest(t, consistentMTLSGateway(t), requesting)
	started := time.Now()
	require.NoError(t, g.listenerRequestsClientCertificate(ctx))
	require.Less(t, time.Since(started), 2*time.Second)
	started = time.Now()
	err := g.listenerDoesNotRequestClientCertificate(ctx)
	require.ErrorContains(t, err, "was expected to not request a client certificate")
	require.ErrorContains(t, err, "invariant was violated")
	require.NotContains(t, err.Error(), "requested a client certificate, expected none")
	require.Less(t, time.Since(started), 2*time.Second)

	quiet := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	quiet.TLS = &tls.Config{ClientAuth: tls.NoClientCert}
	quiet.StartTLS()
	t.Cleanup(quiet.Close)
	g, ctx = mtlsGatewayUnderTest(t, consistentMTLSGateway(t), quiet)
	short, cancel := context.WithTimeout(ctx, 200*time.Millisecond)
	defer cancel()
	started = time.Now()
	err = g.listenerRequestsClientCertificate(short)
	require.Error(t, err)
	require.ErrorContains(t, err, "cancel")
	require.Less(t, time.Since(started), 2*time.Second)

	started = time.Now()
	require.NoError(t, g.listenerDoesNotRequestClientCertificate(ctx))
	require.GreaterOrEqual(t, time.Since(started), listenerHoldWindow)
	require.Less(t, time.Since(started), listenerHoldWindow+3*time.Second)

	unmapped, ctx := mtlsGatewayUnderTest(t, consistentMTLSGateway(t), nil)
	started = time.Now()
	err = unmapped.listenerDoesNotRequestClientCertificate(ctx)
	require.ErrorContains(t, err, "was expected to not request a client certificate")
	require.NotContains(t, err.Error(), "requested a client certificate, expected none")
	require.Less(t, time.Since(started), time.Second)
}

func TestListenerPresentsTheGatewayListenerCertificate(t *testing.T) {
	listener := shared.GatewayListenerTLS()
	pair, err := tls.X509KeyPair(listener.CertPEM, listener.PrivateKeyPEM)
	require.NoError(t, err)
	https := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	https.TLS = &tls.Config{Certificates: []tls.Certificate{pair}}
	https.StartTLS()
	t.Cleanup(https.Close)
	g, ctx := mtlsGatewayUnderTest(t, consistentMTLSGateway(t), https)
	require.NoError(t, g.listenerPresentsGatewayCertificate(ctx))

	other := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	t.Cleanup(other.Close)
	g, ctx = mtlsGatewayUnderTest(t, consistentMTLSGateway(t), other)
	require.ErrorContains(t, g.listenerPresentsGatewayCertificate(ctx), "expected the gateway listener certificate")
}

// twoControllerGatewayUnderTest serves management on one fake and the xDS controller's admin
// API on another, so a test sees which controller each read reaches.
func twoControllerGatewayUnderTest(t *testing.T, management, xds *fakeMTLSGateway) (*Gateway, context.Context) {
	t.Helper()
	managementServer := httptest.NewServer(management)
	t.Cleanup(managementServer.Close)
	xdsServer := httptest.NewServer(xds)
	t.Cleanup(xdsServer.Close)
	port := func(raw string) int {
		parsed, err := url.Parse(raw)
		require.NoError(t, err)
		p, err := strconv.Atoi(parsed.Port())
		require.NoError(t, err)
		return p
	}
	mapped := map[int]int{
		9090: port(managementServer.URL), 9092: port(managementServer.URL),
		9002: port(managementServer.URL), 9901: port(managementServer.URL),
		9094: port(xdsServer.URL),
	}
	definition := &components.Definition{
		Name: "platform-gateway", Alias: "platform-gateway",
		Endpoints: []components.Endpoint{
			{Name: "rest", Port: 9090, Scheme: "http"},
			{Name: "admin", Port: 9092, Scheme: "http"},
			{Name: "policy-admin", Port: 9002, Scheme: "http"},
			{Name: "envoy-admin", Port: 9901, Scheme: "http"},
			{Name: xdsControllerAdminEndpoint, Port: 9094, Scheme: "http"},
		},
	}
	instance, err := components.NewInstance(definition, 0, 1, "127.0.0.1", mapped)
	require.NoError(t, err)
	instances := components.NewSet()
	require.NoError(t, instances.Add(instance))

	shared := tcontext.NewShared("block")
	shared.Set(frameworkruntime.KeyAdminUser, "admin")
	shared.Set(frameworkruntime.KeyAdminPass, "secret")
	ctx := tcontext.WithLocal(tcontext.WithShared(context.Background(), shared), tcontext.NewLocal("runner"))
	require.NoError(t, cleanup.Install(ctx, cleanup.NewRegistry(nil)))
	client := httpx.NewClient(httpx.Options{Timeout: 5 * time.Second})
	return &Gateway{topo: &frameworkruntime.Topology{Instances: instances}, funnel: httpx.NewFunnel(client, 0, time.Millisecond), base: stubBase{}}, ctx
}

func TestRuntimeControllerAdminIsTheManagementControllerOnOneController(t *testing.T) {
	g, _ := mtlsGatewayUnderTest(t, consistentMTLSGateway(t), nil)
	service, separate, err := g.runtimeControllerAdmin()
	require.NoError(t, err)
	require.False(t, separate)
	require.Equal(t, managementControllerAdmin, service)
}

func TestRuntimeControllerAdminIsTheXDSControllerOnTwoControllers(t *testing.T) {
	g, _ := twoControllerGatewayUnderTest(t, consistentMTLSGateway(t), consistentMTLSGateway(t))
	service, separate, err := g.runtimeControllerAdmin()
	require.NoError(t, err)
	require.True(t, separate)
	require.Equal(t, xdsControllerAdmin, service)
}

func TestPolicySnapshotVersionsReadTheControllerThatFeedsTheRuntime(t *testing.T) {
	management, xds := consistentMTLSGateway(t), consistentMTLSGateway(t)
	management.controllerVersion, management.engineVersion = "9", "4"
	xds.controllerVersion = "4"
	g, ctx := twoControllerGatewayUnderTest(t, management, xds)
	got, err := g.policySnapshotVersions(ctx)
	require.NoError(t, err)
	require.Equal(t, policySync{controller: "4", engine: "4"}, got)
}

func TestRuntimeControllerAgreementWaitsForTheEventPath(t *testing.T) {
	management, xds := consistentMTLSGateway(t), consistentMTLSGateway(t)
	xds.attachesMTLSAuth = false
	g, ctx := twoControllerGatewayUnderTest(t, management, xds)

	require.Equal(t, "tolerated", outcome(g.requireRuntimeControllerAgrees(ctx, true)))
	require.NoError(t, g.requireRuntimeControllerAgrees(ctx, false))

	xds.mu.Lock()
	xds.attachesMTLSAuth = true
	xds.mu.Unlock()
	require.NoError(t, g.requireRuntimeControllerAgrees(ctx, true))
	require.Equal(t, "tolerated", outcome(g.requireRuntimeControllerAgrees(ctx, false)))
}

func TestRuntimeControllerAgreementIsNothingToWaitForOnOneController(t *testing.T) {
	g, ctx := mtlsGatewayUnderTest(t, consistentMTLSGateway(t), nil)
	require.NoError(t, g.requireRuntimeControllerAgrees(ctx, true))
	require.NoError(t, g.requireRuntimeControllerAgrees(ctx, false))
}

const askedServerName = "asked.example"

// listenerAskingOn serves HTTPS and asks for a client certificate only on connections that send
// askedServerName, as the gateway's listener does for the hostname of an mtls-auth API. It
// records the server name of the last handshake.
func listenerAskingOn(t *testing.T) (*httptest.Server, *atomic.Value) {
	t.Helper()
	var sni atomic.Value
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("hello " + r.Host))
	}))
	server.TLS = &tls.Config{
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			sni.Store(hello.ServerName)
			if strings.EqualFold(hello.ServerName, askedServerName) {
				return &tls.Config{Certificates: server.TLS.Certificates, ClientAuth: tls.RequestClientCert}, nil
			}
			return nil, nil
		},
	}
	server.StartTLS()
	t.Cleanup(server.Close)
	return server, &sni
}

func TestServerNameChoiceAppliesToTheClientHandshake(t *testing.T) {
	opts := &httpx.ClientTLS{ServerName: gatewaySNI}
	serverNameChoice{}.apply(opts)
	require.Equal(t, gatewaySNI, opts.ServerName)
	require.False(t, opts.OmitServerName)

	serverNameChoice{name: "api.example"}.apply(opts)
	require.Equal(t, "api.example", opts.ServerName)

	serverNameChoice{none: true}.apply(opts)
	require.Empty(t, opts.ServerName)
	require.True(t, opts.OmitServerName)
}

func TestServerNameChoiceOfExpandsAndRejectsNothing(t *testing.T) {
	_, ctx := mtlsGatewayUnderTest(t, consistentMTLSGateway(t), nil)
	require.NoError(t, stepscommon.GenerateResourceAndStore(ctx, "orders", "label"))
	label, err := stepscommon.StoredValue(ctx, "label")
	require.NoError(t, err)

	choice, err := serverNameChoiceOf(ctx, "${CTX:label}.example", "")
	require.NoError(t, err)
	require.Equal(t, label+".example", choice.name)

	choice, err = serverNameChoiceOf(ctx, "${CTX:label}.example", " in upper case")
	require.NoError(t, err)
	require.Equal(t, strings.ToUpper(label)+".EXAMPLE", choice.name)

	_, err = serverNameChoiceOf(ctx, " ", "")
	require.ErrorContains(t, err, "expands to nothing")
	_, err = serverNameChoiceOf(ctx, "${CTX:missing}.example", "")
	require.ErrorContains(t, err, `no value in context for key "missing"`)
}

func TestHTTPSRequestsSendTheChosenServerNameUntilTheScenarioEnds(t *testing.T) {
	server, sni := listenerAskingOn(t)
	g, ctx := mtlsGatewayUnderTest(t, consistentMTLSGateway(t), server)
	send := func() *httpx.TLSState {
		require.NoError(t, g.sendHTTPS(ctx, "GET", "/anything", "with no client certificate"))
		published, err := httpx.Published(ctx)
		require.NoError(t, err)
		return published.TLS
	}

	require.Equal(t, gatewaySNI, send().ServerName)
	require.Equal(t, gatewaySNI, sni.Load())

	require.NoError(t, sendServerName(ctx, askedServerName, " in upper case"))
	state := send()
	require.Equal(t, strings.ToUpper(askedServerName), state.ServerName)
	require.True(t, state.ClientCertificateRequested)

	require.NoError(t, sendNoServerName(ctx))
	state = send()
	require.Empty(t, state.ServerName)
	require.Empty(t, sni.Load())
	require.False(t, state.ClientCertificateRequested)

	_, err := resetHostnameState(ctx, nil)
	require.NoError(t, err)
	require.Equal(t, gatewaySNI, send().ServerName)
}

func TestObserveAskedReportsTheListenersCertificateRequest(t *testing.T) {
	server, _ := listenerAskingOn(t)
	g, ctx := mtlsGatewayUnderTest(t, consistentMTLSGateway(t), server)

	asked, err := g.observeAsked(ctx, serverNameChoice{name: askedServerName})
	require.NoError(t, err)
	require.True(t, asked)
	asked, err = g.observeAsked(ctx, serverNameChoice{name: strings.ToUpper(askedServerName)})
	require.NoError(t, err)
	require.True(t, asked)
	asked, err = g.observeAsked(ctx, serverNameChoice{name: "public.example"})
	require.NoError(t, err)
	require.False(t, asked)
	asked, err = g.observeAsked(ctx, serverNameChoice{none: true})
	require.NoError(t, err)
	require.False(t, asked)

	server.Close()
	_, err = g.observeAsked(ctx, serverNameChoice{name: askedServerName})
	require.Equal(t, "tolerated", outcome(err), "%v", err)
	require.ErrorContains(t, err, "did not complete a handshake")
}

func TestHandshakeAskedWaitsForTheStateTheStepNames(t *testing.T) {
	server, _ := listenerAskingOn(t)
	g, ctx := mtlsGatewayUnderTest(t, consistentMTLSGateway(t), server)

	require.NoError(t, g.handshakeAsked(ctx, `with server name "asked.example"`, askedServerName, "", ""))
	require.NoError(t, g.handshakeAsked(ctx, `with server name "asked.example" in upper case`, askedServerName, " in upper case", ""))
	require.NoError(t, g.awaitNotAsked(ctx, serverNameChoice{name: "public.example"}, 300*time.Millisecond))
	require.NoError(t, g.awaitNotAsked(ctx, serverNameChoice{none: true}, 300*time.Millisecond))
	require.ErrorContains(t, g.handshakeAsked(ctx, `with server name "${CTX:missing}"`, "${CTX:missing}", "", "not "),
		`no value in context for key "missing"`)
}

func TestNotAskedHoldFailsTheMomentTheListenerAsks(t *testing.T) {
	var asking atomic.Bool
	flipped := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	flipped.TLS = &tls.Config{
		GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
			if asking.Load() {
				return &tls.Config{Certificates: flipped.TLS.Certificates, ClientAuth: tls.RequestClientCert}, nil
			}
			return nil, nil
		},
	}
	flipped.StartTLS()
	t.Cleanup(flipped.Close)
	g, ctx := mtlsGatewayUnderTest(t, consistentMTLSGateway(t), flipped)
	time.AfterFunc(700*time.Millisecond, func() { asking.Store(true) })
	err := g.awaitNotAsked(ctx, serverNameChoice{name: "x.example"}, 5*time.Second)
	require.ErrorContains(t, err, "the invariant was violated")
}

func TestConnectionAskedAndSessionResumedReadThePublishedHandshake(t *testing.T) {
	_, ctx := mtlsGatewayUnderTest(t, consistentMTLSGateway(t), nil)
	funnel := httpx.NewFunnel(httpx.NewClient(httpx.Options{}), 0, time.Millisecond)

	require.NoError(t, funnel.Publish(ctx, &httpx.Response{StatusCode: 200}))
	require.ErrorContains(t, connectionAsked(ctx, ""), "did not arrive over an HTTPS request step")
	require.ErrorContains(t, sessionResumed(ctx), "did not arrive over an HTTPS request step")

	require.NoError(t, funnel.Publish(ctx, &httpx.Response{StatusCode: 200, TLS: &httpx.TLSState{ServerName: "a.example", ClientCertificateRequested: true}}))
	require.NoError(t, connectionAsked(ctx, ""))
	require.ErrorContains(t, connectionAsked(ctx, "not "), `asked the connection for a client certificate (server name "a.example")`)
	require.ErrorContains(t, sessionResumed(ctx), "full TLS handshake")

	require.NoError(t, funnel.Publish(ctx, &httpx.Response{StatusCode: 200, TLS: &httpx.TLSState{DidResume: true}}))
	require.NoError(t, connectionAsked(ctx, "not "))
	require.ErrorContains(t, connectionAsked(ctx, ""), "did not ask the connection")
	require.NoError(t, sessionResumed(ctx))
}

func TestPoolRelayFixtureUploadsTheRelayRoleAndRegistersItForCleanup(t *testing.T) {
	fake := consistentMTLSGateway(t)
	g, ctx := mtlsGatewayUnderTest(t, fake, nil)
	require.NoError(t, stepscommon.GenerateResourceAndStore(ctx, "relay", "relayName"))

	require.ErrorContains(t, g.poolRelayFixture(ctx, "edge-lb-ca", "literal-name"), "is not generated")
	require.ErrorContains(t, g.poolRelayFixture(ctx, "no-such-fixture", "${CTX:relayName}"), "unknown fixture")
	require.NoError(t, g.poolRelayFixture(ctx, "edge-lb-ca", "${CTX:relayName}"))

	name, err := stepscommon.StoredValue(ctx, "relayName")
	require.NoError(t, err)
	require.Len(t, fake.uploads, 1)
	require.Equal(t, name, fake.uploads[0]["name"])
	require.Equal(t, "downstream", fake.uploads[0]["usage"])
	require.Equal(t, "relay", fake.uploads[0]["role"])
	require.Equal(t, string(mtlsFixture(t, "edge-lb-ca").CertPEM), fake.uploads[0]["certificate"])
	published, err := httpx.Published(ctx)
	require.NoError(t, err)
	require.Contains(t, published.Text(), "cert-1")
	registry, err := cleanup.Of(ctx)
	require.NoError(t, err)
	pending := registry.Pending()
	require.Len(t, pending, 1)
	require.Equal(t, cleanup.KindCertificate.Name, pending[0].Kind.Name)
	require.Equal(t, "cert-1", pending[0].ID)

	fake.uploadStatus = http.StatusConflict
	require.ErrorContains(t, g.poolRelayFixture(ctx, "edge-lb-ca", "${CTX:relayName}"), "status 201")
	require.Len(t, registry.Pending(), 1)
}

func TestKeptAliveConnectionCarriesSeveralRequestsAndNamesAClosure(t *testing.T) {
	var connections atomic.Int32
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("host=" + r.Host + " path=" + r.URL.Path))
	}))
	server.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			connections.Add(1)
		}
	}
	server.StartTLS()
	t.Cleanup(server.Close)
	g, ctx := mtlsGatewayUnderTest(t, consistentMTLSGateway(t), server)

	require.ErrorContains(t, g.sendOnKeptAliveConnection(ctx, "/second"), "open one first")

	require.NoError(t, g.openKeptAliveConnection(ctx, "public.example", "anything"))
	published, err := httpx.Published(ctx)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, published.StatusCode)
	require.Equal(t, "host=public.example path=/anything", published.Text())

	require.NoError(t, g.sendOnKeptAliveConnection(ctx, "/second"))
	published, err = httpx.Published(ctx)
	require.NoError(t, err)
	require.Equal(t, "host=public.example path=/second", published.Text())
	require.EqualValues(t, 1, connections.Load())
	require.ErrorContains(t, g.keptAliveConnectionStillOpen(ctx, 3), "carried 2")
	require.NoError(t, g.keptAliveConnectionStillOpen(ctx, 2))

	server.CloseClientConnections()
	err = g.sendOnKeptAliveConnection(ctx, "/third")
	require.Error(t, err)
	require.Contains(t, err.Error(), "kept-alive HTTPS connection")
	_, published2 := httpx.Published(ctx)
	require.Error(t, published2, "a failed request leaves no stale response behind")

	_, err = closeKeptAliveConnection(ctx, nil, nil)
	require.NoError(t, err)
	require.False(t, tcontext.Contains(ctx, keyKeptAliveConnection))
	require.ErrorContains(t, g.sendOnKeptAliveConnection(ctx, "/fourth"), "open one first")
}

// fakeCertificates is the controller's certificates endpoint: it keeps what is uploaded and
// records every request.
type fakeCertificates struct {
	mu        sync.Mutex
	status    int // answer to an upload; 0 means 201
	listed    []map[string]string
	requests  []string
	bodies    [][]byte
	deleteAns int // answer to a delete; 0 means 204
}

func (f *fakeCertificates) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	body, _ := io.ReadAll(r.Body)
	f.requests = append(f.requests, r.Method+" "+r.URL.RequestURI())
	f.bodies = append(f.bodies, body)
	switch {
	case r.Method == http.MethodPost:
		status := f.status
		if status == 0 {
			status = http.StatusCreated
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte(`{"id":"cert-1","status":"success"}`))
	case r.Method == http.MethodGet:
		out := []map[string]string{}
		for _, c := range f.listed {
			if usage := r.URL.Query().Get("usage"); usage == "" || usage == c["usage"] {
				out = append(out, c)
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"certificates": out})
	case r.Method == http.MethodDelete:
		status := f.deleteAns
		if status == 0 {
			status = http.StatusNoContent
		}
		w.WriteHeader(status)
	default:
		w.WriteHeader(http.StatusOK)
	}
}

func certificatesUnderTest(t *testing.T) (*fakeCertificates, *Gateway, context.Context) {
	t.Helper()
	fake := &fakeCertificates{listed: []map[string]string{
		{"id": "id-identity", "name": "identity-1", "usage": "identity"},
		{"id": "id-trust", "name": "trust-1", "usage": "upstream"},
	}}
	g, ctx := mtlsGatewayUnderTest(t, fake, nil)
	require.NoError(t, stepscommon.GenerateResourceAndStore(ctx, "identity", "identity"))
	return fake, g, ctx
}

func (f *fakeCertificates) last() (string, map[string]string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var body map[string]string
	_ = json.Unmarshal(f.bodies[len(f.bodies)-1], &body)
	return f.requests[len(f.requests)-1], body
}

func TestIdentityMaterial(t *testing.T) {
	leaf := mtlsFixture(t, "gw-identity-a")
	certificate, key, err := identityMaterial(leaf, false)
	require.NoError(t, err)
	require.Equal(t, string(leaf.CertPEM), certificate)
	require.Equal(t, string(leaf.KeyPEM), key)

	chained := mtlsFixture(t, "gw-identity-via-intermediate")
	certificate, _, err = identityMaterial(chained, true)
	require.NoError(t, err)
	require.Equal(t, string(chained.CertPEM)+string(chained.ChainPEM), certificate)
	require.Equal(t, 2, strings.Count(certificate, "BEGIN CERTIFICATE"))

	_, _, err = identityMaterial(leaf, true)
	require.ErrorContains(t, err, "has no issuing chain")
}

func TestPublishedFixtureMaterialIsJSONReady(t *testing.T) {
	_, _, ctx := certificatesUnderTest(t)
	require.NoError(t, func() error { _, err := publishFixtureMaterial(ctx, taggedScenario(t, tagMTLS)); return err }())

	for _, form := range []string{"pem", "key", "encryptedKey"} {
		value, err := tcontext.ResolveString(ctx, "fixture.gw-identity-a."+form)
		require.NoError(t, err, form)
		var decoded string
		require.NoError(t, json.Unmarshal([]byte(`"`+value+`"`), &decoded), form)
		require.Contains(t, decoded, "-----BEGIN", form)
		require.NotContains(t, value, "\n", form)
	}
	pem, err := tcontext.ResolveString(ctx, "fixture.gw-identity-a.pem")
	require.NoError(t, err)
	require.Equal(t, jsonEscaped(mtlsFixture(t, "gw-identity-a").CertPEM), pem)
	encrypted, err := tcontext.ResolveString(ctx, "fixture.gw-identity-a.encryptedKey")
	require.NoError(t, err)
	require.Contains(t, encrypted, "ENCRYPTED PRIVATE KEY")

	expanded, err := stepscommon.Expand(ctx, `{"privateKey":"${CTX:fixture.key-mismatch.key}"}`)
	require.NoError(t, err)
	require.Contains(t, expanded, "PRIVATE KEY")
}

func TestUploadIdentityPostsTheIdentityAndRegistersIt(t *testing.T) {
	fake, g, ctx := certificatesUnderTest(t)
	name, err := stepscommon.StoredValue(ctx, "identity")
	require.NoError(t, err)

	require.ErrorContains(t, g.uploadIdentity(ctx, "gw-identity-a", "literal"), "is not generated")
	require.ErrorContains(t, g.uploadIdentity(ctx, "no-such-fixture", "${CTX:identity}"), "unknown fixture")

	require.NoError(t, g.uploadIdentity(ctx, "gw-identity-a", "${CTX:identity}"))
	request, body := fake.last()
	require.Equal(t, "POST /api/management/v1/certificates", request)
	require.Equal(t, map[string]string{
		"name": name, "usage": "identity",
		"certificate": string(mtlsFixture(t, "gw-identity-a").CertPEM),
		"privateKey":  string(mtlsFixture(t, "gw-identity-a").KeyPEM),
	}, body)
	registry, err := cleanup.Of(ctx)
	require.NoError(t, err)
	require.Len(t, registry.Pending(), 1)
	require.Equal(t, "cert-1", registry.Pending()[0].ID)

	require.NoError(t, g.uploadIdentityWithChain(ctx, "gw-identity-via-intermediate", "${CTX:identity}"))
	_, body = fake.last()
	require.Equal(t, 2, strings.Count(body["certificate"], "BEGIN CERTIFICATE"))
	require.ErrorContains(t, g.uploadIdentityWithChain(ctx, "gw-identity-a", "${CTX:identity}"), "has no issuing chain")
}

func TestStoreIdentityRequiresACreatedIdentity(t *testing.T) {
	fake, g, ctx := certificatesUnderTest(t)
	require.NoError(t, g.storeIdentity(ctx, "gw-identity-a", "${CTX:identity}"))

	fake.status = http.StatusConflict
	require.ErrorContains(t, g.storeIdentity(ctx, "gw-identity-a", "${CTX:identity}"), "status 201")
	registry, err := cleanup.Of(ctx)
	require.NoError(t, err)
	require.Len(t, registry.Pending(), 1, "a refused upload registers nothing")
}

func TestUploadIdentityBodyExpandsFixtureMaterialAndRegistersACreatedCertificate(t *testing.T) {
	fake, g, ctx := certificatesUnderTest(t)
	require.NoError(t, func() error { _, err := publishFixtureMaterial(ctx, taggedScenario(t, tagMTLS)); return err }())
	body := &godog.DocString{Content: `{"name":"${CTX:identity}","usage":"identity","certificate":"${CTX:fixture.gw-identity-a.pem}","privateKey":"${CTX:fixture.gw-identity-a.key}"}`}

	require.NoError(t, g.uploadIdentityBody(ctx, body))
	_, sent := fake.last()
	require.Equal(t, string(mtlsFixture(t, "gw-identity-a").CertPEM), sent["certificate"])
	require.Equal(t, string(mtlsFixture(t, "gw-identity-a").KeyPEM), sent["privateKey"])
	registry, err := cleanup.Of(ctx)
	require.NoError(t, err)
	require.Len(t, registry.Pending(), 1)

	fake.status = http.StatusBadRequest
	require.NoError(t, g.uploadIdentityBody(ctx, body))
	published, err := httpx.Published(ctx)
	require.NoError(t, err)
	require.Equal(t, http.StatusBadRequest, published.StatusCode)
	require.Len(t, registry.Pending(), 1)

	require.NoError(t, g.uploadIdentityBody(ctx, &godog.DocString{Content: "not json"}))
	require.ErrorContains(t, g.uploadIdentityBody(ctx, &godog.DocString{Content: "${CTX:missing}"}), "no value in context")
}

func TestDeleteResolvesTheNameAndKeepsRefusedDeletesRegistered(t *testing.T) {
	fake, g, ctx := certificatesUnderTest(t)
	fake.listed[0]["name"] = mustStored(t, ctx, "identity")
	require.NoError(t, cleanup.Register(ctx, cleanup.Resource{Kind: cleanup.KindCertificate, ID: "id-identity", Actor: "admin"}))

	require.NoError(t, g.deleteCertificateNamed(ctx, "${CTX:identity}"))
	request, _ := fake.last()
	require.Equal(t, "DELETE /api/management/v1/certificates/id-identity", request)
	registry, err := cleanup.Of(ctx)
	require.NoError(t, err)
	require.Empty(t, registry.Pending(), "a deleted identity leaves the cleanup list")

	require.NoError(t, g.deleteCertificateNamed(ctx, "trust-1"))
	request, _ = fake.last()
	require.Equal(t, "DELETE /api/management/v1/certificates/id-trust", request)

	fake.deleteAns = http.StatusConflict
	require.NoError(t, cleanup.Register(ctx, cleanup.Resource{Kind: cleanup.KindCertificate, ID: "id-trust", Actor: "admin"}))
	require.NoError(t, g.deleteCertificateNamed(ctx, "trust-1"))
	published, err := httpx.Published(ctx)
	require.NoError(t, err)
	require.Equal(t, http.StatusConflict, published.StatusCode)
	require.Len(t, registry.Pending(), 1, "a refused deletion leaves the certificate registered")
}

func mustStored(t *testing.T, ctx context.Context, key string) string {
	t.Helper()
	value, err := stepscommon.StoredValue(ctx, key)
	require.NoError(t, err)
	return value
}

func TestIdentityUpdates(t *testing.T) {
	fake, g, ctx := certificatesUnderTest(t)
	fake.listed[0]["name"] = mustStored(t, ctx, "identity")

	require.NoError(t, g.rotateIdentity(ctx, "${CTX:identity}", "gw-identity-via-intermediate"))
	request, body := fake.last()
	require.Equal(t, "PUT /api/management/v1/certificates/id-identity", request)
	require.Equal(t, 2, strings.Count(body["certificate"], "BEGIN CERTIFICATE"))
	require.Equal(t, string(mtlsFixture(t, "gw-identity-via-intermediate").KeyPEM), body["privateKey"])
	require.Len(t, body, 2, "an update names neither the certificate nor its usage")

	require.NoError(t, g.updateCertificateWithIdentity(ctx, "trust-1", "gw-identity-a"))
	request, body = fake.last()
	require.Equal(t, "PUT /api/management/v1/certificates/id-trust", request)
	require.Equal(t, string(mtlsFixture(t, "gw-identity-a").CertPEM), body["certificate"])

	require.ErrorContains(t, g.rotateIdentity(ctx, "${CTX:identity}", "gw-identity-a"), "has no issuing chain")
	require.ErrorContains(t, g.updateCertificateWithIdentity(ctx, "trust-1", "no-such-fixture"), "unknown fixture")
}

func upstreamReply(status int, body string) *httpx.Response {
	headers := http.Header{}
	headers.Set(headerUpstreamServiceTime, "3")
	return &httpx.Response{StatusCode: status, Headers: headers, Body: []byte(body)}
}

func envoyReply(status int, body string) *httpx.Response {
	return &httpx.Response{StatusCode: status, Headers: http.Header{}, Body: []byte(body)}
}

const connectFailureBody = "upstream connect error or disconnect/reset before headers. reset reason: remote connection failure, transport failure reason: TLS_error"

func TestJudgeBackendRefusal(t *testing.T) {
	for _, tc := range []struct {
		name string
		resp *httpx.Response
		want string
	}{
		{"the backend's 400", upstreamReply(400, `{"backend":"a"}`), ""},
		{"no route yet", envoyReply(404, noRouteBody), "tolerated"},
		{"cluster warming", envoyReply(503, "no healthy upstream"), "tolerated"},
		{"an upstream connect failure is not a warming cluster", envoyReply(503, connectFailureBody), "fail"},
		{"the backend accepted the request", upstreamReply(200, "{}"), "fail"},
		{"a 400 Envoy produced itself", envoyReply(400, ""), "fail"},
		{"a backend 404", upstreamReply(404, "{}"), "fail"},
		{"a backend 503", upstreamReply(503, "down"), "fail"},
	} {
		require.Equal(t, tc.want, outcome(judgeBackendRefusal(tc.resp)), tc.name)
	}
	require.ErrorContains(t, judgeBackendRefusal(envoyReply(503, connectFailureBody)), "upstream TLS connection failed")
}

func TestJudgeUpstreamTLSFailure(t *testing.T) {
	for _, tc := range []struct {
		name string
		resp *httpx.Response
		want string
	}{
		{"the connect failure", envoyReply(503, connectFailureBody), ""},
		{"no route yet", envoyReply(404, noRouteBody), "tolerated"},
		{"cluster warming", envoyReply(503, ""), "tolerated"},
		{"the backend answered, so the connection succeeded", upstreamReply(200, "{}"), "fail"},
		{"the backend refused", upstreamReply(400, "{}"), "fail"},
		{"a backend 503 carrying the marker", upstreamReply(503, connectFailureBody), "fail"},
		{"another Envoy status", envoyReply(502, ""), "fail"},
	} {
		require.Equal(t, tc.want, outcome(judgeUpstreamTLSFailure(tc.resp)), tc.name)
	}
}

func TestSendUntilJudgedPollsThroughInBetweenStatesAndSettles(t *testing.T) {
	var mu sync.Mutex
	answers := []func(http.ResponseWriter){
		func(w http.ResponseWriter) { w.WriteHeader(404); _, _ = w.Write([]byte(noRouteBody)) },
		func(w http.ResponseWriter) { w.WriteHeader(503) },
		func(w http.ResponseWriter) { w.Header().Set(headerUpstreamServiceTime, "1"); w.WriteHeader(400) },
	}
	calls := 0
	dataPlane := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		answers[min(calls, len(answers)-1)](w)
		calls++
	}))
	t.Cleanup(dataPlane.Close)
	g, ctx := mtlsGatewayUnderTest(t, consistentMTLSGateway(t), nil)
	g.base = stubBase{dataPlane: dataPlane.URL}

	require.NoError(t, g.sendUntilBackendRefuses(ctx, "get", "/out/anything"))
	published, err := httpx.Published(ctx)
	require.NoError(t, err)
	require.Equal(t, 400, published.StatusCode)
	require.Equal(t, 3, calls)
}

func TestSendUntilJudgedFailsAtOnceOnAContradiction(t *testing.T) {
	calls := 0
	dataPlane := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls++
		w.Header().Set(headerUpstreamServiceTime, "1")
		_, _ = w.Write([]byte("accepted"))
	}))
	t.Cleanup(dataPlane.Close)
	g, ctx := mtlsGatewayUnderTest(t, consistentMTLSGateway(t), nil)
	g.base = stubBase{dataPlane: dataPlane.URL}

	err := g.sendUntilUpstreamTLSFails(ctx, "GET", "/out/anything")
	require.ErrorContains(t, err, "expected Envoy's 503")
	require.ErrorContains(t, err, "200")
	require.Equal(t, 1, calls)
	require.ErrorContains(t, g.sendUntilUpstreamTLSFails(ctx, "GET", "${CTX:missing}"), "no value in context")
}

func TestPoolWithoutUsageOmitsTheUsage(t *testing.T) {
	fake, g, ctx := certificatesUnderTest(t)
	require.NoError(t, g.poolCertificateFixturesWithoutUsage(ctx, "backend-ca", "${CTX:identity}"))
	_, body := fake.last()
	_, hasUsage := body["usage"]
	require.False(t, hasUsage)
	require.Equal(t, string(mtlsFixture(t, "backend-ca").CertPEM), body["certificate"])
}

// fakeCertificateStore serves the controller's certificate collection.
type fakeCertificateStore struct {
	mu          sync.Mutex
	listing     []map[string]any
	references  []int // referencedByApis served on successive listings; the last repeats
	listings    int
	postStatus  int
	postBodies  [][]byte
	deleteCode  int
	deletedIDs  []string
	deleteAuths []string
}

func (f *fakeCertificateStore) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	const collection = "/api/management/v1/certificates"
	switch {
	case r.URL.Path == collection && r.Method == http.MethodPost:
		body, _ := io.ReadAll(r.Body)
		f.postBodies = append(f.postBodies, body)
		w.WriteHeader(f.postStatus)
		_ = json.NewEncoder(w).Encode(map[string]string{"id": fmt.Sprintf("cert-%d", len(f.postBodies))})
	case r.URL.Path == collection:
		listing := f.listing
		if len(f.references) > 0 {
			i := min(f.listings, len(f.references)-1)
			listing = []map[string]any{{"id": "cert-1", "name": "named", "referencedByApis": f.references[i]}}
		}
		f.listings++
		_ = json.NewEncoder(w).Encode(map[string]any{"certificates": listing})
	case strings.HasPrefix(r.URL.Path, collection+"/") && r.Method == http.MethodDelete:
		f.deletedIDs = append(f.deletedIDs, strings.TrimPrefix(r.URL.Path, collection+"/"))
		f.deleteAuths = append(f.deleteAuths, r.Header.Get("Authorization"))
		w.WriteHeader(f.deleteCode)
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

// adminOnly rejects reads that are not the admin's, as the lookup must always be one.
func adminOnly(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.Header.Get("Authorization") != BasicAuthHeader("admin", "secret") {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func publish(t *testing.T, ctx context.Context, body string) {
	t.Helper()
	require.NoError(t, tcontext.Set(ctx, httpx.ResponseKey, &httpx.Response{StatusCode: http.StatusOK, Body: []byte(body)}))
}

// taggedScenario builds a scenario carrying the given tags.
func taggedScenario(t *testing.T, tags ...string) *godog.Scenario {
	t.Helper()
	var doc struct {
		Tags []map[string]string `json:"tags"`
	}
	for _, tag := range tags {
		doc.Tags = append(doc.Tags, map[string]string{"name": tag})
	}
	raw, err := json.Marshal(doc)
	require.NoError(t, err)
	var sc godog.Scenario
	require.NoError(t, json.Unmarshal(raw, &sc))
	return &sc
}

func pendingCertificates(t *testing.T, ctx context.Context) []string {
	t.Helper()
	registry, err := cleanup.Of(ctx)
	require.NoError(t, err)
	var ids []string
	for _, r := range registry.Pending() {
		if r.Kind.Name == cleanup.KindCertificate.Name {
			ids = append(ids, r.ID)
		}
	}
	return ids
}

func TestPublishFixtureMaterialOnlyForMTLSScenarios(t *testing.T) {
	ctx := tcontext.WithLocal(context.Background(), tcontext.NewLocal("runner"))
	_, err := publishFixtureMaterial(ctx, taggedScenario(t, "@other"))
	require.NoError(t, err)
	_, ok := tcontext.Get(ctx, fixturePEMKey("ca-a"))
	require.False(t, ok)
	_, err = publishFixtureMaterial(ctx, nil)
	require.NoError(t, err)

	_, err = publishFixtureMaterial(ctx, taggedScenario(t, "@other", tagMTLS))
	require.NoError(t, err)
	caA := mtlsFixture(t, "ca-a")
	body, err := stepscommon.Expand(ctx, `{"certificate":"${CTX:fixture.ca-a.pem}\n${CTX:fixture.ca-a.key}"}`)
	require.NoError(t, err)
	var decoded struct{ Certificate string }
	require.NoError(t, json.Unmarshal([]byte(body), &decoded))
	require.Equal(t, string(caA.CertPEM)+"\n"+string(caA.KeyPEM), decoded.Certificate)
	subject, err := stepscommon.Expand(ctx, "${CTX:fixture.ca-a-intermediate.subject}")
	require.NoError(t, err)
	require.Equal(t, "CN=Partner A Issuing CA 1,O=Partner A", subject)
	_, err = stepscommon.Expand(ctx, "${CTX:fixture.backend-ca.pem}")
	require.NoError(t, err)
}

func TestJSONEscaped(t *testing.T) {
	require.Equal(t, `a\nb\"c\\`, jsonEscaped([]byte("a\nb\"c\\")))
	require.Equal(t, "", jsonEscaped(nil))
}

func TestUploadFixtureSendsUsageRoleAndNarrowing(t *testing.T) {
	store := &fakeCertificateStore{postStatus: http.StatusCreated}
	g, ctx := mtlsGatewayUnderTest(t, store, nil)
	require.NoError(t, stepscommon.GenerateResourceAndStore(ctx, "relay", "relay"))

	require.ErrorContains(t, g.uploadFixtureWithRole(ctx, "edge-lb-ca", "literal", "downstream", "relay", ""), "is not generated")
	require.NoError(t, g.uploadFixtureWithRole(ctx, "edge-lb-ca", "${CTX:relay}", "downstream", "relay", ""))
	require.NoError(t, g.uploadFixtureWithRole(ctx, "edge-lb-ca", "${CTX:relay}", "downstream", "relay", "lb.corp.test"))
	require.NoError(t, g.uploadUpstreamFixture(ctx, "backend-ca", "${CTX:relay}"))

	var plain, narrowed, upstream map[string]any
	require.NoError(t, json.Unmarshal(store.postBodies[0], &plain))
	require.NoError(t, json.Unmarshal(store.postBodies[1], &narrowed))
	require.NoError(t, json.Unmarshal(store.postBodies[2], &upstream))
	require.Equal(t, "relay", plain["role"])
	require.Equal(t, "downstream", plain["usage"])
	require.NotContains(t, plain, "match")
	require.Equal(t, map[string]any{"dnsSANs": []any{"lb.corp.test"}}, narrowed["match"])
	require.NotContains(t, upstream, "usage")
	require.NotContains(t, upstream, "role")
	require.Equal(t, string(mtlsFixture(t, "backend-ca").CertPEM), upstream["certificate"])
	require.ElementsMatch(t, []string{"cert-1", "cert-2", "cert-3"}, pendingCertificates(t, ctx))
}

func TestPoolUpstreamFixtureRequiresCreated(t *testing.T) {
	store := &fakeCertificateStore{postStatus: http.StatusConflict}
	g, ctx := mtlsGatewayUnderTest(t, store, nil)
	require.NoError(t, stepscommon.GenerateResourceAndStore(ctx, "trust", "trust"))
	require.ErrorContains(t, g.poolCertificateFixturesWithoutUsage(ctx, "ca-a", "${CTX:trust}"), "status 201")
	require.ErrorContains(t, g.poolCertificateFixturesWithoutUsage(ctx, "no-such-fixture", "${CTX:trust}"), "unknown fixture")
	require.Empty(t, pendingCertificates(t, ctx))
}

func TestUploadCertificateBodyRegistersOnlyAnAcceptedUpload(t *testing.T) {
	store := &fakeCertificateStore{postStatus: http.StatusBadRequest}
	g, ctx := mtlsGatewayUnderTest(t, store, nil)
	require.NoError(t, tcontext.Set(ctx, "certName", "body-cert"))

	require.NoError(t, g.uploadCertificateBody(ctx, &godog.DocString{Content: `{"name":"${CTX:certName}","usage":"downstream"}`}))
	require.JSONEq(t, `{"name":"body-cert","usage":"downstream"}`, string(store.postBodies[0]))
	published, err := httpx.Published(ctx)
	require.NoError(t, err)
	require.Equal(t, http.StatusBadRequest, published.StatusCode)
	require.Empty(t, pendingCertificates(t, ctx))

	store.postStatus = http.StatusCreated
	require.NoError(t, g.uploadCertificateBody(ctx, &godog.DocString{Content: `not json`}))
	require.Equal(t, "not json", string(store.postBodies[1]))
	require.Equal(t, []string{"cert-2"}, pendingCertificates(t, ctx))
	require.Error(t, g.uploadCertificateBody(ctx, &godog.DocString{Content: `${CTX:missing}`}))
}

func TestUploadOversizedCertificateExceedsTheLimitByATenth(t *testing.T) {
	store := &fakeCertificateStore{postStatus: http.StatusRequestEntityTooLarge}
	g, ctx := mtlsGatewayUnderTest(t, store, nil)
	require.NoError(t, stepscommon.GenerateResourceAndStore(ctx, "big", "big"))
	require.NoError(t, g.uploadOversizedCertificate(ctx, "${CTX:big}", "downstream"))
	var body map[string]string
	require.NoError(t, json.Unmarshal(store.postBodies[0], &body))
	require.Len(t, body["certificate"], certificateUploadLimitBytes+certificateUploadLimitBytes/10)
	require.Equal(t, "downstream", body["usage"])
	require.ErrorContains(t, g.uploadOversizedCertificate(ctx, "literal", "downstream"), "is not generated")
}

func TestDeleteCertificateNamedLooksUpAsAdminAndDeletesAsTheCaller(t *testing.T) {
	store := &fakeCertificateStore{
		listing:    []map[string]any{{"id": "id-a", "name": "pool-a"}, {"id": "id-b", "name": "pool-b"}},
		deleteCode: http.StatusForbidden,
	}
	g, ctx := mtlsGatewayUnderTest(t, adminOnly(store), nil)
	registry, err := cleanup.Of(ctx)
	require.NoError(t, err)
	require.NoError(t, registry.Register(cleanup.Resource{Kind: cleanup.KindCertificate, ID: "id-b", Actor: "admin"}))
	require.NoError(t, tcontext.Set(ctx, "b", "pool-b"))

	require.NoError(t, g.deleteCertificateNamed(ctx, "${CTX:b}"))
	require.Equal(t, []string{"id-b"}, store.deletedIDs)
	published, err := httpx.Published(ctx)
	require.NoError(t, err)
	require.Equal(t, http.StatusForbidden, published.StatusCode)
	require.Equal(t, []string{"id-b"}, pendingCertificates(t, ctx), "a refused delete stays registered")

	store.deleteCode = http.StatusNoContent
	require.NoError(t, g.deleteCertificateNamed(ctx, "pool-b"))
	require.Empty(t, pendingCertificates(t, ctx))
	require.ErrorContains(t, g.deleteCertificateNamed(ctx, "pool-c"), `no certificate named "pool-c"`)
}

func TestDeleteCertificateOnceUnreferenced(t *testing.T) {
	store := &fakeCertificateStore{references: []int{1, 0}, deleteCode: http.StatusOK}
	g, ctx := mtlsGatewayUnderTest(t, store, nil)
	require.NoError(t, g.deleteCertificateOnceUnreferenced(ctx, "named"))
	require.Equal(t, 2, store.listings)
	require.Equal(t, []string{"cert-1"}, store.deletedIDs)

	uncounted := &fakeCertificateStore{listing: []map[string]any{{"id": "x", "name": "named"}}}
	g, ctx = mtlsGatewayUnderTest(t, uncounted, nil)
	require.ErrorContains(t, g.deleteCertificateOnceUnreferenced(ctx, "named"), "without a referencedByApis count")
	require.Equal(t, 1, uncounted.listings, "a listing without a count fails at once")
	require.ErrorContains(t, g.deleteCertificateOnceUnreferenced(ctx, "absent"), `no certificate named "absent"`)
	require.Empty(t, uncounted.deletedIDs)
}

func TestCertificateListAssertions(t *testing.T) {
	ctx := tcontext.WithLocal(context.Background(), tcontext.NewLocal("runner"))
	require.NoError(t, tcontext.Set(ctx, "a", "pool-a"))
	publish(t, ctx, `{"certificates":[
		{"name":"pool-a","usage":"downstream","referencedByApis":0,"isLeaf":true,
		 "warnings":[{"code":"CERT_EXPIRES_SOON","field":"notAfter"}]},
		{"name":"pool-b","usage":"upstream","warnings":[]}],"totalCount":2}`)

	require.NoError(t, certificateListContains(ctx, "contain", "${CTX:a}"))
	require.NoError(t, certificateListContains(ctx, "not contain", "pool-c"))
	require.Error(t, certificateListContains(ctx, "contain", "pool-c"))
	require.Error(t, certificateListContains(ctx, "not contain", "pool-a"))

	require.NoError(t, listedCertificateFieldEquals(ctx, "${CTX:a}", "usage", `"downstream"`))
	require.NoError(t, listedCertificateFieldEquals(ctx, "pool-a", "referencedByApis", "0"))
	require.NoError(t, listedCertificateFieldEquals(ctx, "pool-a", "isLeaf", "true"))
	require.ErrorContains(t, listedCertificateFieldEquals(ctx, "pool-a", "referencedByApis", `"0"`), "expected 0 (string)")
	require.Error(t, listedCertificateFieldEquals(ctx, "pool-a", "isLeaf", "false"))
	require.Error(t, listedCertificateFieldEquals(ctx, "pool-a", "isLeaf", `"true"`))
	require.ErrorContains(t, listedCertificateFieldEquals(ctx, "pool-b", "referencedByApis", "0"), "without field")
	require.ErrorContains(t, listedCertificateFieldEquals(ctx, "pool-c", "usage", `"upstream"`), "not in the listing")

	require.NoError(t, listedCertificateLacksField(ctx, "pool-b", "referencedByApis"))
	require.Error(t, listedCertificateLacksField(ctx, "pool-a", "referencedByApis"))

	require.NoError(t, listedCertificateHasWarning(ctx, "pool-a", "code", "CERT_EXPIRES_SOON"))
	require.NoError(t, listedCertificateHasWarning(ctx, "pool-a", "field", "notAfter"))
	require.Error(t, listedCertificateHasWarning(ctx, "pool-a", "code", "notAfter"))
	require.Error(t, listedCertificateHasWarning(ctx, "pool-b", "code", "CERT_EXPIRES_SOON"))
	require.NoError(t, listedCertificateHasNoWarnings(ctx, "pool-b"))
	require.Error(t, listedCertificateHasNoWarnings(ctx, "pool-a"))

	publish(t, ctx, `{"status":"error"}`)
	require.ErrorContains(t, certificateListContains(ctx, "not contain", "pool-a"), "not a certificate listing")
	httpx.ClearPublished(ctx)
	require.Error(t, certificateListContains(ctx, "not contain", "pool-a"))
}

func TestValidationErrorListed(t *testing.T) {
	ctx := tcontext.WithLocal(context.Background(), tcontext.NewLocal("runner"))
	require.NoError(t, tcontext.Set(ctx, "api", "ref-api-1"))
	publish(t, ctx, `{"status":"error","errors":[
		{"field":"name","message":"name may contain only letters"},
		{"field":"spec.policies[0]","message":"named by ref-api-1"}]}`)

	require.NoError(t, validationErrorListed(ctx, "name", "with message", "name may contain only letters"))
	require.Error(t, validationErrorListed(ctx, "name", "with message", "name may contain"))
	require.NoError(t, validationErrorListed(ctx, "name", "containing", "may contain"))
	require.NoError(t, validationErrorListed(ctx, "spec.policies[0]", "containing", "${CTX:api}"))
	require.NoError(t, validationErrorListed(ctx, "name", "", ""))
	require.Error(t, validationErrorListed(ctx, "role", "", ""))
	require.Error(t, validationErrorListed(ctx, "spec.policies[0]", "with message", "name may contain only letters"))

	publish(t, ctx, `not json`)
	require.ErrorContains(t, validationErrorListed(ctx, "name", "", ""), "not a JSON error response")
}

// settleCounter counts the controller config dumps an observation of the gateway reads.
type settleCounter struct {
	http.Handler
	dumps atomic.Int32
}

func (c *settleCounter) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet && r.URL.Path == "/config_dump" {
		c.dumps.Add(1)
	}
	c.Handler.ServeHTTP(w, r)
}

func TestGatewayChangePendingState(t *testing.T) {
	ctx := tcontext.WithLocal(context.Background(), tcontext.NewLocal("runner"))
	require.False(t, gatewayChangePending(ctx), "nothing changed before a scenario starts")
	markGatewayChanged(ctx)
	require.True(t, gatewayChangePending(ctx))
	markGatewayChanged(ctx)
	require.True(t, gatewayChangePending(ctx))
	clearGatewayChange(ctx)
	require.False(t, gatewayChangePending(ctx))
}

func TestSettleAfterChangeSettlesOnlyWhenSomethingChanged(t *testing.T) {
	fake := &settleCounter{Handler: consistentMTLSGateway(t)}
	g, ctx := mtlsGatewayUnderTest(t, fake, nil)

	require.NoError(t, g.settleAfterChange(ctx))
	require.Zero(t, fake.dumps.Load(), "no change, no settle")

	markGatewayChanged(ctx)
	require.NoError(t, g.settleAfterChange(ctx))
	settled := fake.dumps.Load()
	require.Positive(t, settled, "a change is settled")
	require.False(t, gatewayChangePending(ctx), "a settle clears the change")

	require.NoError(t, g.settleAfterChange(ctx))
	require.Equal(t, settled, fake.dumps.Load(), "a second request settles nothing")
}

func TestExplicitSettleClearsThePendingChange(t *testing.T) {
	g, ctx := mtlsGatewayUnderTest(t, consistentMTLSGateway(t), nil)
	markGatewayChanged(ctx)
	require.NoError(t, g.awaitGatewayApplied(ctx))
	require.False(t, gatewayChangePending(ctx))
}

func TestAFailedSettleKeepsTheChangePending(t *testing.T) {
	fake := consistentMTLSGateway(t)
	fake.controllerStatus = http.StatusForbidden
	g, ctx := mtlsGatewayUnderTest(t, fake, nil)
	markGatewayChanged(ctx)
	require.Error(t, g.awaitGatewayApplied(ctx))
	require.True(t, gatewayChangePending(ctx))
}

func TestMTLSScenarioStartMarksTheGatewayChanged(t *testing.T) {
	fake := consistentMTLSGateway(t)
	fake.pool, fake.listenerNamesCA, fake.secret = map[string][]string{}, false, nil
	g, ctx := mtlsGatewayUnderTest(t, fake, nil)

	_, err := g.beginMTLSScenario(ctx, taggedScenario(t, tagMTLS))
	require.NoError(t, err)
	require.True(t, gatewayChangePending(ctx), "the first request of a scenario settles")
	require.NoError(t, g.settleAfterChange(ctx))
	require.False(t, gatewayChangePending(ctx))
}

func TestStepsThatChangeTheGatewayMarkIt(t *testing.T) {
	fake := consistentMTLSGateway(t)
	g, ctx := mtlsGatewayUnderTest(t, fake, nil)
	require.False(t, gatewayChangePending(ctx))

	require.NoError(t, g.beforeAPIMutation(ctx))
	require.True(t, gatewayChangePending(ctx), "creating, updating or deleting an API")

	clearGatewayChange(ctx)
	require.NoError(t, stepscommon.GenerateResourceAndStore(ctx, "settle-cert", "cert"))
	require.NoError(t, g.poolCertificateFixtures(ctx, "ca-a", "${CTX:cert}", "downstream"))
	require.True(t, gatewayChangePending(ctx), "uploading a certificate")

	clearGatewayChange(ctx)
	require.NoError(t, g.deleteCertificate(ctx, storedCertificate{ID: "cert-1", Name: "x"}))
	require.True(t, gatewayChangePending(ctx), "deleting a certificate")

	clearGatewayChange(ctx)
	fake.extraCerts = []map[string]any{{"id": "cert-9", "name": "named-identity"}}
	require.NoError(t, g.rotateIdentity(ctx, "named-identity", "gw-identity-via-intermediate"))
	require.True(t, gatewayChangePending(ctx), "rotating an identity")
}

func TestPublishedCertificatesRequiresAnArrayAndATotalCount(t *testing.T) {
	tests := []struct {
		name string
		body string
		want int
		ok   bool
	}{
		{name: "null certificates", body: `{"certificates":null,"totalCount":0,"totalBytes":0,"status":"success"}`},
		{name: "no totalCount", body: `{"certificates":[]}`},
		{name: "empty array", body: `{"certificates":[],"totalCount":0}`, ok: true},
		{name: "one certificate", body: `{"certificates":[{"name":"a"}],"totalCount":1}`, want: 1, ok: true},
		{name: "error body", body: `{"status":"error","message":"nope"}`},
		{name: "not JSON", body: `nope`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := tcontext.WithLocal(context.Background(), tcontext.NewLocal("runner"))
			require.NoError(t, tcontext.Set(ctx, httpx.ResponseKey, &httpx.Response{StatusCode: http.StatusOK, Body: []byte(tt.body)}))
			certs, _, err := publishedCertificates(ctx)
			require.Equal(t, tt.ok, err == nil, "%v", err)
			require.Len(t, certs, tt.want)
		})
	}
}

func TestMetricNamedWithPrefixIgnoresLabelValues(t *testing.T) {
	exposition := "# HELP policy_executions_total Executions.\n" +
		"# TYPE policy_executions_total counter\n" +
		"policy_executions_total{api_name=\"mtls_auth_abc\",policy_name=\"mtls-auth\"} 3\n"
	_, found := metricNamedWithPrefix(exposition, "mtls_auth_")
	require.False(t, found)

	for _, withName := range []string{
		exposition + "mtls_auth_denied_total 1\n",
		exposition + "# TYPE mtls_auth_denied_total counter\n",
		exposition + "mtls_auth_denied_total{reason=\"x\"} 1\n",
	} {
		name, found := metricNamedWithPrefix(withName, "mtls_auth_")
		require.True(t, found)
		require.Equal(t, "mtls_auth_denied_total", name)
	}
}

func TestManagementEndpointDeleteWaitsOutCertificateConflicts(t *testing.T) {
	var calls atomic.Int32
	rest := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		require.Equal(t, http.MethodDelete, r.Method)
		require.Equal(t, ManagementBasePathForVersion("1.2.0")+"/certificates/cert-1", r.URL.Path)
		if calls.Add(1) <= 2 {
			w.WriteHeader(http.StatusConflict)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(rest.Close)
	endpoint := managementEndpoint{restURL: rest.URL, version: "1.2.0", authorization: "Basic token"}

	require.NoError(t, endpoint.delete(t.Context(), httpx.NewClient(httpx.Options{MaxRetries: 1}), certificatesCollection, "cert-1"))
	require.Equal(t, int32(3), calls.Load(), "a 409 is retried until the reference is gone")
}

func TestManagementEndpointDeleteRetriesConflictsOnlyForCertificates(t *testing.T) {
	for collection, wantCalls := range map[string]int32{"/llm-proxies": 1, certificatesCollection: 2} {
		var calls atomic.Int32
		rest := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			if calls.Add(1) == 1 {
				w.WriteHeader(http.StatusConflict)
				return
			}
			w.WriteHeader(http.StatusNoContent)
		}))
		endpoint := managementEndpoint{restURL: rest.URL, version: "1.2.0", authorization: "Basic token"}
		err := endpoint.delete(t.Context(), httpx.NewClient(httpx.Options{MaxRetries: 1}), collection, "id-1")
		rest.Close()
		require.Equal(t, wantCalls, calls.Load(), "collection %s", collection)
		require.Equal(t, collection != certificatesCollection, err != nil, "collection %s: %v", collection, err)
	}
}

func TestRawHeaderLines(t *testing.T) {
	ctx := tcontext.WithLocal(context.Background(), tcontext.NewLocal("runner"))
	require.NoError(t, tcontext.Set(ctx, "cred", "YQ=="))
	lines, err := rawHeaderLines(ctx, analyticsTable(t,
		[]string{"authorization", "Basic ${CTX:cred}"},
		[]string{"X-Ctl", `a\rb\nc\td\\e\x00f\xC3\xA9`},
		[]string{"X-Empty", ""}))
	require.NoError(t, err)
	require.Equal(t, []string{"authorization: Basic YQ==", "X-Ctl: a\rb\nc\td\\e\x00f\u00e9", "X-Empty: "}, lines)

	_, err = rawHeaderLines(ctx, nil)
	require.ErrorContains(t, err, "is required")
	_, err = rawHeaderLines(ctx, analyticsTable(t, []string{"A"}))
	require.ErrorContains(t, err, "exactly two cells")
	_, err = rawHeaderLines(ctx, analyticsTable(t, []string{" ", "v"}))
	require.ErrorContains(t, err, "empty header name")
	for value, want := range map[string]string{
		`\`:    "lone backslash",
		`\q`:   `unknown escape \q`,
		`\x4`:  "two hex digits",
		`\xZZ`: "two hex digits",
	} {
		_, err := rawHeaderLines(ctx, analyticsTable(t, []string{"A", value}))
		require.ErrorContains(t, err, want, value)
	}
}

func TestRawHTTPRequestWritesLinesVerbatim(t *testing.T) {
	request := rawHTTPRequest("GET", "/ctx/v1/p", "gw.local",
		[]string{"authorization: Basic YQ==", "Authorization: Basic Yg=="})
	require.Equal(t,
		"GET /ctx/v1/p HTTP/1.1\r\nHost: gw.local\r\nauthorization: Basic YQ==\r\nAuthorization: Basic Yg==\r\n"+
			"Connection: close\r\n\r\n",
		string(request))
}

func TestRawHTTPExchangeSendsTheBytesAndParsesTheResponse(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { _ = listener.Close() }()
	received := make(chan string, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		reader := bufio.NewReader(conn)
		var head strings.Builder
		for {
			line, err := reader.ReadString('\n')
			head.WriteString(line)
			if err != nil || line == "\r\n" {
				break
			}
		}
		received <- head.String()
		_, _ = conn.Write([]byte("HTTP/1.1 401 Unauthorized\r\nWww-Authenticate: Basic realm=\"R\"\r\n" +
			"Content-Length: 5\r\n\r\nnope!"))
	}()

	request := rawHTTPRequest("GET", "/p", "gw", []string{"AUTHORIZATION: Basic YQ==", "Authorization: x"})
	response, err := rawHTTPExchange(context.Background(), listener.Addr().String(), "GET", request)
	require.NoError(t, err)
	require.Equal(t, string(request), <-received)
	require.Equal(t, 401, response.StatusCode)
	require.Equal(t, `Basic realm="R"`, response.Headers.Get("WWW-Authenticate"))
	require.Equal(t, "nope!", string(response.Body))
	require.Equal(t, "GET", response.Method)
}

func TestRawHTTPExchangeReportsAConnectionClosedWithoutAResponse(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { _ = listener.Close() }()
	go func() {
		conn, err := listener.Accept()
		if err == nil {
			_, _ = bufio.NewReader(conn).ReadString('\n')
			_ = conn.Close()
		}
	}()
	_, err = rawHTTPExchange(context.Background(), listener.Addr().String(), "GET", []byte("GET / HTTP/1.1\r\n\r\n"))
	require.ErrorIs(t, err, errClosedWithoutResponse)

	// A connection that cannot be made is not a refusal: the gateway is not there.
	address := listener.Addr().String()
	require.NoError(t, listener.Close())
	_, err = rawHTTPExchange(context.Background(), address, "GET", []byte("GET / HTTP/1.1\r\n\r\n"))
	require.Error(t, err)
	require.NotErrorIs(t, err, errClosedWithoutResponse)
}

func TestRawHTTPExchangeTreatsAPartialResponseAsAnError(t *testing.T) {
	for _, partial := range []string{"HTTP/1.1 401 Unauthorized\r\n", "HTTP/1.1 401 Unauthorized\r\nWww-Authenticate: Basic"} {
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		go func() {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			_, _ = bufio.NewReader(conn).ReadString('\n')
			_, _ = conn.Write([]byte(partial))
			_ = conn.Close()
		}()
		_, err = rawHTTPExchange(context.Background(), listener.Addr().String(), "GET", []byte("GET / HTTP/1.1\r\n\r\n"))
		require.Error(t, err, partial)
		require.NotErrorIs(t, err, errClosedWithoutResponse, "a response cut off part way is not a refusal: %q", partial)
		_ = listener.Close()
	}
}

func TestRawHTTPExchangeStopsWhenTheContextIsCancelled(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { _ = listener.Close() }()
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		time.Sleep(5 * time.Second) // accept the request, then never answer within the test
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	started := time.Now()
	_, err = rawHTTPExchange(ctx, listener.Addr().String(), "GET", []byte("GET / HTTP/1.1\r\n\r\n"))
	require.ErrorIs(t, err, context.DeadlineExceeded)
	require.NotErrorIs(t, err, errClosedWithoutResponse)
	require.Less(t, time.Since(started), 3*time.Second, "cancelling ctx must not wait for the 30 s socket deadline")
}

func TestRawRequestRefused(t *testing.T) {
	ctx := agentTestContext()
	funnel := httpx.NewFunnel(httpx.NewClient(httpx.Options{Timeout: time.Second}), 0, 0)
	const closing = "by closing the connection"
	withStatus := func(n string) (string, string) { return "with status " + n, n }

	require.ErrorContains(t, rawRequestRefused(ctx, closing, ""), "no raw request was sent")
	how, n := withStatus("401")
	require.ErrorContains(t, rawRequestRefused(ctx, how, n), "no raw request was sent")

	// The gateway closed the connection.
	require.NoError(t, tcontext.Set(ctx, keyRawClosedWithoutResponse, true))
	require.NoError(t, rawRequestRefused(ctx, closing, ""))
	require.ErrorContains(t, rawRequestRefused(ctx, how, n), "closed the connection without a response")

	// The gateway answered 401.
	require.NoError(t, tcontext.Set(ctx, keyRawClosedWithoutResponse, false))
	require.NoError(t, funnel.Publish(ctx, &httpx.Response{StatusCode: 401, Method: "GET", URL: "http://gw/p"}))
	require.NoError(t, rawRequestRefused(ctx, how, n))
	require.ErrorContains(t, rawRequestRefused(ctx, closing, ""), "expected the gateway to close the connection")
	how400, n400 := withStatus("400")
	require.ErrorContains(t, rawRequestRefused(ctx, how400, n400), "expected the gateway to refuse the request with status 400")

	// A routing 404 is not the refusal a scenario names.
	require.NoError(t, funnel.Publish(ctx, &httpx.Response{StatusCode: 404, Method: "GET", URL: "http://gw/p"}))
	require.Error(t, rawRequestRefused(ctx, how, n))

	for _, bad := range []string{"200", "302", "500", "x"} {
		how, n := withStatus(bad)
		require.ErrorContains(t, rawRequestRefused(ctx, how, n), "must be a 4xx status", bad)
	}
}

func TestClosedByPeer(t *testing.T) {
	for _, err := range []error{io.EOF, io.ErrUnexpectedEOF, syscall.ECONNRESET, syscall.EPIPE,
		fmt.Errorf("read: %w", syscall.ECONNRESET)} {
		require.True(t, closedByPeer(err), err.Error())
	}
	require.False(t, closedByPeer(errors.New("timeout")))
}

// logReads returns a log reader that serves each log in turn and then keeps serving the last.
func logReads(logs ...string) func(context.Context) string {
	var reads atomic.Int32
	return func(context.Context) string {
		i := min(int(reads.Add(1))-1, len(logs)-1)
		return logs[i]
	}
}

func TestExpandLogTextResolvesScenarioValuesAndRejectsBlankText(t *testing.T) {
	ctx := tcontext.WithLocal(
		tcontext.WithShared(context.Background(), tcontext.NewShared("block")),
		tcontext.NewLocal("runner"),
	)
	require.NoError(t, tcontext.Set(ctx, "apiName", "orders-1234"))

	text, err := expandLogText(ctx, "request-${CTX:apiName}")
	require.NoError(t, err)
	require.Equal(t, "request-orders-1234", text)

	_, err = expandLogText(ctx, "${CTX:missing}")
	require.Error(t, err, "an unknown context value must fail, not match its literal placeholder")
	_, err = expandLogText(ctx, "  ")
	require.Error(t, err)
}

func TestAwaitLogsWaitsForTextWrittenLater(t *testing.T) {
	read := logReads("starting\n", "starting\nready\n")
	err := awaitLogs(context.Background(), read, func(logs string) bool { return strings.Contains(logs, "ready") },
		`the log to contain "ready"`)
	require.NoError(t, err)
}

func TestAwaitLogsFailsWhenTextNeverAppears(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	err := awaitLogs(ctx, logReads("starting\n"), func(logs string) bool { return strings.Contains(logs, "ready") },
		`the log to contain "ready"`)
	require.ErrorContains(t, err, `waiting for the log to contain "ready"`)
}

func TestAwaitLogEventFindsTextOnAnyLineWithTheMarker(t *testing.T) {
	logs := "level=INFO apiName=orders msg=started\n" +
		"level=ERROR apiName=orders msg=failed status=502\n" +
		"level=ERROR apiName=payments msg=failed status=503\n"
	require.NoError(t, awaitLogEvent(context.Background(), logReads(logs), "apiName=orders", "status=502", true, "runtime logs"))

	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	err := awaitLogEvent(ctx, logReads(logs), "apiName=orders", "status=503", true, "runtime logs")
	require.ErrorContains(t, err, `containing "apiName=orders" and "status=503"`,
		"a status on another API's line must not count")
}

func TestAwaitLogEventWithoutTextChecksTheFirstLineWithTheMarker(t *testing.T) {
	leaked := "level=INFO request=included-request header=excluded-request\n"
	err := awaitLogEvent(context.Background(), logReads(leaked), "included-request", "excluded-request", false, "runtime logs")
	require.ErrorContains(t, err, `also contains "excluded-request"`)

	// A line another logger writes later with the same marker, such as a traffic log of the whole
	// request, is not the event the marker identifies.
	logs := "level=INFO request=included-request\n" +
		"component=traffic request=included-request header=excluded-request\n"
	require.NoError(t, awaitLogEvent(context.Background(), logReads(logs), "included-request", "excluded-request", false, "runtime logs"))

	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	err = awaitLogEvent(ctx, logReads("level=INFO other\n"), "included-request", "secret", false, "runtime logs")
	require.ErrorContains(t, err, `to hold an event containing "included-request"`,
		"a missing event must fail, not pass for want of anything to check")
}

// routeDumpJSON builds a dynamic_route_configs dump with the given routes in one virtual host.
func routeDumpJSON(routes ...string) string {
	routes = append(routes, `{"name":"no-api-found","match":{"prefix":"/"},"direct_response":{"status":404}}`)
	return `{"configs":[{"route_config":{"name":"shared_route_config","virtual_hosts":[{"name":"*","routes":[` +
		strings.Join(routes, ",") + `]}]}}]}`
}

func parseRouteDump(t *testing.T, raw string) envoyRouteDump {
	t.Helper()
	var dump envoyRouteDump
	require.NoError(t, json.Unmarshal([]byte(raw), &dump))
	return dump
}

// routeClusters must read each path match Envoy uses, collect the clusters of every matching
// route once, and fail for a matching route that has no named cluster to wait for.
func TestRouteClustersMatchesEnvoyPathShapes(t *testing.T) {
	dump := parseRouteDump(t, routeDumpJSON(
		`{"match":{"safe_regex":{"regex":"^/ctx-1/mcp/?$"},"headers":[{"name":":method"}]},"route":{"cluster":"upstream_main_testbench_3021"}}`,
		`{"match":{"safe_regex":{"regex":"^/ctx-1/mcp/?$"}},"route":{"cluster":"upstream_main_testbench_3021"}}`,
		`{"match":{"path":"/exact"},"route":{"cluster":"exact_cluster"}}`,
		`{"match":{"prefix":"/pre/"},"route":{"weighted_clusters":{"clusters":[{"name":"a"},{"name":"b"}]}}}`,
		`{"match":{"path_separated_prefix":"/sep"},"route":{"cluster":"sep_cluster"}}`,
		`{"match":{"path":"/fixed"},"direct_response":{"status":200}}`,
		`{"match":{"path":"/per-request"},"route":{"cluster_header":"x-cluster"}}`,
		`{"name":"no-api-found","match":{"prefix":"/"},"direct_response":{"status":404}}`,
	))
	for path, want := range map[string][]string{
		"/ctx-1/mcp":  {"upstream_main_testbench_3021"},
		"/ctx-1/mcp/": {"upstream_main_testbench_3021"},
		"/exact":      {"exact_cluster"},
		"/pre/x":      {"a", "b"},
		"/sep":        {"sep_cluster"},
		"/sep/x":      {"sep_cluster"},
	} {
		clusters, matched, err := routeClusters(dump, path)
		require.NoError(t, err, path)
		require.True(t, matched, path)
		require.Equal(t, want, clusters, path)
	}
	// The catch-all no-api-found route and other routes Envoy answers itself never count.
	for _, path := range []string{"/ctx-1/mcpx", "/ctx-10/mcp", "/separate", "/exact/x", "/fixed"} {
		_, matched, err := routeClusters(dump, path)
		require.NoError(t, err, path)
		require.False(t, matched, "a regex or exact path must match the whole path: %s", path)
	}
	_, _, err := routeClusters(dump, "/per-request")
	require.ErrorContains(t, err, "picks its cluster per request")
}

// upstreamReadiness tolerates every state that propagation ends, and passes only when each of
// the route's clusters is active and none is warming.
func TestUpstreamReadiness(t *testing.T) {
	c := []string{"upstream_main_testbench_3021"}
	for name, err := range map[string]error{
		"no route":   upstreamReadiness("/p", nil, false, nil, nil),
		"warming":    upstreamReadiness("/p", c, true, c, c),
		"not active": upstreamReadiness("/p", c, true, nil, []string{"other"}),
	} {
		require.Error(t, err, name)
		require.True(t, retry.IsTransient(err), "%s must be polled through, not fail the wait", name)
	}
	require.NoError(t, upstreamReadiness("/p", c, true, nil, c))
}

// awaitUpstreamForwarding must poll Envoy's admin endpoint through no route, a warming cluster and
// a cluster not yet active, pass once the cluster is active, and send nothing to the data plane.
func TestAwaitUpstreamForwardingWaitsForAWarmCluster(t *testing.T) {
	const route = `{"match":{"safe_regex":{"regex":"^/ctx-1/mcp/?$"}},"route":{"cluster":"upstream_main_testbench_3021"}}`
	const cluster = `{"configs":[{"cluster":{"name":"upstream_main_testbench_3021"}}]}`
	var routeReads atomic.Int32
	var other atomic.Int32
	fake := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/config_dump" {
			other.Add(1)
			w.WriteHeader(http.StatusTeapot)
			return
		}
		stage := routeReads.Load()
		switch r.URL.Query().Get("resource") {
		case "dynamic_route_configs":
			stage = routeReads.Add(1)
			if stage == 1 {
				_, _ = w.Write([]byte(routeDumpJSON()))
				return
			}
			_, _ = w.Write([]byte(routeDumpJSON(route)))
		case "dynamic_warming_clusters":
			if stage == 2 {
				_, _ = w.Write([]byte(cluster))
				return
			}
			_, _ = w.Write([]byte(`{}`))
		case "dynamic_active_clusters":
			if stage <= 3 {
				_, _ = w.Write([]byte(`{}`))
				return
			}
			_, _ = w.Write([]byte(cluster))
		default:
			other.Add(1)
			w.WriteHeader(http.StatusTeapot)
		}
	})
	g, ctx := mtlsGatewayUnderTest(t, fake, nil)
	require.NoError(t, tcontext.Set(ctx, "mcpContext", "/ctx-1"))

	require.NoError(t, g.awaitUpstreamForwarding(ctx, "${CTX:mcpContext}/mcp?x=1"))
	require.Equal(t, int32(4), routeReads.Load(), "no route, warming, not active, then ready")
	require.Zero(t, other.Load(), "the wait reads only Envoy's config dump")
	_, err := httpx.Published(ctx)
	require.Error(t, err, "the wait publishes no response, so the scenario's next check is unaffected")
}

// A forwarding route whose cluster cannot be known in advance fails the wait at once instead of
// timing out.
func TestAwaitUpstreamForwardingFailsFastForARouteWithoutAKnownCluster(t *testing.T) {
	fake := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(routeDumpJSON(`{"match":{"path":"/per-request"},"route":{"cluster_header":"x-cluster"}}`)))
	})
	g, ctx := mtlsGatewayUnderTest(t, fake, nil)
	start := time.Now()
	require.ErrorContains(t, g.awaitUpstreamForwarding(ctx, "/per-request"), "picks its cluster per request")
	require.Less(t, time.Since(start), 5*time.Second)
	require.Error(t, g.awaitUpstreamForwarding(ctx, "${CTX:missing}"))
}

func TestMetadataFieldResolvesTopLevelKeysAndNestedPaths(t *testing.T) {
	metadata := map[string]any{
		"aiMetadata": map[string]any{"model": "gpt-4o-mini", "llmCost": 0.003},
		"flat.key":   "literal",
		"plain":      "value",
	}
	for name, tc := range map[string]struct {
		field string
		want  any
		found bool
	}{
		"top-level key":                       {"plain", "value", true},
		"top-level object":                    {"aiMetadata", metadata["aiMetadata"], true},
		"nested field":                        {"aiMetadata.llmCost", 0.003, true},
		"top-level key that contains a dot":   {"flat.key", "literal", true},
		"nested field that is not there":      {"aiMetadata.promptTokens", nil, false},
		"path through a field that is no map": {"plain.value", nil, false},
		"missing top-level key":               {"missing", nil, false},
		"missing nested object":               {"missing.llmCost", nil, false},
	} {
		t.Run(name, func(t *testing.T) {
			got, found := metadataField(metadata, tc.field)
			if found != tc.found {
				t.Fatalf("metadataField(%q) found = %v, want %v", tc.field, found, tc.found)
			}
			if found && !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("metadataField(%q) = %v, want %v", tc.field, got, tc.want)
			}
		})
	}
}

func TestUntilEventSatisfiesWaitsForTheEventThatCarriesTheField(t *testing.T) {
	check := func(event *analyticsEvent) error {
		if _, ok := traverseJSON(event.Metadata, "isGuardrailHit"); !ok {
			return fmt.Errorf("latest analytics event metadata has no field %q", "isGuardrailHit")
		}
		return nil
	}
	var reads int
	// The first read finds a late event of an earlier request on the same path; the next finds the
	// event the scenario caused as well.
	forPath := func(context.Context) ([]analyticsEvent, error) {
		reads++
		stale := analyticsEvent{Metadata: map[string]any{"other": "x"}}
		if reads == 1 {
			return []analyticsEvent{stale}, nil
		}
		return []analyticsEvent{stale, {Metadata: map[string]any{"isGuardrailHit": "true"}}}, nil
	}
	require.NoError(t, untilEventSatisfies(context.Background(), "/mcp", forPath, check))
	require.Equal(t, 2, reads)
}

func TestUntilEventSatisfiesFindsTheRightEventBehindALateOne(t *testing.T) {
	check := func(event *analyticsEvent) error {
		if _, ok := traverseJSON(event.Metadata, "isGuardrailHit"); !ok {
			return fmt.Errorf("latest analytics event metadata has no field %q", "isGuardrailHit")
		}
		return nil
	}
	var reads int
	// Both events are already buffered, and the late event of the earlier request was stored last:
	// the newest event of the path is the wrong one, and the step must still find the right one.
	forPath := func(context.Context) ([]analyticsEvent, error) {
		reads++
		return []analyticsEvent{
			{Metadata: map[string]any{"isGuardrailHit": "true"}},
			{Metadata: map[string]any{"other": "x"}},
		}, nil
	}
	require.NoError(t, untilEventSatisfies(context.Background(), "/mcp", forPath, check))
	require.Equal(t, 1, reads)
}

// TestOIDCTokenStepIsBound runs the mint step through godog to show it is bound: with no testbench
// in the topology it fails. An unbound step would fail with the same status, so the output must
// not report it as undefined.
func TestOIDCTokenStepIsBound(t *testing.T) {
	dir := t.TempDir()
	feature := "Feature: the OIDC token step\n  Scenario: the mint step is bound\n" +
		"    When I mint a JWT token from the testbench OIDC provider expiring in 60 seconds and store it as \"token\" with claims:\n" +
		"      \"\"\"\n      {}\n      \"\"\"\n"
	require.NoError(t, os.WriteFile(filepath.Join(dir, "steps.feature"), []byte(feature), 0o600))
	var out strings.Builder
	gateway := &Gateway{topo: &frameworkruntime.Topology{}}
	suite := godog.TestSuite{
		ScenarioInitializer: gateway.registerOIDCTokenSteps,
		Options:             &godog.Options{Format: "pretty", Paths: []string{dir}, Strict: true, NoColors: true, Output: &out},
	}
	require.Equal(t, 1, suite.Run(), "expected the bound step to fail without a testbench")
	require.NotContains(t, out.String(), "undefined", "the mint step is not bound")
}

// TestMintOIDCTokenSendsClaimsWithExpiry checks the request the step sends and the token it returns.
func TestMintOIDCTokenSendsClaimsWithExpiry(t *testing.T) {
	var got map[string]any
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/mint" {
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
		}
		dec := json.NewDecoder(r.Body)
		dec.UseNumber()
		if err := dec.Decode(&got); err != nil {
			t.Errorf("decoding the claims: %v", err)
		}
		_, _ = w.Write([]byte(`{"token":"a.b.c"}`))
	}))
	defer srv.Close()

	exp := time.Unix(1_800_000_000, 0)
	token, err := mintOIDCTokenAt(context.Background(), oidcTestClient(t, srv), srv.URL+"/",
		`{"iss":"https://nobody.example.com","groups":["a","b"],"level":5}`, exp)
	require.NoError(t, err)
	require.Equal(t, "a.b.c", token)
	require.Equal(t, "https://nobody.example.com", got["iss"])
	require.Equal(t, []any{"a", "b"}, got["groups"], "a list claim must reach the provider as a list")
	require.Equal(t, "5", got["level"].(json.Number).String(), "a number claim must reach the provider as a number")
	require.Equal(t, "1800000000", got["exp"].(json.Number).String())
	require.Equal(t, "1799996400", got["iat"].(json.Number).String(), "iat must be one hour before exp")
}

// TestMintOIDCTokenAllowsEmptyClaims shows an empty DocString mints a token with only exp and iat.
func TestMintOIDCTokenAllowsEmptyClaims(t *testing.T) {
	var got map[string]any
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&got)
		_, _ = w.Write([]byte(`{"token":"x.y.z"}`))
	}))
	defer srv.Close()
	_, err := mintOIDCTokenAt(context.Background(), oidcTestClient(t, srv), srv.URL, "", time.Now())
	require.NoError(t, err)
	require.Len(t, got, 2, "only exp and iat are expected, got %v", got)
}

// TestMintOIDCTokenRejectsBadInput covers claims the step refuses and answers it cannot use.
func TestMintOIDCTokenRejectsBadInput(t *testing.T) {
	ok := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"token":"a.b.c"}`))
	}))
	defer ok.Close()
	failing := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "boom", http.StatusInternalServerError)
	}))
	defer failing.Close()
	empty := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{}`))
	}))
	defer empty.Close()

	cases := []struct {
		name, claims, want string
		srv                *httptest.Server
	}{
		{"exp set", `{"exp":1}`, `must not set "exp"`, ok},
		{"iat set", `{"iat":1}`, `must not set "iat"`, ok},
		{"not JSON", `{`, "parsing the claims", ok},
		{"server error", `{}`, "failed: 500", failing},
		{"no token", `{}`, "has no token", empty},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := mintOIDCTokenAt(context.Background(), oidcTestClient(t, c.srv), c.srv.URL, c.claims, time.Now())
			require.ErrorContains(t, err, c.want)
		})
	}
}

// TestIdentityProviderTLSConfig shows the framework certificate loads and anything else is refused.
func TestIdentityProviderTLSConfig(t *testing.T) {
	_, err := identityProviderClient()
	require.NoError(t, err)
	_, err = identityProviderTLSConfig([]byte("not a certificate"))
	require.Error(t, err)
}

// oidcTestClient returns an httpx client that trusts only the test server's certificate, the way
// the step trusts only the identity provider's.
func oidcTestClient(t *testing.T, srv *httptest.Server) *httpx.Client {
	t.Helper()
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	tlsConfig, err := identityProviderTLSConfig(certPEM)
	require.NoError(t, err)
	return httpx.NewClient(httpx.Options{TLSClientConfig: tlsConfig})
}

// mcpTestBase points the steps at a test server and supplies fixed scenario headers and Host. The
// steps use nothing else of Base.
type mcpTestBase struct {
	Base
	url     string
	headers map[string]string
	host    string
}

func (f mcpTestBase) GatewayURL(path string) (string, error)            { return f.url + path, nil }
func (f mcpTestBase) ScenarioHeaders(context.Context) map[string]string { return f.headers }
func (f mcpTestBase) RequestHost(context.Context) string                { return f.host }

type mcpAddInput struct {
	A float64 `json:"a"`
	B float64 `json:"b"`
}

// newMCPToolServer is an SDK server with the testbench's add tool and its answer.
func newMCPToolServer() *mcp.Server {
	server := mcp.NewServer(&mcp.Implementation{Name: "steps-test", Version: "1.0.0"}, nil)
	mcp.AddTool(server, &mcp.Tool{Name: "add", Description: "Adds two numbers"},
		func(_ context.Context, _ *mcp.CallToolRequest, in mcpAddInput) (*mcp.CallToolResult, any, error) {
			text := fmt.Sprintf("The sum of %v and %v is %v.", in.A, in.B, in.A+in.B)
			return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: text}}}, nil, nil
		})
	return server
}

// mcpDiscoverServer answers server/discover and keeps no session, like the testbench mcp service.
func mcpDiscoverServer(t *testing.T) *httptest.Server {
	t.Helper()
	server := newMCPToolServer()
	handler := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return server },
		&mcp.StreamableHTTPOptions{Stateless: true})
	return startMCPServer(t, handler)
}

// mcpLegacyServer refuses server/discover and issues session ids, like the testbench mcp-legacy
// service, so a client has to fall back to initialize.
func mcpLegacyServer(t *testing.T) *httptest.Server {
	t.Helper()
	return startMCPServer(t, mcpLegacyHandler())
}

// mcpLegacyHandler is the handler behind mcpLegacyServer.
func mcpLegacyHandler() http.Handler {
	server := newMCPToolServer()
	handler := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return server }, nil)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		r.Body = io.NopCloser(bytes.NewReader(body))
		var envelope struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
		}
		if json.Unmarshal(body, &envelope) == nil && envelope.Method == "server/discover" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":` + string(envelope.ID) +
				`,"error":{"code":-32601,"message":"Method not found"}}`))
			return
		}
		handler.ServeHTTP(w, r)
	})
}

func startMCPServer(t *testing.T, handler http.Handler) *httptest.Server {
	t.Helper()
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	return server
}

func newMCPScenarioContext() context.Context {
	return tcontext.WithLocal(context.Background(), tcontext.NewLocal("test-runner"))
}

func mcpConnected(t *testing.T, server *httptest.Server) (*Gateway, context.Context) {
	t.Helper()
	gateway := &Gateway{base: mcpTestBase{url: server.URL}}
	ctx := newMCPScenarioContext()
	if err := gateway.mcpSDKConnect(ctx, "/mcp"); err != nil {
		t.Fatalf("mcpSDKConnect: %v", err)
	}
	t.Cleanup(func() { closeMCPSDKSession(ctx) })
	return gateway, ctx
}

func mcpAddArguments() *godog.DocString { return &godog.DocString{Content: `{"a":1,"b":2}`} }

// A server without server/discover makes the client open the session with initialize.
func TestMCPSDKClientFallsBackToInitialize(t *testing.T) {
	gateway, ctx := mcpConnected(t, mcpLegacyServer(t))

	require.NoError(t, gateway.mcpSDKHandshakeShouldBe(ctx, "initialize"))
	require.ErrorContains(t, gateway.mcpSDKHandshakeShouldBe(ctx, "server/discover"), "server/discover alone")
	require.NoError(t, gateway.mcpSDKProtocolVersionShouldBe(ctx, "2025-11-25"))
	require.ErrorContains(t, gateway.mcpSDKProtocolVersionShouldBe(ctx, "2026-07-28"), `got "2025-11-25"`)
	require.NoError(t, gateway.mcpSDKSessionIDShouldBe(ctx, "a"))
	require.ErrorContains(t, gateway.mcpSDKSessionIDShouldBe(ctx, "no"), "to have no session id")

	require.NoError(t, gateway.mcpSDKCallTool(ctx, "add", mcpAddArguments()))
	require.NoError(t, gateway.mcpSDKToolResultTextShouldBe(ctx, "The sum of 1 and 2 is 3."))
	require.ErrorContains(t, gateway.mcpSDKToolResultTextShouldBe(ctx, "something else"), `got "The sum of 1 and 2 is 3."`)
}

// A server that answers server/discover lets the client skip initialize altogether.
func TestMCPSDKClientUsesServerDiscover(t *testing.T) {
	gateway, ctx := mcpConnected(t, mcpDiscoverServer(t))

	require.NoError(t, gateway.mcpSDKHandshakeShouldBe(ctx, "server/discover"))
	require.ErrorContains(t, gateway.mcpSDKHandshakeShouldBe(ctx, "initialize"), "with initialize")
	require.NoError(t, gateway.mcpSDKProtocolVersionShouldBe(ctx, "2026-07-28"))
	require.NoError(t, gateway.mcpSDKSessionIDShouldBe(ctx, "no"))
	require.ErrorContains(t, gateway.mcpSDKSessionIDShouldBe(ctx, "a"), "has none")

	require.NoError(t, gateway.mcpSDKCallTool(ctx, "add", mcpAddArguments()))
	require.NoError(t, gateway.mcpSDKToolResultTextShouldBe(ctx, "The sum of 1 and 2 is 3."))
}

// Every step but connect needs an open session, and an unknown handshake name is refused.
func TestMCPSDKStepsNeedAnOpenSession(t *testing.T) {
	gateway := &Gateway{base: mcpTestBase{}}
	ctx := newMCPScenarioContext()

	require.ErrorContains(t, gateway.mcpSDKHandshakeShouldBe(ctx, "initialize"), "no MCP SDK session is open")
	require.ErrorContains(t, gateway.mcpSDKProtocolVersionShouldBe(ctx, "2025-11-25"), "no MCP SDK session is open")
	require.ErrorContains(t, gateway.mcpSDKSessionIDShouldBe(ctx, "a"), "no MCP SDK session is open")
	require.ErrorContains(t, gateway.mcpSDKCallTool(ctx, "add", mcpAddArguments()), "no MCP SDK session is open")
	require.ErrorContains(t, gateway.mcpSDKToolResultTextShouldBe(ctx, "x"), "no MCP SDK session is open")
	require.ErrorContains(t, gateway.mcpSDKClose(ctx), "no MCP SDK session is open")

	gateway, ctx = mcpConnected(t, mcpDiscoverServer(t))
	require.ErrorContains(t, gateway.mcpSDKHandshakeShouldBe(ctx, "hello"), "unknown handshake")
	require.ErrorContains(t, gateway.mcpSDKToolResultTextShouldBe(ctx, "x"), "no tool has been called")
	require.ErrorContains(t, gateway.mcpSDKCallTool(ctx, "add", &godog.DocString{Content: `[1,2]`}), "must be a JSON object")
}

// Closing forgets the session, so the next scenario on the runner starts without one.
func TestCloseMCPSDKSessionForgetsTheSession(t *testing.T) {
	gateway, ctx := mcpConnected(t, mcpDiscoverServer(t))
	closeMCPSDKSession(ctx)
	require.ErrorContains(t, gateway.mcpSDKHandshakeShouldBe(ctx, "server/discover"), "no MCP SDK session is open")
}

// The scenario's headers and Host override reach every request the client sends, the handshake
// included, so a token set with the header steps authenticates the whole session. The headers the
// SDK chooses stay the SDK's even when the scenario has set them for a hand-written request.
func TestMCPSDKClientCarriesTheScenarioHeadersOnEveryRequest(t *testing.T) {
	type seen struct{ method, authorization, contentType, host string }
	var requests []seen
	inner := newMCPToolServer()
	// The SDK server refuses a non-localhost Host on a localhost listener (DNS rebinding
	// protection); this server exists only to record what the client sends.
	handler := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return inner },
		&mcp.StreamableHTTPOptions{Stateless: true, DisableLocalhostProtection: true})
	server := startMCPServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		r.Body = io.NopCloser(bytes.NewReader(body))
		var envelope struct {
			Method string `json:"method"`
		}
		_ = json.Unmarshal(body, &envelope)
		requests = append(requests, seen{envelope.Method, r.Header.Get("Authorization"),
			r.Header.Get("Content-Type"), r.Host})
		handler.ServeHTTP(w, r)
	}))

	gateway := &Gateway{base: mcpTestBase{url: server.URL, host: "mcp.example.test", headers: map[string]string{
		"Authorization":  "Bearer test-token",
		"content-type":   "text/plain",
		"Accept":         "text/plain",
		"Last-Event-ID":  "1",
		"Mcp-Session-Id": "stale-session",
	}}}
	ctx := newMCPScenarioContext()
	require.NoError(t, gateway.mcpSDKConnect(ctx, "/mcp"))
	t.Cleanup(func() { closeMCPSDKSession(ctx) })
	require.NoError(t, gateway.mcpSDKCallTool(ctx, "add", mcpAddArguments()))
	require.NoError(t, gateway.mcpSDKToolResultTextShouldBe(ctx, "The sum of 1 and 2 is 3."))
	require.NoError(t, gateway.mcpSDKSessionIDShouldBe(ctx, "no"))

	methods := make([]string, 0, len(requests))
	for _, request := range requests {
		methods = append(methods, request.method)
		require.Equal(t, "Bearer test-token", request.authorization, "request %q", request.method)
		require.Equal(t, "mcp.example.test", request.host, "request %q", request.method)
		require.Equal(t, "application/json", request.contentType, "request %q", request.method)
	}
	require.Contains(t, methods, "server/discover")
	require.Contains(t, methods, "tools/call")
}

// A tool call that fails leaves no answer behind, so the result step cannot pass against the
// answer of an earlier call.
func TestMCPSDKFailedCallForgetsTheEarlierResult(t *testing.T) {
	gateway, ctx := mcpConnected(t, mcpDiscoverServer(t))
	require.NoError(t, gateway.mcpSDKCallTool(ctx, "add", mcpAddArguments()))
	require.NoError(t, gateway.mcpSDKToolResultTextShouldBe(ctx, "The sum of 1 and 2 is 3."))

	require.Error(t, gateway.mcpSDKCallTool(ctx, "no-such-tool", mcpAddArguments()))
	require.ErrorContains(t, gateway.mcpSDKToolResultTextShouldBe(ctx, "The sum of 1 and 2 is 3."),
		"no tool has been called")
}

// Connecting and calling a tool clear the response an earlier request published, so a generic
// response assertion placed after an SDK step fails instead of passing against that response.
func TestMCPSDKStepsClearThePublishedResponse(t *testing.T) {
	gateway := &Gateway{base: mcpTestBase{url: mcpDiscoverServer(t).URL}}
	ctx := newMCPScenarioContext()
	t.Cleanup(func() { closeMCPSDKSession(ctx) })

	require.NoError(t, tcontext.Set(ctx, httpx.ResponseKey, &httpx.Response{StatusCode: http.StatusOK}))
	require.NoError(t, gateway.mcpSDKConnect(ctx, "/mcp"))
	_, err := httpx.Published(ctx)
	require.ErrorContains(t, err, "no response has been published", "connecting must clear it")

	require.NoError(t, tcontext.Set(ctx, httpx.ResponseKey, &httpx.Response{StatusCode: http.StatusOK}))
	require.NoError(t, gateway.mcpSDKCallTool(ctx, "add", mcpAddArguments()))
	_, err = httpx.Published(ctx)
	require.ErrorContains(t, err, "no response has been published", "calling a tool must clear it")
}

// Connecting again ends the scenario's earlier session first, so a scenario that reconnects does
// not leave a session open on the server.
func TestMCPSDKReconnectEndsTheEarlierSession(t *testing.T) {
	var deletes atomic.Int32
	legacy := mcpLegacyHandler()
	server := startMCPServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete {
			deletes.Add(1)
		}
		legacy.ServeHTTP(w, r)
	}))

	gateway, ctx := mcpConnected(t, server)
	first, err := currentMCPSDKSession(ctx)
	require.NoError(t, err)
	require.NotEmpty(t, first.session.ID())
	require.Zero(t, deletes.Load())

	require.NoError(t, gateway.mcpSDKConnect(ctx, "/mcp"))
	require.Equal(t, int32(1), deletes.Load(), "the earlier session must be ended when the scenario connects again")
	second, err := currentMCPSDKSession(ctx)
	require.NoError(t, err)
	require.NotEqual(t, first.session.ID(), second.session.ID())

	closeMCPSDKSession(ctx)
	require.Equal(t, int32(2), deletes.Load())
}

// A tool that ran but failed answers with isError set and no JSON-RPC error. The result step fails
// on it even when the text is the one expected.
func TestMCPSDKToolResultStepRejectsAToolError(t *testing.T) {
	server := mcp.NewServer(&mcp.Implementation{Name: "steps-test", Version: "1.0.0"}, nil)
	mcp.AddTool(server, &mcp.Tool{Name: "add", Description: "Fails with the usual answer"},
		func(context.Context, *mcp.CallToolRequest, mcpAddInput) (*mcp.CallToolResult, any, error) {
			return &mcp.CallToolResult{IsError: true,
				Content: []mcp.Content{&mcp.TextContent{Text: "The sum of 1 and 2 is 3."}}}, nil, nil
		})
	handler := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return server },
		&mcp.StreamableHTTPOptions{Stateless: true})

	gateway, ctx := mcpConnected(t, startMCPServer(t, handler))
	require.NoError(t, gateway.mcpSDKCallTool(ctx, "add", mcpAddArguments()))
	require.ErrorContains(t, gateway.mcpSDKToolResultTextShouldBe(ctx, "The sum of 1 and 2 is 3."),
		"it reported an error")
}

// Closing the client sends the DELETE that ends the session and forgets the session, so a later
// SDK step reports that no session is open. A DELETE the server refuses fails the step, and the
// session is forgotten all the same.
func TestMCPSDKCloseStepEndsTheSession(t *testing.T) {
	var deletes atomic.Int32
	var refuse atomic.Bool
	legacy := mcpLegacyHandler()
	server := startMCPServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete {
			deletes.Add(1)
			if refuse.Load() {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
		}
		legacy.ServeHTTP(w, r)
	}))

	gateway, ctx := mcpConnected(t, server)
	require.NoError(t, tcontext.Set(ctx, httpx.ResponseKey, &httpx.Response{StatusCode: http.StatusOK}))
	require.NoError(t, gateway.mcpSDKClose(ctx))
	require.Equal(t, int32(1), deletes.Load(), "closing must end the session on the server")
	_, err := httpx.Published(ctx)
	require.ErrorContains(t, err, "no response has been published", "closing must clear it")
	require.ErrorContains(t, gateway.mcpSDKHandshakeShouldBe(ctx, "initialize"), "no MCP SDK session is open")

	refuse.Store(true)
	require.NoError(t, gateway.mcpSDKConnect(ctx, "/mcp"))
	require.ErrorContains(t, gateway.mcpSDKClose(ctx), "closing the MCP SDK client")
	require.Equal(t, int32(2), deletes.Load())
	require.ErrorContains(t, gateway.mcpSDKHandshakeShouldBe(ctx, "initialize"), "no MCP SDK session is open")
}

// A Backend's name can stay in the config dump after the Backend is deleted, so its delete sets
// no expectation. It doesn't clear one either: an API with the same name keeps its own, so the
// dump wait still covers that API. Other deletes still wait for the name to vanish.
func TestADeletedBackendLeavesNoDumpExpectation(t *testing.T) {
	ctx := tcontext.WithLocal(
		tcontext.WithShared(context.Background(), tcontext.NewShared("block")),
		tcontext.NewLocal("runner"),
	)
	expectDeletedInDump(ctx, collBackends, "never-created")
	_, set := tcontext.Get(ctx, keyDumpExpectations)
	require.False(t, set, "deleting a Backend set a config dump expectation")

	expectInDump(ctx, "orders-eu", true) // an API that shares the Backend's name
	expectInDump(ctx, "orders-mcp", true)
	expectDeletedInDump(ctx, collBackends, "orders-eu")
	expectDeletedInDump(ctx, collMCPProxies, "orders-mcp")

	v, ok := tcontext.Get(ctx, keyDumpExpectations)
	require.True(t, ok)
	require.Equal(t, map[string]bool{"orders-eu": true, "orders-mcp": false}, v)
}

// The controller's config dump lists APIs, so a Backend no API names yet never appears in it:
// creating or updating one sets no expectation, where creating any other resource does.
func TestACreatedBackendSetsNoDumpExpectation(t *testing.T) {
	ctx := tcontext.WithLocal(
		tcontext.WithShared(context.Background(), tcontext.NewShared("block")),
		tcontext.NewLocal("runner"),
	)
	expectAfterMutation(ctx, http.MethodPost, collBackends, "orders-eu", true)
	expectAfterMutation(ctx, http.MethodPut, collBackends, "orders-eu", true)
	_, set := tcontext.Get(ctx, keyDumpExpectations)
	require.False(t, set, "a Backend was expected in the config dump")

	expectAfterMutation(ctx, http.MethodPost, collMCPProxies, "orders-mcp", true)
	expectAfterMutation(ctx, http.MethodDelete, collAgents, "orders-agent", false)
	expectAfterMutation(ctx, http.MethodDelete, collBackends, "orders-eu", false)
	v, ok := tcontext.Get(ctx, keyDumpExpectations)
	require.True(t, ok)
	require.Equal(t, map[string]bool{"orders-mcp": true, "orders-agent": false}, v)
}
