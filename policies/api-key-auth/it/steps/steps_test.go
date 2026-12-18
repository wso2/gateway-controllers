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
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/wso2/api-platform/tests/framework/core/components"
	frameworkruntime "github.com/wso2/api-platform/tests/framework/core/runtime"
	"github.com/wso2/api-platform/tests/framework/core/util/httpx"
	"github.com/wso2/api-platform/tests/framework/core/util/tcontext"
)

type fakeBase struct {
	url     string
	headers map[string]string
	host    string
	// replicas maps an ordinal word to the base URL of that gateway replica.
	replicas map[string]string
	// unaddressed, when set, is the error GatewayURL returns, as for a block with replicas.
	unaddressed error
}

func (f fakeBase) GatewayURLAt(ordinal, path string) (string, error) {
	base, ok := f.replicas[ordinal]
	if !ok {
		return "", fmt.Errorf("no gateway %q", ordinal)
	}
	return base + path, nil
}

func (f fakeBase) GatewayURL(path string) (string, error) {
	if f.unaddressed != nil {
		return "", f.unaddressed
	}
	return f.url + path, nil
}

func (f fakeBase) ScenarioHeaders(context.Context) map[string]string { return f.headers }

func (f fakeBase) RequestHost(context.Context) string { return f.host }

func newScenarioContext() context.Context {
	return tcontext.WithLocal(context.Background(), tcontext.NewLocal("test-runner"))
}

func topologyAt(t *testing.T, addr net.Addr) *frameworkruntime.Topology {
	t.Helper()
	port := addr.(*net.TCPAddr).Port
	definition := &components.Definition{
		Name: "platform-gateway", Alias: "platform-gateway",
		Endpoints: []components.Endpoint{{Name: "http", Port: port, Scheme: "http"}},
	}
	instance, err := components.NewInstance(definition, 0, 1, "127.0.0.1", map[int]int{port: port})
	require.NoError(t, err)
	instances := components.NewSet()
	require.NoError(t, instances.Add(instance))
	return &frameworkruntime.Topology{Instances: instances}
}

func newStepsWithServer(t *testing.T, handler http.HandlerFunc) *Steps {
	t.Helper()
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	steps := newSteps(fakeBase{url: server.URL}, topologyAt(t, server.Listener.Addr()))
	steps.funnel = httpx.NewFunnel(httpx.NewClient(httpx.Options{Timeout: 5 * time.Second}), 0, 0)
	return steps
}

func cells(pairs ...[2]string) [][2]string { return pairs }

func TestGenerateSizedValueExactLength(t *testing.T) {
	ctx := newScenarioContext()
	steps := &Steps{}

	require.NoError(t, steps.generateSizedValue(ctx, 10, "ab", "divides"))
	divides, ok := tcontext.Get(ctx, "divides")
	require.True(t, ok)
	require.Equal(t, "ababababab", divides)

	require.NoError(t, steps.generateSizedValue(ctx, 7, "abc", "notDivides"))
	notDivides, _ := tcontext.Get(ctx, "notDivides")
	require.Equal(t, "abcabca", notDivides)

	require.NoError(t, steps.generateSizedValue(ctx, 1, "x", "single"))
	single, _ := tcontext.Get(ctx, "single")
	require.Equal(t, "x", single)
}

func TestIsConnectionRejection(t *testing.T) {
	require.True(t, isConnectionRejection(io.EOF))
	require.True(t, isConnectionRejection(io.ErrUnexpectedEOF))
	require.True(t, isConnectionRejection(fmt.Errorf("wrapped: %w", io.EOF)))
	require.True(t, isConnectionRejection(errors.New("read tcp 127.0.0.1:1234: connection reset by peer")))
	require.False(t, isConnectionRejection(context.DeadlineExceeded))
	require.False(t, isConnectionRejection(errors.New("no such host")))
}

func TestSendRequestExpectingRejectionAcceptsAnAbruptConnectionClose(t *testing.T) {
	steps := newStepsWithServer(t, func(w http.ResponseWriter, _ *http.Request) {
		hijacker, ok := w.(http.Hijacker)
		require.True(t, ok)
		conn, _, err := hijacker.Hijack()
		require.NoError(t, err)
		_ = conn.Close()
	})
	require.NoError(t, steps.sendRequestExpectingRejection(newScenarioContext(), "GET", "/probe"))
}

func TestSendRequestExpectingRejectionFailsOnSuccess(t *testing.T) {
	steps := newStepsWithServer(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	err := steps.sendRequestExpectingRejection(newScenarioContext(), "GET", "/probe")
	require.ErrorContains(t, err, "expected the gateway to reject the request")
}

func TestSendRequestExpectingRejectionFailsOnATimeout(t *testing.T) {
	release := make(chan struct{})
	// Must close before the server's cleanup, which waits for in-flight handlers.
	defer close(release)
	steps := newStepsWithServer(t, func(http.ResponseWriter, *http.Request) { <-release })
	steps.funnel = httpx.NewFunnel(httpx.NewClient(httpx.Options{Timeout: 50 * time.Millisecond}), 0, 0)

	err := steps.sendRequestExpectingRejection(newScenarioContext(), "GET", "/probe")
	require.Error(t, err)
	require.NotContains(t, err.Error(), "expected the gateway to reject the request")
}

func TestConcurrentCyclingRowsParsesValuesAndAbsentMarker(t *testing.T) {
	ctx := newScenarioContext()
	require.NoError(t, tcontext.Set(ctx, "k1", "secret-value"))

	rows, err := concurrentCyclingRows(ctx, cells(
		[2]string{"${CTX:k1}", "200"},
		[2]string{"bad", "401"},
		[2]string{absentHeaderMarker, "401"},
	))
	require.NoError(t, err)
	require.Equal(t, []concurrentCyclingRow{
		{value: "secret-value", status: 200},
		{value: "bad", status: 401},
		{absent: true, status: 401},
	}, rows)
}

func TestSendConcurrentCyclingRequestsRecordsEachOutcome(t *testing.T) {
	var absent atomic.Int32
	steps := newStepsWithServer(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.Header.Get("API-Key") {
		case "good":
			w.WriteHeader(http.StatusOK)
		case "":
			absent.Add(1)
			w.WriteHeader(http.StatusUnauthorized)
		default:
			w.WriteHeader(http.StatusUnauthorized)
		}
	})
	ctx := newScenarioContext()

	require.NoError(t, steps.sendConcurrentCycling(ctx, 30, "GET", "/probe", "API-Key", cells(
		[2]string{"good", "200"},
		[2]string{"bad", "401"},
		[2]string{absentHeaderMarker, "401"},
	)))
	require.NoError(t, steps.everyConcurrentResponseMatchesExpectedStatus(ctx))
	require.EqualValues(t, 10, absent.Load(), "every third request omits the header")

	require.Error(t, steps.sendConcurrentCycling(ctx, 0, "GET", "/probe", "API-Key", cells([2]string{"good", "200"})))
}

func TestEveryConcurrentResponseMatchesExpectedStatus(t *testing.T) {
	ctx := newScenarioContext()
	steps := &Steps{}

	require.Error(t, steps.everyConcurrentResponseMatchesExpectedStatus(ctx), "nothing was sent")

	require.NoError(t, tcontext.Set(ctx, keyConcurrentOutcomes, []concurrentCyclingOutcome{
		{row: concurrentCyclingRow{value: "k1", status: 200}, gotStatus: 200},
		{row: concurrentCyclingRow{absent: true, status: 401}, gotStatus: 401},
	}))
	require.NoError(t, steps.everyConcurrentResponseMatchesExpectedStatus(ctx))

	require.NoError(t, tcontext.Set(ctx, keyConcurrentOutcomes, []concurrentCyclingOutcome{
		{row: concurrentCyclingRow{value: "secret-key-value", status: 200}, gotStatus: 401},
		{row: concurrentCyclingRow{value: "k1", status: 200}, requestErr: errors.New("boom")},
	}))
	err := steps.everyConcurrentResponseMatchesExpectedStatus(ctx)
	require.ErrorContains(t, err, "want 200, got 401")
	require.ErrorContains(t, err, "transport error (boom)")
	require.NotContains(t, err.Error(), "secret-key-value", "a key is masked in the failure")
}

func TestBackgroundTrafficRecordsAndStops(t *testing.T) {
	var hits atomic.Int32
	steps := newStepsWithServer(t, func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.Header.Get("API-Key") == "good" {
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
	})
	ctx := newScenarioContext()

	require.NoError(t, steps.startBackgroundTraffic(ctx, "GET", "/probe", "API-Key", "bad", "probe"))
	require.Error(t, steps.startBackgroundTraffic(ctx, "GET", "/probe", "API-Key", "bad", "probe"))

	require.Eventually(t, func() bool { return hits.Load() >= 3 }, 2*time.Second, 20*time.Millisecond)

	require.NoError(t, steps.stopBackgroundTraffic(ctx, "probe"))
	require.NoError(t, steps.backgroundTrafficAtLeastAttempts(ctx, "probe", 1))
	require.NoError(t, steps.backgroundTrafficNeverReceivedStatus(ctx, "probe", http.StatusOK))
	require.Error(t, steps.backgroundTrafficNeverReceivedStatus(ctx, "probe", http.StatusUnauthorized))
	require.Error(t, steps.backgroundTrafficAtLeastAttempts(ctx, "probe", 1000))
	require.Error(t, steps.stopBackgroundTraffic(ctx, "unknown"))
}

func TestStopAllBackgroundTrafficStopsEveryProbe(t *testing.T) {
	steps := newStepsWithServer(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	ctx := newScenarioContext()

	require.NoError(t, steps.startBackgroundTraffic(ctx, "GET", "/probe", "X", "1", "a"))
	require.NoError(t, steps.startBackgroundTraffic(ctx, "GET", "/probe", "X", "1", "b"))
	running, err := steps.backgroundProbes(ctx)
	require.NoError(t, err)
	probes := make([]*backgroundTrafficProbe, 0, len(running))
	for _, probe := range running {
		probes = append(probes, probe)
	}
	require.Len(t, probes, 2)

	steps.stopAllBackgroundTraffic(ctx)

	for _, probe := range probes {
		select {
		case <-probe.done:
		default:
			t.Fatal("a probe did not stop")
		}
	}
	after, err := steps.backgroundProbes(ctx)
	require.NoError(t, err)
	require.Empty(t, after)
	require.NoError(t, steps.startBackgroundTraffic(ctx, "GET", "/probe", "X", "1", "a"))
	steps.stopAllBackgroundTraffic(ctx)
}

func TestRememberAndForgetStoppedProcess(t *testing.T) {
	ctx := newScenarioContext()
	steps := &Steps{}

	require.NoError(t, steps.rememberStoppedProcess(ctx, "gateway-runtime", "policy-engine"))
	list, err := steps.stoppedProcessList(ctx)
	require.NoError(t, err)
	require.Equal(t, []stoppedProcess{{service: "gateway-runtime", process: "policy-engine"}}, list)

	require.NoError(t, steps.rememberStoppedProcess(ctx, "gateway-runtime", "envoy"))
	list, err = steps.stoppedProcessList(ctx)
	require.NoError(t, err)
	require.Len(t, list, 2)

	require.NoError(t, steps.forgetStoppedProcess(ctx, "gateway-runtime", "policy-engine"))
	list, err = steps.stoppedProcessList(ctx)
	require.NoError(t, err)
	require.Equal(t, []stoppedProcess{{service: "gateway-runtime", process: "envoy"}}, list)

	require.NoError(t, steps.forgetStoppedProcess(ctx, "gateway-runtime", "never-stopped"))
	list, err = steps.stoppedProcessList(ctx)
	require.NoError(t, err)
	require.Len(t, list, 1)
}

// The errors mirror the framework's ComposeStack.Exec report for a non-zero exit status
// ("runtime: exec in service %q exited %d: %s").
func TestKilledWithItsContainerAcceptsOnlyAKillWhoseExecWasKilled(t *testing.T) {
	execExited := func(code int, out string) error {
		return fmt.Errorf("runtime: exec in service %q exited %d: %s", "gateway-runtime", code, out)
	}
	require.True(t, killedWithItsContainer("KILL", execExited(137, "")))
	require.True(t, killedWithItsContainer("KILL",
		fmt.Errorf("sending: %w", execExited(137, ""))), "a wrapped report still counts")

	require.False(t, killedWithItsContainer("STOP", execExited(137, "")), "STOP never stops the container")
	require.False(t, killedWithItsContainer("CONT", execExited(137, "")))
	require.False(t, killedWithItsContainer("KILL", execExited(1, "no process named policy-engine found")),
		"a script failure is still a failure")
	require.False(t, killedWithItsContainer("KILL", execExited(1370, "")))
	require.False(t, killedWithItsContainer("KILL",
		fmt.Errorf("runtime: locating service %q: %w", "gateway-runtime", errors.New("exited 137"))))
	require.False(t, killedWithItsContainer("KILL", nil))
}

func TestRunSignalScriptAcceptsAKillThatTookItsContainerDown(t *testing.T) {
	var ran []string
	execReturning := func(err error) func(context.Context, []string) (string, error) {
		return func(_ context.Context, cmd []string) (string, error) {
			ran = append(ran, strings.Join(cmd, " "))
			return "", err
		}
	}
	killed := fmt.Errorf("runtime: exec in service %q exited %d: %s", "gateway-runtime", 137, "")
	failed := fmt.Errorf("runtime: exec in service %q exited %d: %s", "gateway-runtime", 1,
		"process 42 of policy-engine did not react to KILL")

	require.NoError(t, runSignalScript(context.Background(), execReturning(killed), "KILL", "policy-engine",
		"gateway-runtime"))
	require.NoError(t, runSignalScript(context.Background(), execReturning(nil), "STOP", "policy-engine",
		"gateway-runtime"))
	require.Equal(t, []string{
		"bash -c " + processSignalScript("KILL", "policy-engine"),
		"bash -c " + processSignalScript("STOP", "policy-engine"),
	}, ran, "each call runs the script for its own signal, once")

	err := runSignalScript(context.Background(), execReturning(killed), "STOP", "policy-engine", "gateway-runtime")
	require.ErrorContains(t, err, `sending STOP to process "policy-engine" in service "gateway-runtime"`)
	err = runSignalScript(context.Background(), execReturning(failed), "KILL", "policy-engine", "gateway-runtime")
	require.ErrorContains(t, err, "did not react to KILL")
}

func TestProcessSignalScriptTargetsTheCommandSuffixWithoutPkill(t *testing.T) {
	script := processSignalScript("STOP", "policy-engine")
	require.Contains(t, script, `grep -q '/policy-engine$'`)
	require.Contains(t, script, "kill -STOP")
	require.NotContains(t, script, "pkill")
	require.NotContains(t, script, "pgrep")
}

func TestProcessSignalScriptSignalsEveryMatchAndWaitsForTheSignalToTakeEffect(t *testing.T) {
	for signal, settled := range map[string]string{
		"STOP": `STOP) [ "$s" = T ]`,
		"CONT": `CONT) [ "$s" != T ]`,
		"KILL": `KILL) { [ "$s" = gone ]`,
	} {
		script := processSignalScript(signal, "policy-engine")
		require.Contains(t, script, "kill -"+signal+` "$pid" || exit 1`, signal)
		require.Contains(t, script, settled, signal)
		require.Contains(t, script, `exit 1`)
	}
	script := processSignalScript("STOP", "policy-engine")
	require.NotContains(t, script, "&& exit 0", "a match must not end the scan before the other processes are signalled")
}

// The script is real shell run inside the gateway images, so it is run here when a Linux /proc and
// bash are present, against a process whose command line ends the way the engine's does.
func TestProcessSignalScriptStopsAndResumesARealProcess(t *testing.T) {
	if _, err := os.Stat("/proc/self/stat"); err != nil {
		t.Skip("needs a Linux /proc")
	}
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("needs bash")
	}
	sleep, err := exec.LookPath("sleep")
	if err != nil {
		t.Skip("needs sleep")
	}
	binary, err := os.ReadFile(sleep)
	require.NoError(t, err)
	// A copy of a real binary, not a script: a script's command line starts with its interpreter.
	target := filepath.Join(t.TempDir(), "fake-policy-engine")
	require.NoError(t, os.WriteFile(target, binary, 0o755))
	proc := exec.Command(target, "1000")
	require.NoError(t, proc.Start())
	t.Cleanup(func() { _ = proc.Process.Kill(); _ = proc.Wait() })

	run := func(signal string) error {
		return exec.Command(bash, "-c", processSignalScript(signal, "fake-policy-engine")).Run()
	}
	state := func() string {
		stat, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", proc.Process.Pid))
		require.NoError(t, err)
		text := string(stat)
		return text[strings.LastIndex(text, ") ")+2 : strings.LastIndex(text, ") ")+3]
	}
	require.NoError(t, run("STOP"))
	require.Equal(t, "T", state(), "the script returns only once the process is stopped")
	require.NoError(t, run("CONT"))
	require.NotEqual(t, "T", state())
}

func TestResumeStoppedProcessesClearsTheList(t *testing.T) {
	ctx := newScenarioContext()
	steps := &Steps{topo: &frameworkruntime.Topology{}}

	require.NoError(t, steps.rememberStoppedProcess(ctx, "gateway-runtime", "policy-engine"))

	steps.resumeStoppedProcesses(ctx)

	list, err := steps.stoppedProcessList(ctx)
	require.NoError(t, err)
	require.Empty(t, list)
}

func TestIsLastProjectValidation(t *testing.T) {
	retained := &httpx.Response{
		StatusCode: http.StatusBadRequest,
		Body:       []byte(`{"code":"VALIDATION_FAILED","message":"Organization must have at least one project"}`),
	}
	require.True(t, isLastProjectValidation(retained))

	require.False(t, isLastProjectValidation(nil))
	require.False(t, isLastProjectValidation(&httpx.Response{StatusCode: http.StatusNotFound, Body: retained.Body}))
	require.False(t, isLastProjectValidation(&httpx.Response{StatusCode: http.StatusBadRequest, Body: []byte(`{"code":"OTHER"}`)}))
	require.False(t, isLastProjectValidation(&httpx.Response{StatusCode: http.StatusBadRequest, Body: []byte("not json")}))
}

func TestWaitForWindowRoom(t *testing.T) {
	tests := []struct {
		name     string
		now      string
		duration string
		minLeft  int
		// overshoot is extra time the fake sleep lets pass beyond the requested wait.
		overshoot time.Duration
		wantWait  time.Duration
		wantErr   string
	}{
		{name: "plenty of the window left", now: "2026-11-26T10:30:00Z", duration: "1h", minLeft: 30},
		{name: "exactly the minimum left", now: "2026-11-26T10:59:30Z", duration: "1h", minLeft: 30},
		{name: "waits for the boundary", now: "2026-11-26T10:59:55Z", duration: "1h", minLeft: 30, wantWait: 5*time.Second + 100*time.Millisecond},
		{name: "just after a boundary", now: "2026-11-26T11:00:01Z", duration: "1h", minLeft: 30},
		{name: "short window", now: "2026-11-26T11:00:04Z", duration: "6s", minLeft: 3, wantWait: 2*time.Second + 100*time.Millisecond},
		{name: "bad duration", now: "2026-11-26T11:00:04Z", duration: "an hour", minLeft: 3, wantErr: "not a positive Go duration"},
		{name: "minimum not below the window", now: "2026-11-26T11:00:04Z", duration: "1m", minLeft: 60, wantErr: "cannot ask for"},
		{name: "minimum leaves no room for the margin", now: "2026-11-26T11:00:00.010Z", duration: "1050ms", minLeft: 1, wantErr: "cannot ask for"},
		{name: "wait overshoots into the next window", now: "2026-11-26T10:59:55Z", duration: "1h", minLeft: 30, overshoot: 59*time.Minute + 50*time.Second, wantWait: 5*time.Second + 100*time.Millisecond, wantErr: "is left after waiting"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			current, err := time.Parse(time.RFC3339, tt.now)
			if err != nil {
				t.Fatal(err)
			}
			var slept time.Duration
			s := &Steps{
				now: func() time.Time { return current },
				sleep: func(_ context.Context, d time.Duration) error {
					slept = d
					current = current.Add(d + tt.overshoot)
					return nil
				},
			}
			err = s.waitForWindowRoom(context.Background(), formCurrent, tt.duration, tt.minLeft)
			if slept != tt.wantWait {
				t.Fatalf("slept %s, want %s", slept, tt.wantWait)
			}
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("error = %v, want one containing %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if left := timeLeftInWindow(current, mustParseDuration(t, tt.duration)); left < time.Duration(tt.minLeft)*time.Second {
				t.Fatalf("step returned with %s left, want at least %ds", left, tt.minLeft)
			}
		})
	}
}

func mustParseDuration(t *testing.T, s string) time.Duration {
	t.Helper()
	d, err := time.ParseDuration(s)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func TestWaitForWindowRoomStopsWhenTheContextEnds(t *testing.T) {
	s := &Steps{now: func() time.Time { return time.Date(2026, 11, 26, 10, 59, 59, 0, time.UTC) }}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := s.waitForWindowRoom(ctx, formCurrent, "1h", 30); err == nil {
		t.Fatal("expected the cancelled context to end the wait")
	}
}

// fakeGateway is a host clock and a gateway whose clock runs offset ahead of it. Its Date header
// names the second of the gateway time minus lag, as Envoy's cached Date does. Each probe takes
// latency of host time, and the date is stamped halfway through.
type fakeGateway struct {
	host    time.Time
	offset  time.Duration
	lag     time.Duration
	latency time.Duration
	probes  int
}

func (g *fakeGateway) now() time.Time { return g.host }

func (g *fakeGateway) sleep(_ context.Context, d time.Duration) error {
	g.host = g.host.Add(d)
	return nil
}

func (g *fakeGateway) date(context.Context) (string, error) {
	g.probes++
	g.host = g.host.Add(g.latency / 2)
	stamped := g.host.Add(g.offset - g.lag).UTC().Truncate(time.Second)
	g.host = g.host.Add(g.latency / 2)
	return stamped.Format(http.TimeFormat), nil
}

func (g *fakeGateway) steps() *Steps {
	return &Steps{now: g.now, sleep: g.sleep, gatewayDate: g.date}
}

func mustTime(t *testing.T, value string) time.Time {
	t.Helper()
	parsed, err := time.Parse(time.RFC3339Nano, value)
	if err != nil {
		t.Fatal(err)
	}
	return parsed
}

func TestClockFromChange(t *testing.T) {
	prevSent := mustTime(t, "2026-11-26T10:00:00.990Z")
	received := mustTime(t, "2026-11-26T10:00:01.010Z")
	date := mustTime(t, "2026-11-26T10:00:04Z")
	clock := clockFromChange(prevSent, received, date)
	// The offset lies between date-received (2.99 s) and date+500ms-prevSent (3.51 s).
	if !clock.measured || clock.offset != 3250*time.Millisecond || clock.uncertainty != 260*time.Millisecond {
		t.Fatalf("clock = %+v, want offset 3.25s ±260ms", clock)
	}
}

func TestMeasureGatewayClockBracketsTheGatewayClock(t *testing.T) {
	for _, tc := range []struct {
		name   string
		offset time.Duration
		lag    time.Duration
	}{
		{name: "gateway ahead, Date refreshed at once", offset: 3*time.Second + 300*time.Millisecond},
		{name: "gateway behind, Date refreshed late", offset: -1*time.Second - 700*time.Millisecond, lag: 499 * time.Millisecond},
		{name: "same clock, Date refreshed midway", lag: 250 * time.Millisecond},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := &fakeGateway{host: mustTime(t, "2026-11-26T10:00:00.400Z"), offset: tc.offset, lag: tc.lag, latency: 4 * time.Millisecond}
			clock, reason, err := g.steps().measureGatewayClock(context.Background())
			if err != nil || !clock.measured {
				t.Fatalf("clock = %+v, reason %q, err %v; want a measured clock", clock, reason, err)
			}
			if clock.offset-clock.uncertainty > tc.offset || clock.offset+clock.uncertainty < tc.offset {
				t.Fatalf("offset %s ±%s does not contain the gateway's %s", clock.offset, clock.uncertainty, tc.offset)
			}
			if clock.uncertainty > 270*time.Millisecond {
				t.Fatalf("uncertainty %s, want at most 270ms with a 10ms poll", clock.uncertainty)
			}
		})
	}
}

func TestMeasureGatewayClockFallsBackToTheHostClock(t *testing.T) {
	frozen := func(context.Context) (string, error) { return "Thu, 26 Nov 2026 10:00:00 GMT", nil }
	for _, tc := range []struct {
		name       string
		probe      func(context.Context) (string, error)
		wantReason string
	}{
		{name: "no Date header", probe: func(context.Context) (string, error) { return "", nil }, wantReason: "no Date header"},
		{name: "transport error", probe: func(context.Context) (string, error) { return "", fmt.Errorf("connection refused") }, wantReason: "connection refused"},
		{name: "not an HTTP date", probe: func(context.Context) (string, error) { return "yesterday", nil }, wantReason: "not an HTTP date"},
		{name: "Date never changes", probe: frozen, wantReason: "stayed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := &fakeGateway{host: mustTime(t, "2026-11-26T10:00:00Z")}
			s := &Steps{now: g.now, sleep: g.sleep, gatewayDate: tc.probe}
			clock, reason, err := s.measureGatewayClock(context.Background())
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if clock != (gatewayClock{}) || !strings.Contains(reason, tc.wantReason) {
				t.Fatalf("clock %+v, reason %q; want the host clock and a reason containing %q", clock, reason, tc.wantReason)
			}
		})
	}
}

func TestMeasureGatewayClockStopsWhenTheContextEnds(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	g := &fakeGateway{host: mustTime(t, "2026-11-26T10:00:00Z")}
	if _, _, err := g.steps().measureGatewayClock(ctx); err == nil {
		t.Fatal("expected the cancelled context to end the measurement")
	}
}

func TestWindowWait(t *testing.T) {
	clock := gatewayClock{offset: 3 * time.Second, uncertainty: 250 * time.Millisecond, measured: true}
	for _, tc := range []struct {
		name     string
		host     string
		window   time.Duration
		minLeft  time.Duration
		fresh    bool
		wantOK   bool
		wantWait time.Duration
	}{
		// Gateway time is 10:59:23 ±250ms, so between 36.75 s and 37.25 s of the hour are left.
		{name: "room on the gateway clock", host: "2026-11-26T10:59:20Z", window: time.Hour, minLeft: 30 * time.Second, wantOK: true},
		{name: "room on the host clock only", host: "2026-11-26T10:59:20Z", window: time.Hour, minLeft: 37 * time.Second,
			wantWait: 37*time.Second + 250*time.Millisecond + boundaryMargin},
		// Readings 10:59:59.85 to 11:00:00.35 straddle the hour: the gateway may be at its very end.
		{name: "readings straddle a boundary", host: "2026-11-26T10:59:57.1Z", window: time.Hour, minLeft: 30 * time.Second,
			wantWait: 150*time.Millisecond + boundaryMargin},
		{name: "a new window although there is room", host: "2026-11-26T10:59:20Z", window: time.Hour, minLeft: 30 * time.Second, fresh: true,
			wantWait: 37*time.Second + 250*time.Millisecond + boundaryMargin},
		// The latest reading is already in the next window, which may have begun before the step:
		// "a new" waits for the one after it.
		{name: "a new window when the readings straddle", host: "2026-11-26T10:59:57.1Z", window: time.Hour, minLeft: 30 * time.Second, fresh: true,
			wantWait: time.Hour + 150*time.Millisecond + boundaryMargin},
		// Gateway time 11:00:03.25 to 11:00:03.75: the window ends at 11:00:04 on every reading.
		{name: "a new short window", host: "2026-11-26T11:00:00.5Z", window: 2 * time.Second, minLeft: time.Second, fresh: true,
			wantWait: 750*time.Millisecond + boundaryMargin},
	} {
		t.Run(tc.name, func(t *testing.T) {
			wait, ok := windowWait(mustTime(t, tc.host), clock, tc.window, tc.minLeft, tc.fresh)
			if ok != tc.wantOK || wait != tc.wantWait {
				t.Fatalf("windowWait = %s, %v; want %s, %v", wait, ok, tc.wantWait, tc.wantOK)
			}
		})
	}
}

func TestWaitForWindowRoomOnTheGatewayClock(t *testing.T) {
	// The gateway runs 2.3 s ahead of the host; on the host clock alone the 2 s window would look
	// fresh when it is nearly over.
	g := &fakeGateway{host: mustTime(t, "2026-11-26T11:00:00.050Z"), offset: 2300 * time.Millisecond, lag: 120 * time.Millisecond, latency: 4 * time.Millisecond}
	s := g.steps()
	gatewayStart := g.host.Add(g.offset).Truncate(2 * time.Second)
	if err := s.waitForWindowRoom(context.Background(), formNew, "2s", 1); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	gatewayNow := g.host.Add(g.offset)
	if gatewayNow.Truncate(2*time.Second).Equal(gatewayStart) || timeLeftInWindow(gatewayNow, 2*time.Second) < time.Second {
		t.Fatalf("returned at gateway time %s: want a later window than the one at %s, with at least 1s left", gatewayNow, gatewayStart)
	}

	// The clock is measured once per scenario.
	probes := g.probes
	if err := s.waitForWindowRoom(context.Background(), formCurrent, "1h", 1); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if g.probes != probes {
		t.Fatalf("the second call probed the gateway %d more times, want 0", g.probes-probes)
	}
}

func TestWaitForWindowRoomRefusesARoomTheClockCannotPromise(t *testing.T) {
	g := &fakeGateway{host: mustTime(t, "2026-11-26T11:00:00.050Z"), lag: 400 * time.Millisecond, latency: 4 * time.Millisecond}
	err := g.steps().waitForWindowRoom(context.Background(), formNew, "1500ms", 1)
	if err == nil || !strings.Contains(err.Error(), "known only to within") {
		t.Fatalf("error = %v, want one about the clock's uncertainty", err)
	}
}

func TestWaitForWindowRoomRejectsAnUnknownForm(t *testing.T) {
	if err := (&Steps{}).waitForWindowRoom(context.Background(), "the next", "1h", 1); err == nil {
		t.Fatal("expected an unknown form to be rejected")
	}
}

func TestRequestGatewayDateAsksTheRouterWithoutPublishing(t *testing.T) {
	var paths []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.URL.Path)
		w.Header().Set("Date", "Thu, 26 Nov 2026 10:00:00 GMT")
		w.WriteHeader(http.StatusNotFound)
	}))
	defer server.Close()

	s := newSteps(fakeBase{replicas: map[string]string{"first": server.URL}}, nil)
	ctx := newScenarioContext()
	got, err := s.requestGatewayDate(ctx)
	if err != nil || got != "Thu, 26 Nov 2026 10:00:00 GMT" {
		t.Fatalf("requestGatewayDate = %q, %v", got, err)
	}
	if len(paths) != 1 || paths[0] != "/__rate-limit-window-clock" {
		t.Fatalf("paths = %v, want one request to the unrouted clock path", paths)
	}
	if published, err := httpx.Published(ctx); err == nil {
		t.Fatalf("the clock probe published its response: %s", published.Describe())
	}
}

// With gateway replicas the block refuses an address without an ordinal; the probe asks the first
// gateway and never the second.
func TestRequestGatewayDateAsksTheFirstReplica(t *testing.T) {
	var first, second int
	firstServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		first++
		w.Header().Set("Date", "Thu, 26 Nov 2026 10:00:00 GMT")
		w.WriteHeader(http.StatusNotFound)
	}))
	defer firstServer.Close()
	secondServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		second++
		w.Header().Set("Date", "Thu, 26 Nov 2026 11:00:00 GMT")
		w.WriteHeader(http.StatusNotFound)
	}))
	defer secondServer.Close()

	base := fakeBase{
		unaddressed: fmt.Errorf("component %q has 2 replicas in this block, so it must be addressed by ordinal", "platform-gateway"),
		replicas:    map[string]string{"first": firstServer.URL, "second": secondServer.URL},
	}
	s := newSteps(base, nil)
	got, err := s.requestGatewayDate(newScenarioContext())
	if err != nil || got != "Thu, 26 Nov 2026 10:00:00 GMT" {
		t.Fatalf("requestGatewayDate = %q, %v; want the first replica's Date", got, err)
	}
	if first != 1 || second != 0 {
		t.Fatalf("requests: first %d, second %d; want only the first replica asked once", first, second)
	}
}
