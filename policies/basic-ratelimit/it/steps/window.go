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
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"github.com/cucumber/godog"

	"github.com/wso2/api-platform/tests/framework/core/util/httpx"
)

// maxWindowWait caps how long the window step may sleep, so a mistaken duration cannot stall a run.
const maxWindowWait = 2 * time.Minute

// boundaryMargin is how far past the boundary the step wakes, so the clock has certainly crossed it.
const boundaryMargin = 100 * time.Millisecond

// Reading the gateway's clock. Envoy stamps every response, a local 404 included, with a Date header
// of whole seconds, and refreshes the cached value every 500 ms, so a new value appears between 0
// and 500 ms after the second it names begins. The step polls until the value changes, which pins
// the gateway's clock to the host's within about a quarter of a second.
const (
	dateRefreshLag    = 500 * time.Millisecond
	clockPollInterval = 10 * time.Millisecond
	clockPollLimit    = 3 * time.Second
)

// Window forms of the step.
const (
	formCurrent = "the current"
	formNew     = "a new"
)

func (s *Steps) registerWindow(sc *godog.ScenarioContext) {
	sc.Step(`^I wait until (the current|a new) "([^"]*)" rate limit window has at least (\d+) seconds left$`,
		s.waitForWindowRoom)
}

// gatewayClock is the gateway's clock as an offset from the host's, with how far either way it may
// be off. A zero clock is the host's own, which the step falls back to when no gateway answers with
// a Date header.
type gatewayClock struct {
	offset      time.Duration
	uncertainty time.Duration
	measured    bool
}

// waitForWindowRoom returns once the fixed window of the given duration has at least minSeconds
// left on the gateway's clock. The policy aligns a fixed window to its own clock (it truncates the
// time to the window length), so a scenario that counts requests against a quota and then expects
// the count to still be there fails when that clock crosses a boundary in between: the quota starts
// again at zero and the request that should be rejected is admitted. Waiting for the next window
// when the current one is nearly over puts the whole scenario inside one window, and the scenario's
// own assertions stay as strict as before.
//
// "the current" returns at once when enough of the window is left, which is almost always the case
// for a 1h window. "a new" always waits for a window that starts after the step began, so the
// requests a scenario sent before the step cannot count in it.
func (s *Steps) waitForWindowRoom(ctx context.Context, form, duration string, minSeconds int) error {
	window, err := time.ParseDuration(duration)
	if err != nil || window <= 0 {
		return fmt.Errorf("window duration %q is not a positive Go duration such as 1h: %v", duration, err)
	}
	if form != formCurrent && form != formNew {
		return fmt.Errorf("unknown window form %q, want %q or %q", form, formCurrent, formNew)
	}
	minLeft := time.Duration(minSeconds) * time.Second
	if minLeft+boundaryMargin >= window {
		return fmt.Errorf("cannot ask for %s left in a %s window: waking %s after the boundary would leave less", minLeft, window, boundaryMargin)
	}

	clock, err := s.gatewayClock(ctx)
	if err != nil {
		return err
	}
	if minLeft+boundaryMargin+2*clock.uncertainty >= window {
		return fmt.Errorf("cannot ask for %s left in a %s window: the gateway clock is known only to within ±%s", minLeft, window, clock.uncertainty)
	}

	now := s.hostNow()
	wait, ok := windowWait(now(), clock, window, minLeft, form == formNew)
	if ok {
		return nil
	}
	if wait-boundaryMargin > maxWindowWait {
		return fmt.Errorf("the next %s window starts in %s, longer than the %s this step waits", window, wait-boundaryMargin, maxWindowWait)
	}
	if err := s.pause(ctx, wait); err != nil {
		return err
	}
	if left := leftAtLeast(now(), clock, window); left < minLeft {
		return fmt.Errorf("only %s of the %s window is left after waiting, wanted at least %s", left, window, minLeft)
	}
	return nil
}

// windowWait decides from the host time and the gateway clock whether the window has room already
// (ok) or how long to sleep to be past the boundary on every reading of the gateway clock.
func windowWait(hostNow time.Time, clock gatewayClock, window, minLeft time.Duration, fresh bool) (time.Duration, bool) {
	earliest := hostNow.Add(clock.offset - clock.uncertainty)
	latest := hostNow.Add(clock.offset + clock.uncertainty)
	if !fresh && leftAtLeast(hostNow, clock, window) >= minLeft {
		return 0, true
	}
	// "the current": the boundary ahead of the earliest reading. "a new": the boundary ahead of the
	// latest reading, so the window that follows started after the step began on every reading.
	end := windowEnd(earliest, window)
	if fresh {
		end = windowEnd(latest, window)
	}
	return end.Sub(earliest) + boundaryMargin, false
}

// leftAtLeast is the least time the gateway's current window has left on any reading of its clock.
// When the readings straddle a boundary it is negative: the gateway may be at the very end of a
// window.
func leftAtLeast(hostNow time.Time, clock gatewayClock, window time.Duration) time.Duration {
	earliest := hostNow.Add(clock.offset - clock.uncertainty)
	latest := hostNow.Add(clock.offset + clock.uncertainty)
	return windowEnd(earliest, window).Sub(latest)
}

func windowEnd(at time.Time, window time.Duration) time.Time {
	return at.Truncate(window).Add(window)
}

func timeLeftInWindow(at time.Time, window time.Duration) time.Duration {
	return windowEnd(at, window).Sub(at)
}

func (s *Steps) hostNow() func() time.Time {
	if s.now != nil {
		return s.now
	}
	return time.Now
}

// gatewayClock measures the gateway's clock once per scenario and reuses it.
func (s *Steps) gatewayClock(ctx context.Context) (gatewayClock, error) {
	if s.clock != nil {
		return *s.clock, nil
	}
	clock, reason, err := s.measureGatewayClock(ctx)
	if err != nil {
		return gatewayClock{}, err
	}
	if clock.measured {
		slog.Info("rate limit window step: gateway clock measured",
			"offsetFromHost", clock.offset.String(), "uncertainty", clock.uncertainty.String())
	} else {
		slog.Warn("rate limit window step: using the host clock", "reason", reason)
	}
	s.clock = &clock
	return clock, nil
}

// measureGatewayClock polls the gateway's Date header until it changes, and derives the clock from
// the change. When the clock cannot be read it returns the host's clock, which is what the step used
// before it read the gateway's, with the reason; it fails only when the scenario's context ends.
func (s *Steps) measureGatewayClock(ctx context.Context) (gatewayClock, string, error) {
	probe := s.gatewayDate
	if probe == nil {
		if s.base == nil {
			return gatewayClock{}, "no gateway to ask", nil
		}
		probe = s.requestGatewayDate
	}
	now := s.hostNow()
	start := now()
	var prevDate, prevSent time.Time
	for first := true; ; first = false {
		sent := now()
		value, err := probe(ctx)
		received := now()
		if ctxErr := ctx.Err(); ctxErr != nil {
			return gatewayClock{}, "", ctxErr
		}
		if err != nil {
			return gatewayClock{}, fmt.Sprintf("reading the gateway's Date header: %v", err), nil
		}
		if value == "" {
			return gatewayClock{}, "the gateway sent no Date header", nil
		}
		date, err := http.ParseTime(value)
		if err != nil {
			return gatewayClock{}, fmt.Sprintf("the gateway's Date header %q is not an HTTP date", value), nil
		}
		if !first && date.After(prevDate) {
			return clockFromChange(prevSent, received, date), "", nil
		}
		prevDate, prevSent = date, sent
		if received.Sub(start) > clockPollLimit {
			return gatewayClock{}, fmt.Sprintf("the gateway's Date header stayed %q for %s", value, clockPollLimit), nil
		}
		if err := s.pause(ctx, clockPollInterval); err != nil {
			return gatewayClock{}, "", err
		}
	}
}

// clockFromChange derives the clock from a Date change. The gateway's second "date" began after the
// previous Date was stamped (not before prevSent on the host) and at most dateRefreshLag before the
// new value was stamped (not after received). So at host time t the gateway's time is
// t + offset, with offset between date-received and date+dateRefreshLag-prevSent.
func clockFromChange(prevSent, received, date time.Time) gatewayClock {
	low := date.Sub(received)
	high := date.Add(dateRefreshLag).Sub(prevSent)
	return gatewayClock{offset: (low + high) / 2, uncertainty: (high - low) / 2, measured: true}
}

// requestGatewayDate asks the first gateway's router for its Date header. A block with gateway
// replicas refuses a gateway address without an ordinal, and replicas on one Docker host share its
// clock, so the first gateway stands for all of them; a single gateway is the first. The path
// matches no route, so the router answers itself; the response is not published, so a scenario's
// assertions never see it.
func (s *Steps) requestGatewayDate(ctx context.Context) (string, error) {
	target, err := s.base.GatewayURLAt("first", "/__rate-limit-window-clock")
	if err != nil {
		return "", err
	}
	resp, err := s.funnel.Client().Do(ctx, httpx.Request{Method: http.MethodGet, URL: target}, 0, 0)
	if err != nil {
		return "", err
	}
	return resp.Headers.Get("Date"), nil
}

// pause sleeps for d, or until the context ends.
func (s *Steps) pause(ctx context.Context, d time.Duration) error {
	if s.sleep != nil {
		return s.sleep(ctx, d)
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}
