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

// Package redis holds the steps that stop and start the block's Redis component. They are not bound for
// every policy: a policy whose scenarios need them calls Register from its own steps.
package redis

import (
	"context"
	"fmt"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/cucumber/godog"

	"github.com/wso2/api-platform/tests/framework/core/catalog/infrastructure"
	frameworkruntime "github.com/wso2/api-platform/tests/framework/core/runtime"
)

const (
	componentName = "redis"
	endpointName  = "redis"

	// dockerTimeout bounds one docker command; stopping Redis takes well under a second.
	dockerTimeout = 30 * time.Second
)

// containers maps a block's topology to its Redis container. A container that is stopped and started
// again gets a new host port, while the framework keeps reporting the first one, so a later scenario
// of the block finds the container here.
var containers sync.Map

// Component is one scenario's access to the block's Redis container.
type Component struct {
	topo *frameworkruntime.Topology

	// id is the Redis container once it has been found.
	id string
	// stopped is the container the scenario stopped and has not started again.
	stopped string
	// docker runs the docker CLI; tests replace it.
	docker func(ctx context.Context, args ...string) (string, error)
}

// Register binds the Redis steps to the scenario. The returned Component lets the policy's own steps
// read Redis.
func Register(sc *godog.ScenarioContext, topo *frameworkruntime.Topology) *Component {
	c := &Component{topo: topo, docker: runDocker}
	sc.Step(`^I stop the Redis component( keeping its data)?$`, c.stop)
	sc.Step(`^I start the Redis component$`, c.start)
	// A scenario that fails while Redis is down must not leave it down for the next one.
	sc.After(func(ctx context.Context, _ *godog.Scenario, _ error) (context.Context, error) {
		if c.stopped == "" {
			return ctx, nil
		}
		return ctx, c.start(ctx)
	})
	return c
}

// stop stops the block's Redis container. The framework runs Redis as a plain container, not a
// compose service, so the shared service-control steps cannot reach it.
func (c *Component) stop(ctx context.Context, keepData string) error {
	if c.stopped != "" {
		return fmt.Errorf("Redis is already stopped in this scenario")
	}
	id, err := c.containerID(ctx)
	if err != nil {
		return err
	}
	if keepData != "" {
		// Redis saves its data and indexes, so they are there again once it starts.
		// redis-cli exits with 0 on an error reply too, so the reply is checked.
		reply, err := c.CLI(ctx, "SAVE")
		if err != nil {
			return err
		}
		if reply = strings.TrimSpace(reply); reply != "OK" {
			return fmt.Errorf("Redis did not save its data: %s", reply)
		}
	}
	// Set before the command: one that fails or times out may still have stopped the container, and
	// starting a running container does nothing.
	c.stopped = id
	_, err = c.docker(ctx, "stop", "--time", "1", id)
	return err
}

// start starts the container stop stopped.
func (c *Component) start(ctx context.Context) error {
	if c.stopped == "" {
		return fmt.Errorf("Redis was not stopped in this scenario")
	}
	if _, err := c.docker(ctx, "start", c.stopped); err != nil {
		return err
	}
	c.stopped = ""
	return nil
}

// CLI runs redis-cli in the container and returns its output. The password travels in the
// environment of the exec, not in the redis-cli arguments.
func (c *Component) CLI(ctx context.Context, args ...string) (string, error) {
	id, err := c.containerID(ctx)
	if err != nil {
		return "", err
	}
	command := []string{"exec", "-e", "REDISCLI_AUTH=" + infrastructure.RedisPassword, id, "redis-cli"}
	return c.docker(ctx, append(command, args...)...)
}

// containerID finds the block's Redis container by the host port the framework published for it,
// which no other block shares, and remembers it.
func (c *Component) containerID(ctx context.Context) (string, error) {
	if c.id != "" {
		return c.id, nil
	}
	if c.topo == nil {
		return "", fmt.Errorf("the scenario has no topology to find Redis in")
	}
	if id, found := containers.Load(c.topo); found {
		c.id = id.(string)
		return c.id, nil
	}
	instance, err := c.topo.Component(componentName)
	if err != nil {
		return "", err
	}
	port, err := instance.MappedPort(endpointName)
	if err != nil {
		return "", err
	}
	out, err := c.docker(ctx, "ps", "--quiet", "--filter", "publish="+strconv.Itoa(port))
	if err != nil {
		return "", err
	}
	id, err := soleContainerID(out, port)
	if err != nil {
		return "", err
	}
	containers.Store(c.topo, id)
	c.id = id
	return id, nil
}

// soleContainerID reads the output of `docker ps --quiet` and requires exactly one container.
func soleContainerID(out string, port int) (string, error) {
	ids := strings.Fields(out)
	if len(ids) != 1 {
		return "", fmt.Errorf("expected one container publishing port %d, found %d", port, len(ids))
	}
	return ids[0], nil
}

// runDocker runs the docker CLI, which uses the same daemon the framework's containers run on.
func runDocker(ctx context.Context, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, dockerTimeout)
	defer cancel()
	out, err := exec.CommandContext(ctx, "docker", args...).CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("docker %s: %w: %s", args[0], err, strings.TrimSpace(string(out)))
	}
	return string(out), nil
}
