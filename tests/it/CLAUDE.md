# Policy integration tests: how to add and run them

This guide is for anyone, human or agent, adding integration tests to a gateway policy or
running them. Each policy owns a suite in its own folder. The suite boots a real gateway built
from that policy and runs Gherkin scenarios against it, so adding, changing or running a policy's
tests needs only that policy's folder and the shared code in `tests/it/common`.

## Where things live

| What | Where |
| --- | --- |
| A policy's suite: its databases and its runners | `policies/<name>/it/it-suite.yaml` |
| A policy's scenarios | `policies/<name>/it/features/*.feature` |
| Steps only that policy needs | `policies/<name>/it/steps/` |
| The policy suite's Go module and test entry | `policies/<name>/it/go.mod`, `policies/<name>/it/suite_test.go` |
| The framework version every suite runs on | `tests/it/go.mod` |
| The Go workspace that applies it to every suite, generated and not committed | `tests/it/it.work`, from `scripts/it/generate-workspace.py` |
| Templates only that policy needs | `policies/<name>/it/resources/templates/` |
| Steps every policy shares | `tests/it/common/steps/` |
| Canonical resource templates every policy shares | `tests/it/common/resources/templates/` |
| The code that runs a policy's suite on the shared steps | `tests/it/common/suite/` |
| The code that builds the gateway the suites boot | `tests/it/common/gateway/`, `tests/it/cmd/build-gateway/` |
| The code that runs the blocks of the selected suites, several at a time | `tests/it/common/runsuites/`, `tests/it/cmd/run-suites/` |
| Selecting the policies a pull request runs | `scripts/it/changed-policies.py` |
| The run summary's time graph of the blocks, CPU and RAM | `scripts/it/render-timeline.py` |
| The annotations that name the failed scenarios of a run | `scripts/it/annotate-failures.py` |
| The pull request workflow | `.github/workflows/it.yml` |

A suite has one block, named for the policy. It names no policy tree: the gateway it boots is not
built by the suite. `make it` builds the gateway once per gateway version
(`tests/it/cmd/build-gateway`), from every policy of the repository on the base images of that
version, and every selected suite boots that build. It hands the build to the suites through the
framework's `IT_IMAGE_GATEWAY_CONTROLLER` and `IT_IMAGE_GATEWAY_RUNTIME`, as images tagged with the
version (`local/apip-it-gateway-controller:<version>`). A suite run directly with `go test`, without
those variables, builds a gateway of its own from the policy under test and the policies the gateway
controller itself requires to create LLM providers and proxies (`api-key-auth`, `host-rewrite`,
`oauth2-generator`, `respond` and `set-headers`). A policy whose scenarios use further policies
lists them in its `suite_test.go` for that run:
`suite.Config{Register: steps.Register, Companions: []string{"<other policy>"}}`. A policy's `it/`
folder is a Go module of its own, `github.com/wso2/gateway-controllers/policies/<name>/it`, so its
test dependencies never reach the policy's own `go.mod`, and the gateway build and the policy's
release both leave `it/` out.

The engine that boots the containers (topology, components, the runner, the testbench) is the test
framework, a Go module published by api-platform (`github.com/wso2/api-platform/tests/framework`).
One version of it serves every suite, and `tests/it/go.mod` is the only place that names it. The
step definitions and the canonical templates
are not imported from it. `tests/it/common` holds copies of the framework's Platform Gateway
steps, trimmed to what a gateway policy needs (no Platform API, API portal or AI workspace steps),
so a policy developer never reads or changes api-platform. They are owned here and changed here.

## Run the tests

You need Go, Docker and network access to GHCR. With Rancher Desktop or Colima, point the tools at
the VM's socket first (Docker Desktop needs nothing):

```bash
export DOCKER_HOST=unix://$HOME/.rd/docker.sock
export TESTCONTAINERS_DOCKER_SOCKET_OVERRIDE=/var/run/docker.sock
```

```bash
make it POLICIES=time-based-model-routing GATEWAY_VERSION=1.2.0
```

`make it` builds the gateway once, then runs every block of the named policies' suites against it,
`BLOCK_PARALLEL` blocks at a time across all the suites, and fails if any block fails. Each block
runs in a process of its own and its output streams with the block's name in front of every line.
To run one suite directly, from its folder (it builds its own gateway), generate the Go workspace
and select it first. The suite's `go.mod` does not name the framework, and the workspace is what
resolves it:

```bash
make it-workspace
export GOWORK=$(git rev-parse --show-toplevel)/tests/it/it.work
cd policies/time-based-model-routing/it
go test . -count=1 -timeout=40m -v -run TestIntegrationSuite -args -gateway-version=1.2.0
```

Without `GOWORK`, Go reports `updates to go.mod needed`. The make targets (`it`, `it-unit`,
`it-standards`) generate the workspace and set `GOWORK` for you, and so does the workflow. The
workspace file lists `tests/it` and every `policies/*/it` that has a `go.mod`, so a new suite needs
no edit to it; it is generated and not committed (nor is its checksum file `it.work.sum`). It is not
named `go.work` on purpose: a `go.work` at the root would make `go test` fail in every policy's own
module, which the workspace does not list. Run `make it-workspace` again after adding a suite.

| Variable | Meaning |
| --- | --- |
| `POLICIES` | Comma-separated policies. Defaults to every policy that has an `it/it-suite.yaml`. |
| `GATEWAY_VERSION` | `1.2.0`, `1.1.0` or `latest`. Default `1.2.0`. |
| `GATEWAY_HOST` | Image repository prefix for the gateway controller, runtime and builder images when they are not under `ghcr.io/wso2/api-platform`. The 1.1.0 images are patched, because the stock 1.1.0 builder cannot build policies that need a newer Go, so 1.1.0 runs use `docker.io/isurangaws`, which publishes all three. |
| `GATEWAY_POLICIES` | Comma-separated policies to build into the shared gateway. Defaults to every policy of the repository. |
| `DB` | Limit the run to `sqlite`, `postgres` or `sqlserver`. All three run by default. |
| `BLOCK_PARALLEL` | How many blocks run at the same time across all selected suites; a block starts as soon as another ends. Each block boots its own gateway, testbench and database, so size it to the machine. Default `12`, at least `1`. `make it` ignores the `parallel` of the suite files; a suite run directly with `go test` still uses it. |
| `IT_TIMELINE` | A file path. When set, the run writes how long each block took, when it started, which lane ran it, and the machine's CPU and RAM during the run, to that file as JSON. The workflow sets it and renders it into the run summary as a time graph. |

- `latest` is the gateway built from api-platform `main`; it can change between two runs, and its
  `main-<sha>` tag identifies what a run used. It is pulled again on every run.
- A runner gated to other gateway versions is skipped, not failed. Gating a runner to
  `gateway-version>=1.2.0` and running against `1.1.0` reports "nothing to run".
- Other targets: `make it-standards` checks the shared steps and each policy's steps, features and
  suite file against the framework standards; `make it-unit` runs the unit tests of the shared
  steps and of each policy's own steps. Both take `POLICIES` too.

## Policy code coverage

```bash
make it-coverage POLICIES=<name> DB=sqlite     # run the suites with coverage, write coverage/coverage.txt
make coverage-summary                          # the policy-wise percentages and the global figure
```

The coverage of a policy is the part of its code that its own integration scenarios run. Every suite
runs on a gateway that carries all the policies, so the counters of a run also record policies the
suite merely uses (set-headers on another policy's API) and code that runs when the gateway starts.
The report does not credit those: it takes a policy's counters from the runs its own suite started,
and a policy without `it/it-suite.yaml` reports 0%. `make it-coverage`
is `make it` on the latest gateway with three additions, none of which touch the framework:

- `build-gateway -coverage` has the gateway-builder compile the policy engine with every policy's
  code instrumented (`COVERAGE` and `COVERPKG`, see `tests/it/common/gateway/build.go`). The
  runtime image also declares `/coverage` a volume. Only the builder of the latest gateway can do
  this, so a coverage run needs `GATEWAY_VERSION=latest`.
- `run-suites -coverage-out` sets `IT_COLLECT_COVERAGE`, which makes each suite give the gateway
  `GOCOVERDIR=/coverage` (`gateway.EnableCoverageCollection`). The policy engine writes its counters
  there when it stops, at the end of the block.
- The framework removes a block's containers at its end, and its own coverage collector works only
  for gateways it builds from source. So `run-suites` starts, beside each runtime container, a small
  helper that mounts the runtime's `/coverage` volume (`tests/it/common/itcoverage`). The volume
  outlives the runtime, and the counters are copied out of the helpers when the run ends. The helper
  also finds which block the runtime belongs to, from the block label on its network, and so which
  policy's suite started it; the counters are copied into `<raw>/<policy>/<n>/`.
  `scripts/coverage/it-coverage-report.sh` merges each policy's runs and `own-suite-profile.py` takes
  every policy's lines from its own suite's merge alone, with 0 for a policy that has no suite, into
  `coverage/coverage.txt`. Block names must therefore be unique across the suites of a run, and
  `run-suites` refuses a name that two suites share.

In CI the latest-gateway leg of `.github/workflows/it.yml` is the coverage run: it builds the gateway with
coverage (`IT_COVERAGE_DIR=coverage/raw`), runs every suite on every database as it does for the gate,
and then merges the counters, summarises them and uploads them to Codecov. The `unit-test` job of the same
workflow measures the policies' unit tests (`make unit-coverage`), and the `coverage-report` job writes
one pull request comment with the unit and integration coverage of every policy the pull request
touches, compared with `main`. `.github/workflows/coverage-comment.yml` posts it once the workflow ends;
it runs from `main`, so a pull request from a fork gets the comment too, and it holds the write
permission but runs no code of the pull request. The reporting steps never fail the job, but a run whose
counters could not all be collected does. `.github/workflows/coverage.yml` runs the same on `main`
only, on SQLite, to keep the baseline the comment and Codecov compare pull requests with.

The folder given to `run-suites -coverage-out` (`IT_COVERAGE_DIR`) must be missing or empty, because the
report merges everything beneath it: the run refuses a folder that holds counters of an earlier run
instead of counting them again. `make it-coverage` empties `coverage/raw` for you. A run whose counters
could not all be collected (a helper that could not start, a copy that failed, a `docker events`
stream that ended early) exits non-zero even when every block passed, so a partial report is never
mistaken for a complete one.

If the report says there are no counters, look for `coverage:` lines in the run output: a runtime
without the volume, a helper that could not start, or a block that never booted its gateway leave
none. A block that fails still writes its counters when its gateway stops cleanly. The helpers carry
the label `gateway-controllers.it-coverage=helper`; `docker ps -a --filter label=gateway-controllers.it-coverage=helper`
lists any a killed run left behind.

## How long the suites took

`BLOCK_PARALLEL` is a number of lanes. Each lane runs one block at a time and takes the next waiting
block when it ends the last one. Every workflow leg, one per gateway version, adds an "Integration
suites on gateway <version>: time graph" section to its run summary. It is a Gantt chart (Mermaid) with
one section per lane and one bar per block, under a `Run` section whose two markers are the start and
the end of the whole run (so every chart of a split run shares one time axis, the one of the machine
charts): a bar starts where its block started, counted from the start
of the run, and is as long as the block ran, labelled with the block's name (and so its policy) and its
time. A passed block has a green border and a failed one is red; empty space after a lane's last bar is
time the lane had nothing left to run. Under the chart, two line charts on the same time show the
machine's CPU and RAM, each point the peak of its window. CPU and RAM are those of the whole machine,
sampled every 5 seconds on Linux; the lanes share the machine, so each cannot be measured alone, and a
local run on another system shows no CPU or RAM and no charts. The chart has one-second resolution, so a
block under a second is drawn a second long, and a run too large for one chart is split by lanes.
Below are a table of the machine's load, a table of the lanes and, collapsed, a table of every block
(lane, start, end, time, CPU average and RAM peak while it ran) and a table of every policy's suite: wall
time from its first block's start to its last block's end, the added-up time of its blocks, its slowest
block and the time to compile it. The same
data is the `it-timeline-<version>.json` file in the leg's test output artifact, next to
`resource-usage-<version>.log`, which samples the runner's memory and load.
To get the summary for a local run, `make it ... IT_TIMELINE=/tmp/timeline.json`, then
`python3 scripts/it/render-timeline.py --input /tmp/timeline.json`.

## Which scenarios failed

Every workflow leg, after its suites ran, turns the failures in the log of `make it` into annotations
of its job, which the run page lists under "Annotations". Each failed scenario is one annotation titled
`<block> / <runner>: <scenario>`, with the step that failed and the error, and it is tied to the
scenario's line in its feature file. A scenario that fails in every database variant of its block
(`sqlite`, `postgres`, `sqlserver`) is one annotation that names the blocks, so the variants do not
use up the 10 annotations. A block or runner that failed without a failed scenario (it did
not compile, boot or finish, or whose suite could not list its blocks) gets one annotation with the lines of its output that say why. GitHub
shows 10 error annotations a step, so past 10 distinct failures the first 9 are shown and the tenth names the others.
The log is the source: godog's "Failed steps" section gives the scenario, step, error and feature line,
and the `--- FAIL:` tree of go test gives the runner. To get them for a local run,
`make it ... 2>&1 | tee /tmp/it.log`, then `python3 scripts/it/annotate-failures.py --log /tmp/it.log`.

## Add tests to a policy that has none

A policy without `it/it-suite.yaml` has no integration tests, and the pull request workflow skips it.

1. Start from the scaffold:

   ```bash
   make it-scaffold POLICY=<name>
   ```

   It creates the whole suite in `policies/<name>/it/`, runs `go mod tidy` there and leaves the
   framework out of the suite's `go.mod`. The Go workspace picks the new suite up by itself. It
   refuses to overwrite anything:

   | File | Purpose |
   | --- | --- |
   | `it-suite.yaml` | the suite: gateway built from this policy, database matrix, one runner |
   | `go.mod`, `go.sum` | the suite's Go module, without the framework (`tests/it/go.mod` pins it) |
   | `suite_test.go` | the test entry; it hands the suite to `tests/it/common/suite` |
   | `steps/register.go` | binds the policy's own steps |
   | `steps/<name>_steps.go` | the policy's own step definitions, with one example to replace |
   | `steps/steps_test.go` | unit tests of those steps |
   | `features/<name>.feature` | a scenario that deploys a REST API with the policy attached |
2. In `it-suite.yaml`, a runner has a `name`, optional `tags` and a list of `features` relative to
   the `it/` folder. Add `tags: "gateway-version>=X.Y.Z"` only when the policy needs a newer
   gateway than the oldest one tested.
3. In the feature, the scaffold deploys a REST API with the policy attached and an empty `params`.
   A policy with required parameters rejects an empty `params`, so the first run fails with a
   validation error naming the missing fields. Put the policy's real configuration in `params`,
   send the requests that show the policy's effect, and assert them.
4. Run `make it POLICIES=<name> GATEWAY_VERSION=1.2.0`, then the same for `1.1.0` and `latest`, then
   `make it-standards POLICIES=<name>`.
5. Commit the `it/` folder with the policy change. The pull request then runs these tests, with the
   suites of the policies that depend on this one, on all three gateway versions.

## Write the scenarios

- Create every resource through a canonical template and the values table:
  `I create API from "resources/templates/rest-api.yaml" with values:`. The templates are
  `rest-api`, `llm-provider`, `llm-provider-template`, `llm-proxy`, `mcp`, `agent` and
  `graphql-api`. Supply differences as table values (`spec.operations`, `spec.upstream.main.url`
  and so on), never as inline YAML.
- Give `apiVersion` the value `${CTX:gatewaySpecVersion}`. It selects the resource contract of the
  gateway under test, so one scenario runs on every version.
- Name every test-owned resource with the unique-name steps (`I generate a unique value from
  "<base>" and store it as "<key>"`, and the API version and context variants), and reuse the stored
  value. Never hard-code a name or context.
- A runner is independent of every other runner. Do not rely on another runner's data or order.
- Delete what the scenario creates, and let the framework's cleanup sweep catch what a failed
  scenario leaves behind. Do not use sleeps; poll with the `until status` request steps.
- Add scenarios to the policy's existing feature before creating another file.
- The mock backends are the testbench services (for example `http://testbench:3000`,
  `http://testbench:3008/openai/v1`). Do not start containers of your own.
- When one scenario needs a newer gateway than the rest of its runner, start it with
  `Given the gateway version satisfies ">=1.2.0"` (operators `>`, `>=`, `<`, `<=`, `=`). It skips
  the scenario on any other gateway, with the same rules as a runner tag: `latest` is newer than
  every release. Gate the runner instead when every scenario in it needs the newer gateway.
- Hold a policy's error response to a recorded one with `the response should match the expected
  error response "<id>"`. It compares the status, the contract headers and the body, with UUIDs,
  timestamps and generated names masked, against
  `policies/<name>/it/resources/expected-error-responses/<id>.json`, one file for every gateway
  version. A gateway version whose response genuinely differs gets its own
  `expected-error-responses/<version>/<id>.json`. Record a missing file by running with
  `IT_RECORD_EXPECTED_ERRORS=1` against the policy as it was before the change; record an intended
  difference beside it, as `<id>.accepted.json`, with `IT_ACCEPT_ERROR_CHANGES=1`.

## Steps and resources

1. Search first: `tests/it/common/steps`, then the policy's own `steps/`. Most behaviours are one
   existing step with different parameters.
2. If nothing fits, add the step to the policy's own `steps/<name>_steps.go`, bind it in `register`,
   and cover it with a unit test in `steps/steps_test.go`. A step another policy would also use
   belongs in `tests/it/common/steps` instead, with its unit test there.
3. A template in `policies/<name>/it/resources/templates/` replaces the shared template of the same
   name for that policy (no merging). Add one only when no canonical template can express the
   resource. A change to a shared template, in `tests/it/common/resources/templates/`, applies to
   every policy.
4. The cleanup deleters for the gateway's resource kinds are in
   `tests/it/common/steps/platformgateway/cleanup.go`.

`tests/it/common` is a copy that began as the framework's steps. A fix that lands in api-platform's
steps does not reach it by itself, so port it when a policy needs it.

## What a pull request runs

A pull request to `main` that touches `policies/`, `tests/it`, `scripts/it`, `scripts/coverage`,
`codecov.yml`, the Makefile or the workflow runs the suites of the policies it affects, not of every
policy:

- Every policy the pull request changes, whichever file in its folder changed. A file under
  `policies/<name>/v<N>/` selects only `<name>/v<N>`, never the v1 beside it.
- Every policy that depends on one of those, directly or through others. The dependencies are the
  policy packages each policy module imports, read with `go list -deps`, so a policy that only
  requires another in its `go.mod`, or only uses it beside it in its scenarios, does not depend on it.
  If B depends on A, a change in A runs A and B, and a change in B runs only B. If C depends on B,
  which depends on A, a change in A runs A, B and C, and a change in B runs B and C. Policies that
  depend on each other run together.
- A policy the pull request deletes counts as changed: the policies that still import it run, and the
  summary names the deleted policy. The deleted policy has no suite left, so it is not run.
- Only policies that have an `it/it-suite.yaml`; the others are listed as having nothing to run.
- A pull request that changes only the integration plumbing (the paths above that are not under
  `policies/`) runs the smoke policy, `time-based-model-routing`, to exercise the flow.

The `Select policies` job lists the selection in its run summary, with the dependency chain that
pulled in each policy that was not changed itself. A change that reaches a policy through something
other than a Go import, such as the policies the gateway controller requires, is not found by
the graph; run those suites by hand with `workflow_dispatch`.

One workflow run builds the gateway once for each of gateway 1.2.0, 1.1.0 and latest and executes
every selected suite on it, each on all three databases (SQL Server only from 1.2.0). The standards
check runs on the shared steps and on the selected policies' steps, features and suite file.

The workflow selects them with `scripts/it/changed-policies.py --base <the pull request's base>`. A
manual run takes `policies` (comma-separated, or `all`) and passes it to the same script. The script
rejects an unknown policy and skips a policy that has no `it/it-suite.yaml`.

Each policy's dependencies are read in a module cache of its own with the network off, so the graph
is made of the packages a policy imports and is the same on a runner as on your machine. To see what
a change selects, run `python3 scripts/it/changed-policies.py --base <commit>` from the repository
root.

## The framework dependency

- The framework version is written once, in `tests/it/go.mod`, and every suite runs on it. The
  suites' own `go.mod` files do not name the framework: the Go workspace `tests/it/it.work`, which
  `make it-workspace` generates, joins `tests/it` and every `policies/<name>/it` module, so Go
  resolves the framework for a suite from `tests/it/go.mod`. To move every suite to another release, run
  `go get github.com/wso2/api-platform/tests/framework@vX.Y.Z` and `go mod tidy` in `tests/it`
  (nowhere else), then run the suites. The testbench image,
  `ghcr.io/wso2/api-platform/testbench:<version>`, follows that version: `tests/it/common/suite`
  asks Go for the version the workspace resolves and sets it, and the image is pulled on the first
  run. The workflow's "Provide the testbench image" step only pulls it, and fails when it cannot.
  On your machine, when the image cannot be pulled, build it from the pinned module's source:
  `dir=$(cd tests/it && go list -m -f '{{.Dir}}' github.com/wso2/api-platform/tests/framework)`
  then `docker build -f "$dir/testbench/Dockerfile" -t ghcr.io/wso2/api-platform/testbench:<version> "$dir"`.
  Set `APIP_IT_IMAGE_TESTBENCH` to use any other image.
- A change to the testbench does not need a new framework release. api-platform's "Tests Framework
  Release" workflow has a `rebuild-testbench` mode that rebuilds the image of the latest release with
  the current testbench code and pushes it under the same version tag, without a new git tag, so the
  `go.mod` keeps resolving the same version and needs no change. A new framework release is rare
  and is the only reason to move the pinned version.
- Only the latest release is rebuilt, so keep the suites on the latest framework release: on an
  older version the suites keep that version's image as it was.
- A rebuild moves the tag. An image already on your machine is not replaced by itself, so
  `docker pull ghcr.io/wso2/api-platform/testbench:<version>` to pick up a rebuild. The image built
  from the module source, as above, has the testbench of the release, not of a later rebuild.
- Keep the framework out of the suites' `go.mod` files. `go mod tidy` run inside a policy's `it`
  folder, outside the workspace, puts the line back, and it can then disagree with
  `tests/it/go.mod`; `make it-standards` runs `scripts/it/check-framework-pin.py`, which fails on
  it. Do not add a `replace` of the framework to a committed `go.mod`; to try a local checkout,
  copy `tests/it/it.work`, add the `replace` to the copy, point `GOWORK` at the copy and run `go test`
  yourself (the make targets always use the generated file).

## Troubleshooting

- `testbench/manifests/...: unauthorized` when a suite boots, followed by "executed NO scenarios":
  the testbench image could not be pulled, so no block booted. Build it as described under "The
  framework dependency", and check the tag in the message against the framework version in
  `go.mod`.
- A scenario that needs a recent testbench behaviour fails on your machine but passes in CI: your
  local testbench image is older than the rebuilt one. `docker pull` it again, as described under
  "The framework dependency".
- `updates to go.mod needed` or `no required module provides package ...tests/framework/...` in a
  suite's folder: Go ran outside the workspace, or the workspace file is missing or stale.
  `make it-workspace` and `export GOWORK=<repo>/tests/it/it.work`, as in "Run the tests", or use
  `make it`.
- `failed to connect to the docker API` or `rootless Docker not found`: Docker is not running, or
  `DOCKER_HOST` and `TESTCONTAINERS_DOCKER_SOCKET_OVERRIDE` are not set for Rancher Desktop or
  Colima.
- `the policy selection has nothing to run` (a skipped test): every runner is gated to a newer
  gateway than the one you selected.
- A scenario that passed on 1.2.0 fails on 1.1.0: the contract differs. Gate the runner with
  `gateway-version>=1.2.0` only if the behaviour really does not exist on 1.1.0; otherwise the
  scenario needs a version-neutral form (see `${CTX:gatewaySpecVersion}`).
- `latest` fails but 1.2.0 passes: look at the `main-<sha>` tag the run pulled and at what changed
  in api-platform since the previous run.
