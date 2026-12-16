# Rule: Tracking Policy Code Coverage (codecov.yml) and the 80% Unit and Integration Minimum Before Submitting

## Context & Scope

Apply this rule whenever adding a new policy under `policies/`, adding a new version module beside v1 (`policies/<name>/v<N>`), adding source files or packages to an existing policy, or changing the code of a policy that is going to `main`.

Coverage is reported twice, and each policy must reach 80% in both:

- **Unit coverage** is that of the policy module's own `go test` tests. `scripts/coverage/unit-coverage.py` runs every Go policy module's tests with coverage and writes `coverage/unit.txt`, uploaded to Codecov under the `unit` flag.
- **Integration coverage** is that of the integration suites (`policies/<name>/it`). The gateway is built with every policy's code instrumented, the suites run against it, and the counters the gateway writes when it stops are merged into one report that is uploaded to Codecov. `codecov.yml` holds one component for each policy Go module, and Codecov rolls them up into the repository-wide (global) figure. A policy that has no component is not tracked, and its coverage is missing from the per-policy report on the pull request. Every suite runs on one gateway that carries all the policies, so the counters of a run also record policies the suite merely uses (set-headers attached to another policy's API) and code that runs at start-up. The report therefore credits a policy with the runs of its own suite alone, and a policy with no suite of its own reports 0%. Python policies (a `policy-definition.yaml` beside a `pyproject.toml` or `policy.py`) are measured too: the Python executor of the coverage build reports them with coverage.py, and `scripts/coverage/python-coverage-profile.py` turns that into lines of the same profile. The component list is generated from the policy modules, Go and Python, by `scripts/coverage/generate-codecov-config.py`; CI fails when `codecov.yml` is out of date (the `Select policies` job of `.github/workflows/it.yml`). Pull requests report their coverage from `.github/workflows/it.yml`: its `unit-test` job and its latest-gateway leg. Its `coverage-report` job writes one pull request comment that shows the two side by side for every policy the pull request touches, compared with `main`, and `.github/workflows/coverage-comment.yml` posts it (also on pull requests from forks). A failing unit test is reported in that comment; it does not fail the run. `.github/workflows/coverage.yml` keeps the coverage of `main` current. Codecov keeps both reports but posts no comment (`comment: false`). Python policies are not measured by either report yet.

## Directives

1. **Register a new policy in `codecov.yml`.** After creating `policies/<name>` (or `policies/<name>/v<N>`) with its own `go.mod`, run `make generate-codecov-config` and commit the changed `codecov.yml` with the policy. Do not hand-edit the lines between the `BEGIN`/`END GENERATED POLICY COMPONENTS` markers; the next run overwrites them. A new policy is tracked as `<name>`, a version module as `<name>-v<N>`.

2. **Check that a new feature file is tracked.**
   - A new `.go` file or package inside a policy is already tracked: the policy's component covers `policies/<name>/**`.
   - A policy that has a version module nested in it (for example `backend-jwt` and `backend-jwt/v2`) lists its own root files and package directories explicitly, so run `make generate-codecov-config` after adding a package directory to it, and after adding a version module.
   - Policy code outside `policies/<name>/` (a new shared directory, a new top-level module) is not tracked by any component. Extend `scripts/coverage/generate-codecov-config.py` to emit one; do not add a hand-written component that the generator would drop.
   - Code under `policies/*/it/` and `tests/` is test code and is deliberately ignored by `codecov.yml`; do not put policy logic there.

3. **Run the coverage locally before submitting.** For every policy the change adds or modifies, run:

   ```bash
   make unit-coverage POLICIES=<name>[,<name>/v<N>,...]     # Go only; prints the unit coverage
   make it-coverage POLICIES=<name>[,<name>/v<N>,...] DB=sqlite   # Docker; see tests/it/CLAUDE.md
   make coverage-summary                                     # prints the integration coverage
   ```

   `unit-coverage` runs the policies' unit tests with coverage, writes `coverage/unit.txt` and prints the policy-wise percentage; it fails when a test fails.

   Python policies (a policy without a `go.mod`, such as `prompt-compressor`) are not measured by either report yet, so this directive and the next do not apply to them: `make unit-coverage` refuses them, and the pull request comment shows their coverage as not measured. Run their own tests instead (`python -m pytest tests/` in the policy's folder, as the release workflow does) and their integration suite (`make it POLICIES=<name>`); both must pass.

   `it-coverage` builds the latest gateway with every policy instrumented, runs the named policies' integration suites against it, and writes `coverage/coverage.txt` (ignored by git); `coverage-summary` prints the policy-wise percentage. The instrumented policy engine exists only on the latest gateway, so this always runs there, and `DB=sqlite` limits the run to one database, which does not change which policy code runs. The summary lists every policy that ran or was built into the gateway, so read the row of the policy you changed. With `POLICIES` narrowed, the global figure covers only the suites that ran; run `make it-coverage` with no `POLICIES` to see the repository-wide figure the change leaves behind. See "Policy code coverage" in `tests/it/CLAUDE.md` for how it works and for what to do when it fails.

4. **Reach at least 80% unit and 80% integration coverage for each policy.** Every new or modified Go policy must show 80% or more in `make unit-coverage` and in `make coverage-summary` before the change is submitted to `main`. A policy below 80% in either is not ready: add unit tests or scenarios for the uncovered paths, starting with the rejection and error branches. The unit tests must pass.
   - Do not lower the bar to pass it: no ignoring files or packages in `codecov.yml`, no moving logic into an ignored directory, no tests or scenarios that run code without asserting on the result.
   - The suites must also pass. A block that fails or whose gateway does not stop cleanly writes no counters, so a policy missing from the summary or far below its usual figure is a failure to fix, not a pass.
   - A policy with no `it/it-suite.yaml` reports 0% and fails this directive; add its suite first (`make it-scaffold POLICY=<name>`). Other policies' suites do not count towards it: a block name must also be unique across suites, because `run-suites` credits counters to the policy that owns the block and refuses a name two suites share.

5. **State the numbers in the pull request.** List each touched Go policy with its local unit and integration coverage percentages, and note any policy that stays under 80% in either with the reason. For a touched Python policy, state that its tests and integration suite pass. The coverage comment on the pull request then confirms them.

## Example

```bash
# New policy "my-policy" and a change to "backend-jwt/v2"
make generate-codecov-config                      # adds the my-policy component to codecov.yml
make validate-codecov-config                      # must print: codecov.yml is up to date
make unit-coverage POLICIES=my-policy,backend-jwt/v2
# | my-policy      | 91.0% | ...   -> at least 80%
# | backend-jwt/v2 | 88.2% | ...   -> at least 80%
make it-coverage POLICIES=my-policy,backend-jwt/v2 DB=sqlite
make coverage-summary
# | my-policy      | 86.4% | ...   -> at least 80% in both, ready
# | backend-jwt/v2 | 74.0% | ...   -> integration below 80%, add scenarios before submitting
```

> **Verification Checklist before outputting code:**
> * Is a new policy or version module in `codecov.yml`, produced by `make generate-codecov-config`, and does `make validate-codecov-config` pass?
> * Is every new source file or package covered by a component, with the nested-version-module and outside-`policies/` cases checked?
> * Did `make unit-coverage POLICIES=...`, `make it-coverage POLICIES=...` and `make coverage-summary` run locally for every new or modified Go policy?
> * Is each of those policies at 80% or more in both unit and integration coverage, with passing unit tests and suites, and not reached by ignoring code or writing tests that assert nothing?
> * For a new or modified Python policy, do its `pytest` tests and its integration suite pass?
> * Does the pull request description state the per-policy unit and integration coverage, or for a Python policy that its tests pass?
