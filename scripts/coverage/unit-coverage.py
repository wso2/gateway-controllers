#!/usr/bin/env python3
# --------------------------------------------------------------------
# Copyright (c) 2026, WSO2 LLC. (https://www.wso2.com).
#
# WSO2 LLC. licenses this file to you under the Apache License,
# Version 2.0 (the "License"); you may not use this file except
# in compliance with the License.
# You may obtain a copy of the License at
#
# http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing,
# software distributed under the License is distributed on an
# "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
# KIND, either express or implied.  See the License for the
# specific language governing permissions and limitations
# under the License.
# --------------------------------------------------------------------
"""Run the unit tests of every Go policy module with coverage.

Every policy, and every major version released beside v1, is a Go module of its own
(policies/<name>/go.mod, policies/<name>/v<N>/go.mod). Their integration suites (policies/*/it) are
separate modules and are not run here. A module whose tests fail still reports the coverage of its
passing tests, so a single failing test does not hide the coverage of the whole policy.

Output, under <out-dir>:
  unit.txt            a single Go coverage profile of all modules, which is uploaded to Codecov
  unit-results.json   {"<policy>": {"passed": bool, "failed": [test, ...], "build_failed": bool}}
  unit-logs/<p>.log   the test output of each module, where <p> is the policy with "/" replaced by "__"

All modules are tested; the script then exits with status 1 if the tests of any module failed or
could not be built.

Usage:
  unit-coverage.py <out-dir> [--policies name,name/v2,...] [--jobs N]
"""

import argparse
import concurrent.futures
import json
import pathlib
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[2]


def policy_modules(root):
    """Return {policy: module directory} for every Go policy module. A version module is named <name>/v<N>."""
    modules = {}
    policies = root / "policies"
    for go_mod in sorted(policies.glob("*/go.mod")) + sorted(policies.glob("*/v*/go.mod")):
        policy = go_mod.parent.relative_to(policies).as_posix()
        if policy.split("/")[-1] == "it":
            continue
        modules[policy] = go_mod.parent
    return modules


def parse_events(lines):
    """Return the failed tests, whether the build failed, and the test output, from `go test -json` events."""
    failed, output, build_failed = [], [], False
    for line in lines:
        try:
            event = json.loads(line)
        except ValueError:
            output.append(line)
            continue
        if not isinstance(event, dict):
            continue
        if event.get("Action") in ("output", "build-output"):
            output.append(event.get("Output", "").rstrip("\n"))
        elif event.get("Action") == "build-fail":
            build_failed = True
        elif event.get("Action") == "fail":
            test = event.get("Test")
            if test:
                top = test.split("/", 1)[0]
                if top not in failed:
                    failed.append(top)
            elif event.get("FailedBuild"):
                build_failed = True
    return failed, build_failed, output


def run_module(policy, directory, workdir):
    """Run the tests of one module and return (policy, result, coverage profile lines, test output)."""
    profile = pathlib.Path(workdir) / (policy.replace("/", "__") + ".out")
    proc = subprocess.run(
        ["go", "test", "-count=1", "-covermode=atomic", f"-coverprofile={profile}", "-json", "./..."],
        cwd=directory, capture_output=True, text=True,
    )
    failed, build_failed, output = parse_events(proc.stdout.splitlines())
    if proc.returncode != 0 and not failed:
        build_failed = True
    lines = []
    if profile.exists():
        lines = [line for line in profile.read_text().splitlines()[1:] if line.strip()]
    result = {"passed": proc.returncode == 0, "failed": failed, "build_failed": build_failed}
    log = "\n".join(output + ([proc.stderr] if proc.stderr else []))
    return policy, result, lines, log


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("out_dir")
    parser.add_argument("--policies", default="", help="comma-separated policies; empty runs every policy")
    parser.add_argument("--jobs", type=int, default=4, help="modules tested at the same time")
    args = parser.parse_args(argv[1:])

    modules = policy_modules(ROOT)
    wanted = [p.strip() for p in args.policies.split(",") if p.strip()]
    unknown = [p for p in wanted if p not in modules]
    if unknown:
        print(f"unit-coverage: no Go policy module for {', '.join(unknown)}", file=sys.stderr)
        return 2
    if wanted:
        modules = {p: modules[p] for p in wanted}

    out = pathlib.Path(args.out_dir)
    logs = out / "unit-logs"
    logs.mkdir(parents=True, exist_ok=True)
    results, profile = {}, ["mode: atomic"]
    with tempfile.TemporaryDirectory() as workdir, \
            concurrent.futures.ThreadPoolExecutor(max_workers=max(1, args.jobs)) as pool:
        runs = [pool.submit(run_module, p, d, workdir) for p, d in modules.items()]
        for run in concurrent.futures.as_completed(runs):
            policy, result, lines, log = run.result()
            results[policy] = result
            profile.extend(lines)
            (logs / (policy.replace("/", "__") + ".log")).write_text(log + "\n")
            print(f"{'ok  ' if result['passed'] else 'FAIL'} {policy}", flush=True)

    (out / "unit.txt").write_text("\n".join(profile) + "\n")
    (out / "unit-results.json").write_text(json.dumps(dict(sorted(results.items())), indent=2) + "\n")
    failing = sorted(p for p, r in results.items() if not r["passed"])
    print(f"wrote {out / 'unit.txt'}: {len(results)} modules, {len(failing)} failing")
    for policy in failing:
        result = results[policy]
        detail = ", ".join(result["failed"])
        if result["build_failed"] and not result["failed"]:
            detail = "could not be built"
        print(f"  {policy}: {detail}")
    return 1 if failing else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
