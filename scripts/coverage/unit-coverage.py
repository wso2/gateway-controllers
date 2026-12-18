#!/usr/bin/env python3
# --------------------------------------------------------------------
# Copyright (c) 2026, Choreo Labs LLC. (https://choreolabs.com).
#
# Choreo Labs licenses this file to you under the Apache License,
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
"""Run the unit tests of every policy, Go and Python, with coverage.

Every Go policy, and every major version released beside v1, is a Go module of its own
(policies/<name>/go.mod, policies/<name>/v<N>/go.mod). Their integration suites (policies/*/it) are
separate modules and are not run here. A module whose tests fail still reports the coverage of its
passing tests, so a single failing test does not hide the coverage of the whole policy.

A Python policy (a policy-definition.yaml with no go.mod) keeps its unittest tests in
policies/<name>/tests. They run under coverage.py, which measures the policy's source folder (the
one that holds its policy.py, as python-coverage-profile.py finds it), and each of its statements
becomes one line of the same Go cover profile:

  github.com/wso2/gateway-controllers/policies/<name>/<path>:<line>.1,<line>.2 1 <0 or 1>

the form python-coverage-profile.py gives the integration coverage, so a Python policy is reported
as any other policy. As for the integration coverage (tests/it/common/gateway/pythoncoverage/
sitecustomize.py), the statements come from coverage.py's own analysis (Coverage.analysis2), not
its JSON report, whose executed_lines also holds lines that ran but are not statements, such as a
docstring or a line excluded with "# pragma: no cover"; every .py file of the source folder is
analysed, so a file no test imports counts as unrun. coverage.py must be installed in the Python
that runs this script; a Python policy is reported as not built when it is not. A Python policy
with no tests reports 0%.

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
import importlib.util
import json
import pathlib
import re
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[2]
MODULE = "github.com/wso2/gateway-controllers"
# A failed or errored test in the output of unittest: "FAIL: test_x (tests.test_policy.Case.test_x)",
# or before Python 3.11 "FAIL: test_x (tests.test_policy.Case)".
UNITTEST_FAILURE = re.compile(r"^(?:FAIL|ERROR): (?P<test>\S+) \((?P<id>[^)]+)\)", re.MULTILINE)

_spec = importlib.util.spec_from_file_location(
    "python_coverage_profile", pathlib.Path(__file__).with_name("python-coverage-profile.py")
)
python_coverage_profile = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(python_coverage_profile)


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


def python_policies(root):
    """Return {policy: (policy directory, source directory)} for every Python policy."""
    root = pathlib.Path(root)
    policies = {}
    for source in python_coverage_profile.python_policies(root).values():
        name = source.split("/")[1]
        policies[name] = (root / "policies" / name, root / source)
    return dict(sorted(policies.items()))


def parse_unittest(output):
    """Return the failed tests, as <case>.<test>, from the output of unittest."""
    failed = []
    for match in UNITTEST_FAILURE.finditer(output):
        test, parts = match.group("test"), match.group("id").split(".")
        if parts[-1] == test:
            parts = parts[:-1]
        name = f"{parts[-1]}.{test}" if parts and parts[-1] != test else test
        if name not in failed:
            failed.append(name)
    return failed


def python_profile_lines(report, policy_dir, root):
    """Return the profile lines of the statements in a report shaped like coverage.py's JSON report
    ({"files": {path: {"executed_lines": [...], "missing_lines": [...]}}}), run (1) or not (0)."""
    root = pathlib.Path(root).resolve()
    lines = []
    for measured_file, measured in sorted(report.get("files", {}).items()):
        path = (pathlib.Path(policy_dir) / measured_file).resolve()
        try:
            source = f"{MODULE}/{path.relative_to(root).as_posix()}"
        except ValueError:
            continue
        statements = {line: 0 for line in measured.get("missing_lines", [])}
        statements.update({line: 1 for line in measured.get("executed_lines", [])})
        lines.extend(f"{source}:{line}.1,{line}.2 1 {count}" for line, count in sorted(statements.items()))
    return lines


def measured_statements(data_file, source_dir):
    """Return {file: {"executed_lines": [...], "missing_lines": [...]}} for every .py file of the
    source folder, from the coverage.py data file: the statements the tests ran and those they did not."""
    import coverage

    cov = coverage.Coverage(data_file=str(data_file))
    cov.load()
    files = {}
    for path in sorted(pathlib.Path(source_dir).rglob("*.py")):
        if "__pycache__" in path.parts:
            continue
        _, statements, _, missing, _ = cov.analysis2(str(path))
        missing = set(missing)
        files[str(path)] = {"executed_lines": sorted(set(statements) - missing),
                            "missing_lines": sorted(missing)}
    return files


def run_python(policy, directories, workdir, root=None):
    """Run the unittest tests of one Python policy under coverage.py and return what run_module does."""
    policy_dir, source_dir = directories
    if importlib.util.find_spec("coverage") is None:
        result = {"passed": False, "failed": [], "build_failed": True}
        return policy, result, [], f"coverage.py is not installed in {sys.executable}"
    base = pathlib.Path(workdir) / policy.replace("/", "__")
    data = f"{base}.coverage"
    coverage = [sys.executable, "-m", "coverage"]
    log, returncode, failed = [], 0, []
    tests = policy_dir / "tests"
    command = ["run", f"--data-file={data}", f"--source={source_dir}", "-m", "unittest"]
    if tests.is_dir():
        command += ["discover", "-s", "tests", "-t", "."]
    proc = subprocess.run(coverage + command, cwd=policy_dir, capture_output=True, text=True)
    log += [proc.stdout, proc.stderr]
    # unittest exits with 5 when there is no test to run: the policy then reports 0%.
    if proc.returncode not in (0, 5):
        returncode = proc.returncode
        failed = parse_unittest(proc.stderr)
    lines = []
    try:
        measured = measured_statements(data, source_dir)
        lines = python_profile_lines({"files": measured}, policy_dir, root or ROOT)
    except Exception as error:  # a broken data file or source must not stop the other policies
        log.append(f"unit-coverage: could not analyse the coverage of {policy}: {error}")
        if returncode == 0:
            returncode = 1
    result = {"passed": returncode == 0, "failed": failed, "build_failed": returncode != 0 and not failed}
    return policy, result, lines, "\n".join(part.rstrip("\n") for part in log if part)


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
    pythons = python_policies(ROOT)
    wanted = [p.strip() for p in args.policies.split(",") if p.strip()]
    unknown = [p for p in wanted if p not in modules and p not in pythons]
    if unknown:
        print(f"unit-coverage: no Go or Python policy named {', '.join(unknown)}", file=sys.stderr)
        return 2
    if wanted:
        modules = {p: modules[p] for p in wanted if p in modules}
        pythons = {p: pythons[p] for p in wanted if p in pythons}

    out = pathlib.Path(args.out_dir)
    logs = out / "unit-logs"
    logs.mkdir(parents=True, exist_ok=True)
    results, profile = {}, ["mode: atomic"]
    with tempfile.TemporaryDirectory() as workdir, \
            concurrent.futures.ThreadPoolExecutor(max_workers=max(1, args.jobs)) as pool:
        runs = [pool.submit(run_module, p, d, workdir) for p, d in modules.items()]
        runs += [pool.submit(run_python, p, d, workdir) for p, d in pythons.items()]
        for run in concurrent.futures.as_completed(runs):
            policy, result, lines, log = run.result()
            results[policy] = result
            profile.extend(lines)
            (logs / (policy.replace("/", "__") + ".log")).write_text(log + "\n")
            print(f"{'ok  ' if result['passed'] else 'FAIL'} {policy}", flush=True)

    (out / "unit.txt").write_text("\n".join(profile) + "\n")
    (out / "unit-results.json").write_text(json.dumps(dict(sorted(results.items())), indent=2) + "\n")
    failing = sorted(p for p, r in results.items() if not r["passed"])
    print(f"wrote {out / 'unit.txt'}: {len(results)} policies, {len(failing)} failing")
    for policy in failing:
        result = results[policy]
        detail = ", ".join(result["failed"])
        if result["build_failed"] and not result["failed"]:
            detail = "could not be built"
        print(f"  {policy}: {detail}")
    return 1 if failing else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
