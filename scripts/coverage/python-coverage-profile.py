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
"""Turn the Python executor's coverage reports into lines of the policies' coverage profile.

The Go policies are measured by the instrumented policy engine. The Python policies run in the
Python executor, which a coverage build has measure them with coverage.py
(tests/it/common/gateway/pythoncoverage/sitecustomize.py). When the executor stops it writes a
coverage.py JSON report into the runtime's /coverage/python, beside the baseline.json the coverage
build put there (every statement of the policies built in, none run), and they are collected with the
Go counters, under <raw>/<policy>/<n>/.

In the runtime a local Python policy lives in /app/python-executor/policies/<module>/, <module>
being its name with "-" written "_" and its major version appended (prompt-compressor v0.9.0 is
prompt_compressor_v0). This script maps each reported file back to the policy's source in the
repository (policies/<name>/src/<package>/..., or wherever its policy.py is) and prints one Go
cover profile line per statement:

  github.com/wso2/gateway-controllers/policies/<name>/<path>:<line>.1,<line>.2 1 <0 or 1>

so it-coverage-report.sh can add them to the profiles the Go counters give, and every later step
(own-suite-profile.py, summarize-coverage.py, Codecov) treats a Python policy as any other policy.
A statement run by any of the reports counts as run.

Usage:
  python-coverage-profile.py <dir>   # the reports anywhere beneath <dir>
  python-coverage-profile.py --names # the names of the repository's Python policies, one per line
"""

import json
import os
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parents[2]
MODULE = "github.com/wso2/gateway-controllers"
# The path of a policy file in the runtime, as coverage.py reports it: absolute, or relative to the
# executor's working folder.
RUNTIME_PATH = re.compile(r"(?:^|/)(?:python-executor/)?policies/(?P<module>[^/]+)/(?P<rel>.+)$")
SKIP_DIRS = {"it", "tests", "__pycache__"}


def field(text, key):
    match = re.search(rf"^{key}:\s*['\"]?([^'\"\s#]+)", text, re.MULTILINE)
    return match.group(1) if match else None


def python_policies(root=ROOT):
    """{runtime module name: repository-relative folder of the policy's Python source}."""
    policies = {}
    base = pathlib.Path(root) / "policies"
    for policy in sorted(p for p in base.iterdir() if p.is_dir()):
        definition = policy / "policy-definition.yaml"
        if (policy / "go.mod").exists() or not definition.exists():
            continue
        text = definition.read_text(encoding="utf-8")
        name, version = field(text, "name"), field(text, "version")
        if not name or not version:
            continue
        source = None
        for dirpath, dirnames, filenames in os.walk(policy):
            dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS and not d.startswith("."))
            if "policy.py" in filenames:
                source = pathlib.Path(dirpath)
                break
        if source is None:
            continue
        module = f"{name.replace('-', '_')}_{version.split('.')[0]}"
        policies[module] = source.relative_to(root).as_posix()
    return policies


def policy_names(policies):
    """The policy names (policies/<name>/...) of the Python policies, sorted."""
    return sorted({source.split("/")[1] for source in policies.values()})


def reports(directory):
    """The coverage.py JSON reports beneath directory, sorted: those the executors wrote, and the
    baseline the coverage build wrote, which lists every statement of the policies built in, none run."""
    root = pathlib.Path(directory)
    return sorted([*root.rglob("python/coverage-*.json"), *root.rglob("python/baseline.json")])


def profile_lines(report_paths, policies):
    """The profile lines of the policies' statements, run (1) if any report ran them."""
    statements = {}
    unknown = set()
    for path in report_paths:
        data = json.loads(pathlib.Path(path).read_text(encoding="utf-8"))
        for runtime_file, measured in data.get("files", {}).items():
            match = RUNTIME_PATH.search(runtime_file.replace(os.sep, "/"))
            if not match or match.group("module") not in policies:
                unknown.add(runtime_file)
                continue
            source = f"{MODULE}/{policies[match.group('module')]}/{match.group('rel')}"
            lines = statements.setdefault(source, {})
            for line in measured.get("missing_lines", []):
                lines.setdefault(line, 0)
            for line in measured.get("executed_lines", []):
                lines[line] = 1
    for runtime_file in sorted(unknown):
        print(f"python-coverage-profile: {runtime_file} is not a Python policy of this repository; left out",
              file=sys.stderr)
    return [
        f"{source}:{line}.1,{line}.2 1 {count}"
        for source in sorted(statements)
        for line, count in sorted(statements[source].items())
    ]


def main(argv):
    if len(argv) != 2:
        print(__doc__, file=sys.stderr)
        return 2
    if argv[1] == "--names":
        for name in policy_names(python_policies()):
            print(name)
        return 0
    found = reports(argv[1])
    for line in profile_lines(found, python_policies()):
        print(line)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
