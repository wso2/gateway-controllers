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
"""Measures the Python policies in a coverage build of the gateway runtime.

The Go policies are measured by compiling the policy engine with coverage. The Python policies run
in the Python executor instead, which the coverage build cannot instrument. So the coverage build of
the runtime image installs coverage.py and this module, on a PYTHONPATH entry ahead of the others.
Python imports sitecustomize as it starts, so coverage.py measures the executor from its first line.

Only the policies' own code is measured (SOURCE): the gateway-builder copies every local Python
policy to a folder of its own beneath it. When the process exits, the executor having stopped on
SIGTERM, the measurement is written as JSON to OUT: for every Python file beneath SOURCE, run or
not, its statements split into executed_lines and missing_lines. These are coverage.py's statements
(its analysis), which is what its own reports count; coverage.py's JSON report is not used because
its executed_lines also holds lines that are not statements, such as an except clause. OUT sits
in the /coverage volume, where the Go counters go too, and it is collected in the same way
(tests/it/common/itcoverage). scripts/coverage/python-coverage-profile.py maps the reports back to the
policies' source in the repository.

A coverage failure is reported on stderr and never stops the executor from running.
"""

import atexit
import json
import os
import sys
import uuid

SOURCE = "/app/python-executor/policies"
OUT = "/coverage/python"


def _policy_files():
    """Every Python file of the policies, so a policy whose code never ran still counts."""
    for dirpath, dirnames, filenames in os.walk(SOURCE):
        dirnames[:] = sorted(d for d in dirnames if d != "__pycache__")
        for filename in sorted(filenames):
            if filename.endswith(".py"):
                yield os.path.join(dirpath, filename)


def _start():
    import coverage

    os.makedirs(OUT, exist_ok=True)
    cov = coverage.Coverage(
        data_file=os.path.join(OUT, ".coverage"),
        data_suffix=True,
        source=[SOURCE],
        config_file=False,
    )
    # A process that never imports a policy (or a gateway without Python policies) is not an error.
    cov.set_option("run:disable_warnings", ["no-data-collected", "module-not-imported", "module-not-measured"])
    cov.start()

    def report():
        try:
            cov.stop()
            cov.save()
            files = {}
            for path in _policy_files():
                _, statements, _, missing, _ = cov.analysis2(path)
                missing = set(missing)
                files[path] = {
                    "executed_lines": sorted(set(statements) - missing),
                    "missing_lines": sorted(missing),
                }
            name = f"coverage-{os.getpid()}-{uuid.uuid4().hex}.json"
            with open(os.path.join(OUT, name), "w", encoding="utf-8") as out:
                json.dump({"files": files}, out)
        except Exception as error:  # noqa: BLE001 - the executor's exit must not fail on coverage
            print(f"python coverage: writing the report failed: {error}", file=sys.stderr)

    atexit.register(report)


try:
    _start()
except Exception as error:  # noqa: BLE001 - the executor must start even when coverage cannot
    print(f"python coverage: not measuring the Python policies: {error}", file=sys.stderr)
