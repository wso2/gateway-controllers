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
"""Tests for python-coverage-profile.py."""

import importlib.util
import json
import pathlib
import subprocess
import sys
import tempfile
import unittest

_spec = importlib.util.spec_from_file_location(
    "python_coverage_profile", pathlib.Path(__file__).with_name("python-coverage-profile.py")
)
pcp = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(pcp)

_summarize_spec = importlib.util.spec_from_file_location(
    "summarize_coverage", pathlib.Path(__file__).with_name("summarize-coverage.py")
)
summarize = importlib.util.module_from_spec(_summarize_spec)
_summarize_spec.loader.exec_module(summarize)

MOD = "github.com/wso2/gateway-controllers/policies"
POLICIES = {"prompt_compressor_v0": "policies/prompt-compressor/src/prompt_compressor_v0"}


def write_report(directory, files):
    path = pathlib.Path(directory) / "python" / f"coverage-{len(list(pathlib.Path(directory).rglob('*.json')))}.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"files": files}), encoding="utf-8")
    return path


class PythonPoliciesTest(unittest.TestCase):
    def test_maps_runtime_modules_to_source_folders(self):
        with tempfile.TemporaryDirectory() as root:
            base = pathlib.Path(root) / "policies"
            src = base / "prompt-compressor" / "src" / "prompt_compressor_v0"
            src.mkdir(parents=True)
            (src / "policy.py").write_text("", encoding="utf-8")
            (base / "prompt-compressor" / "tests").mkdir()
            (base / "prompt-compressor" / "tests" / "policy.py").write_text("", encoding="utf-8")
            (base / "prompt-compressor" / "policy-definition.yaml").write_text(
                "name: prompt-compressor\nversion: v0.9.0\n", encoding="utf-8")
            flat = base / "flat-policy"
            flat.mkdir()
            (flat / "policy.py").write_text("", encoding="utf-8")
            (flat / "policy-definition.yaml").write_text("name: flat-policy\nversion: \"v1.2.0\"\n", encoding="utf-8")
            go = base / "cors"
            go.mkdir()
            (go / "go.mod").write_text("module x\n", encoding="utf-8")
            (go / "policy-definition.yaml").write_text("name: cors\nversion: v1.0.0\n", encoding="utf-8")

            self.assertEqual(pcp.python_policies(root), {
                "flat_policy_v1": "policies/flat-policy",
                "prompt_compressor_v0": "policies/prompt-compressor/src/prompt_compressor_v0",
            })

    def test_policy_names_are_the_policy_folders(self):
        self.assertEqual(pcp.policy_names({
            "prompt_compressor_v0": "policies/prompt-compressor/src/prompt_compressor_v0",
            "flat_policy_v1": "policies/flat-policy",
        }), ["flat-policy", "prompt-compressor"])

    def test_the_repository_policies_are_found(self):
        policies = pcp.python_policies()
        self.assertEqual(policies.get("prompt_compressor_v0"), POLICIES["prompt_compressor_v0"])


class ProfileLinesTest(unittest.TestCase):
    def test_a_statement_run_by_any_report_counts_as_run(self):
        with tempfile.TemporaryDirectory() as raw:
            first = write_report(raw, {
                "/app/python-executor/policies/prompt_compressor_v0/policy.py":
                    {"executed_lines": [1, 2], "missing_lines": [5, 6]},
            })
            second = write_report(raw, {
                # Relative to the executor's working folder, as coverage.py writes it.
                "python-executor/policies/prompt_compressor_v0/policy.py":
                    {"executed_lines": [1, 5], "missing_lines": [2, 6]},
            })
            lines = pcp.profile_lines([first, second], POLICIES)
        source = f"{MOD}/prompt-compressor/src/prompt_compressor_v0/policy.py"
        self.assertEqual(lines, [
            f"{source}:1.1,1.2 1 1",
            f"{source}:2.1,2.2 1 1",
            f"{source}:5.1,5.2 1 1",
            f"{source}:6.1,6.2 1 0",
        ])
        totals = summarize.parse(["mode: atomic", *lines])
        self.assertEqual(dict(totals), {"prompt-compressor": [3, 4]})

    def test_files_of_unknown_policies_are_left_out(self):
        with tempfile.TemporaryDirectory() as raw:
            report = write_report(raw, {
                "/app/python-executor/policies/someone_elses_v1/policy.py": {"executed_lines": [1], "missing_lines": []},
                "/app/python-executor/main.py": {"executed_lines": [1], "missing_lines": []},
            })
            self.assertEqual(pcp.profile_lines([report], POLICIES), [])

    def test_reports_are_found_beneath_the_collected_runtime_folders(self):
        with tempfile.TemporaryDirectory() as raw:
            folder = pathlib.Path(raw) / "prompt-compressor" / "1" / "coverage"
            report = write_report(folder, {})
            (folder / "python" / ".coverage.host.1.2").write_text("", encoding="utf-8")
            (folder / "covmeta.abc").write_text("", encoding="utf-8")
            self.assertEqual(pcp.reports(raw), [report])

    def test_the_baseline_reports_a_policy_whose_code_never_ran_at_zero(self):
        with tempfile.TemporaryDirectory() as raw:
            folder = pathlib.Path(raw) / "cors" / "1" / "coverage" / "python"
            folder.mkdir(parents=True)
            baseline = folder / "baseline.json"
            baseline.write_text(json.dumps({"files": {
                "/app/python-executor/policies/prompt_compressor_v0/policy.py": {"executed_lines": [], "missing_lines": [3, 4]},
            }}), encoding="utf-8")
            self.assertEqual(pcp.reports(raw), [baseline])
            self.assertEqual(pcp.profile_lines(pcp.reports(raw), POLICIES), [
                f"{MOD}/prompt-compressor/src/prompt_compressor_v0/policy.py:3.1,3.2 1 0",
                f"{MOD}/prompt-compressor/src/prompt_compressor_v0/policy.py:4.1,4.2 1 0",
            ])

    def test_command_prints_the_lines(self):
        with tempfile.TemporaryDirectory() as raw:
            write_report(pathlib.Path(raw) / "prompt-compressor" / "1" / "coverage", {
                "/app/python-executor/policies/prompt_compressor_v0/policy.py":
                    {"executed_lines": [3], "missing_lines": []},
            })
            out = subprocess.run(
                [sys.executable, str(pathlib.Path(__file__).with_name("python-coverage-profile.py")), raw],
                check=True, capture_output=True, text=True,
            ).stdout
        self.assertEqual(out, f"{MOD}/prompt-compressor/src/prompt_compressor_v0/policy.py:3.1,3.2 1 1\n")


if __name__ == "__main__":
    unittest.main()
