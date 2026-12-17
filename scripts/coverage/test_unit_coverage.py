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
"""Tests for unit-coverage.py."""

import importlib.util
import json
import pathlib
import tempfile
import textwrap
import unittest

_spec = importlib.util.spec_from_file_location(
    "unit_coverage", pathlib.Path(__file__).with_name("unit-coverage.py")
)
unit_coverage = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(unit_coverage)


def events(*items):
    return [json.dumps(item) for item in items]


class PolicyModulesTest(unittest.TestCase):
    def test_finds_policy_and_version_modules_but_not_suites(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            for module in ("policies/cors", "policies/backend-jwt", "policies/backend-jwt/v2",
                           "policies/cors/it", "policies/backend-jwt/v2/it"):
                (root / module).mkdir(parents=True, exist_ok=True)
                (root / module / "go.mod").write_text("module x\n")
            (root / "policies/prompt-compressor").mkdir(parents=True)
            modules = unit_coverage.policy_modules(root)
        self.assertEqual(["backend-jwt", "cors", "backend-jwt/v2"], list(modules))


class ParseEventsTest(unittest.TestCase):
    def test_lists_each_failed_top_level_test_once(self):
        failed, build_failed, output = unit_coverage.parse_events(events(
            {"Action": "output", "Output": "=== RUN   TestA\n"},
            {"Action": "fail", "Test": "TestA/sub"},
            {"Action": "fail", "Test": "TestA"},
            {"Action": "pass", "Test": "TestB"},
            {"Action": "fail", "Test": "TestC"},
            {"Action": "fail"},
        ))
        self.assertEqual(["TestA", "TestC"], failed)
        self.assertFalse(build_failed)
        self.assertEqual(["=== RUN   TestA"], output)

    def test_keeps_the_compiler_output_of_a_build_failure(self):
        _, build_failed, output = unit_coverage.parse_events(events(
            {"ImportPath": "x", "Action": "build-output", "Output": "./a.go:3:1: syntax error\n"},
            {"ImportPath": "x", "Action": "build-fail"},
        ))
        self.assertTrue(build_failed)
        self.assertEqual(["./a.go:3:1: syntax error"], output)

    def test_a_build_failure(self):
        _, build_failed, _ = unit_coverage.parse_events(events({"Action": "build-fail"}))
        self.assertTrue(build_failed)
        _, build_failed, _ = unit_coverage.parse_events(events({"Action": "fail", "FailedBuild": "x"}))
        self.assertTrue(build_failed)

    def test_keeps_lines_that_are_not_events(self):
        _, _, output = unit_coverage.parse_events(["# github.com/x", "[1]"])
        self.assertEqual(["# github.com/x"], output)


def python_policy(root, name="prompt-compressor", package="prompt_compressor_v0", test=None):
    """Write a Python policy under root and return its directory."""
    policy = pathlib.Path(root) / "policies" / name
    source = policy / "src" / package
    source.mkdir(parents=True)
    (policy / "policy-definition.yaml").write_text(f"name: {name}\nversion: v0.9.0\n")
    (source / "__init__.py").write_text("")
    (source / "policy.py").write_text("def add(a, b):\n    return a + b\n\n\ndef unused():\n    return 0\n")
    if test is not None:
        (policy / "tests").mkdir()
        (policy / "tests" / "__init__.py").write_text("")
        (policy / "tests" / "test_policy.py").write_text(textwrap.dedent(f"""\
            import sys, pathlib, unittest
            sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent / "src"))
            from {package}.policy import add

            class AddTest(unittest.TestCase):
                def test_add(self):
                    self.assertEqual({test}, add(1, 2))
            """))
    return policy


class PythonPoliciesTest(unittest.TestCase):
    def test_finds_the_python_policies_and_their_source(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            python_policy(root)
            (root / "policies/cors").mkdir(parents=True)
            (root / "policies/cors/go.mod").write_text("module x\n")
            (root / "policies/cors/policy-definition.yaml").write_text("name: cors\nversion: v1.0.0\n")
            policies = unit_coverage.python_policies(root)
        self.assertEqual(["prompt-compressor"], list(policies))
        policy_dir, source_dir = policies["prompt-compressor"]
        self.assertEqual(root / "policies/prompt-compressor", policy_dir)
        self.assertEqual(root / "policies/prompt-compressor/src/prompt_compressor_v0", source_dir)


class ParseUnittestTest(unittest.TestCase):
    def test_lists_each_failed_or_errored_test_once(self):
        output = textwrap.dedent("""\
            ======================================================================
            FAIL: test_a (tests.test_policy.PolicyTest.test_a)
            ----------------------------------------------------------------------
            ERROR: test_b (tests.test_policy.PolicyTest)
            ----------------------------------------------------------------------
            FAIL: test_a (tests.test_policy.PolicyTest.test_a)
            ERROR: test_policy (unittest.loader._FailedTest.test_policy)
            """)
        self.assertEqual(["PolicyTest.test_a", "PolicyTest.test_b", "_FailedTest.test_policy"],
                         unit_coverage.parse_unittest(output))

    def test_nothing_failed(self):
        self.assertEqual([], unit_coverage.parse_unittest("Ran 3 tests in 0.01s\n\nOK\n"))


class PythonProfileLinesTest(unittest.TestCase):
    def test_writes_one_line_per_statement_under_the_module_path(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            policy = root / "policies/prompt-compressor"
            policy.mkdir(parents=True)
            report = {"files": {"src/prompt_compressor_v0/policy.py": {
                "executed_lines": [1, 2], "missing_lines": [5, 6]}}}
            lines = unit_coverage.python_profile_lines(report, policy, root)
        source = "github.com/wso2/gateway-controllers/policies/prompt-compressor/src/prompt_compressor_v0/policy.py"
        self.assertEqual([f"{source}:1.1,1.2 1 1", f"{source}:2.1,2.2 1 1",
                          f"{source}:5.1,5.2 1 0", f"{source}:6.1,6.2 1 0"], lines)

    def test_leaves_out_files_outside_the_repository(self):
        with tempfile.TemporaryDirectory() as tmp, tempfile.TemporaryDirectory() as other:
            report = {"files": {f"{other}/x.py": {"executed_lines": [1], "missing_lines": []}}}
            self.assertEqual([], unit_coverage.python_profile_lines(report, tmp, tmp))


@unittest.skipUnless(importlib.util.find_spec("coverage"), "coverage.py is not installed")
class RunPythonTest(unittest.TestCase):
    def run_policy(self, test=None, source=None):
        with tempfile.TemporaryDirectory() as tmp, tempfile.TemporaryDirectory() as workdir:
            root = pathlib.Path(tmp)
            policy = python_policy(root, test=test)
            if source is not None:
                (policy / "src/prompt_compressor_v0/policy.py").write_text(source)
            directories = unit_coverage.python_policies(root)["prompt-compressor"]
            _, result, lines, log = unit_coverage.run_python("prompt-compressor", directories, workdir, root)
            covered = {line.split("/")[-1].rsplit(" ", 1)[0]: line.rsplit(" ", 1)[1] for line in lines}
            return result, covered, log

    def test_measures_the_statements_the_tests_run(self):
        result, covered, _ = self.run_policy(test=3)
        self.assertEqual({"passed": True, "failed": [], "build_failed": False}, result)
        self.assertEqual("1", covered["policy.py:2.1,2.2 1"])
        self.assertEqual("0", covered["policy.py:6.1,6.2 1"])

    def test_reports_a_failing_test_and_still_measures(self):
        result, covered, log = self.run_policy(test=4)
        self.assertEqual({"passed": False, "failed": ["AddTest.test_add"], "build_failed": False}, result)
        self.assertEqual("1", covered["policy.py:2.1,2.2 1"])
        self.assertIn("AssertionError", log)

    def test_counts_statements_only_not_docstrings_or_excluded_lines_that_ran(self):
        source = textwrap.dedent("""\
            def add(a, b):
                \"\"\"Add two numbers.\"\"\"
                return a + b


            def fallback():  # pragma: no cover
                return 0


            fallback()
            """)
        _, covered, _ = self.run_policy(test=3, source=source)
        policy_lines = sorted(int(k.split(":")[1].split(".")[0]) for k in covered if k.startswith("policy.py"))
        self.assertEqual([1, 3, 10], policy_lines)

    def test_a_policy_with_no_tests_reports_every_statement_unrun(self):
        result, covered, _ = self.run_policy()
        self.assertTrue(result["passed"])
        self.assertTrue(covered)
        self.assertEqual({"0"}, set(covered.values()))


if __name__ == "__main__":
    unittest.main()
