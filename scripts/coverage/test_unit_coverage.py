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
"""Tests for unit-coverage.py."""

import importlib.util
import json
import pathlib
import tempfile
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


if __name__ == "__main__":
    unittest.main()
