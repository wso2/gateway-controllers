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
"""Tests for pr-comment.py."""

import importlib.util
import pathlib
import unittest

_spec = importlib.util.spec_from_file_location(
    "pr_comment", pathlib.Path(__file__).with_name("pr-comment.py")
)
pr_comment = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(pr_comment)

MOD = "github.com/wso2/gateway-controllers/policies"


def profile(*lines):
    return pr_comment.Profile(["mode: atomic", *lines])


def diff(path, *hunks):
    return "\n".join([f"--- a/{path}", f"+++ b/{path}", *hunks]) + "\n"


# redirect: lines 10-12 run (4 statements), 20-22 not run (6). cors: fully run.
UNIT = profile(
    f"{MOD}/redirect/redirect.go:10.2,12.3 4 3",
    f"{MOD}/redirect/redirect.go:20.2,22.3 6 0",
    f"{MOD}/cors/cors.go:5.2,8.3 10 1",
)
INTEGRATION = profile(
    f"{MOD}/redirect/redirect.go:10.2,12.3 4 1",
    f"{MOD}/redirect/redirect.go:20.2,22.3 6 0",
    f"{MOD}/cors/cors.go:5.2,8.3 10 1",
)
PASSED = {"redirect": {"passed": True, "failed": []}, "cors": {"passed": True, "failed": []}}


def report(**overrides):
    args = dict(unit=UNIT, integration=INTEGRATION, results=PASSED, diff="")
    args.update(overrides)
    return pr_comment.Report(**args).render()


class DiffTest(unittest.TestCase):
    def test_reads_the_added_lines_of_policy_source_only(self):
        text = (diff("policies/redirect/redirect.go", "@@ -9,0 +10,3 @@", "@@ -30 +33 @@")
                + diff("policies/redirect/redirect_test.go", "@@ -1 +1,5 @@")
                + diff("policies/redirect/it/steps.go", "@@ -1 +1,5 @@")
                + diff("README.md", "@@ -1 +1 @@"))
        self.assertEqual({"policies/redirect/redirect.go": [10, 11, 12, 33]}, pr_comment.changed_lines(text))

    def test_a_deleting_hunk_adds_no_lines_and_a_removed_file_none(self):
        text = (diff("policies/redirect/redirect.go", "@@ -5,2 +4,0 @@")
                + "--- a/policies/cors/cors.go\n+++ /dev/null\n@@ -1,3 +0,0 @@\n")
        self.assertEqual({}, pr_comment.changed_lines(text))

    def test_touched_policies_include_tests_and_removed_files(self):
        text = (diff("policies/redirect/it/features/a.feature", "@@ -1 +1 @@")
                + "--- a/policies/cors/cors.go\n+++ /dev/null\n"
                + diff("policies/backend-jwt/v2/x.go", "@@ -1 +1 @@"))
        self.assertEqual({"redirect", "cors", "backend-jwt/v2"}, pr_comment.touched_policies(text))

    def test_a_pure_rename_touches_the_policies_on_both_sides(self):
        text = ("diff --git a/policies/cors/old.go b/policies/redirect/new.go\n"
                "similarity index 100%\n"
                "rename from policies/cors/old.go\n"
                "rename to policies/redirect/new.go\n")
        self.assertEqual({"cors", "redirect"}, pr_comment.touched_policies(text))
        self.assertEqual({}, pr_comment.changed_lines(text))

    def test_ranges_join_consecutive_lines(self):
        self.assertEqual("88–91, 140", pr_comment.ranges([88, 89, 90, 91, 140]))
        self.assertEqual("7", pr_comment.ranges([7]))


class CellTest(unittest.TestCase):
    def test_a_value_shows_its_change_only_when_it_moved(self):
        base = profile(f"{MOD}/cors/cors.go:5.2,8.3 10 0")
        self.assertEqual(r"100.0% $\color{green}{\textsf{+100.0}}$", pr_comment.cell(UNIT, base, "cors", "x"))
        self.assertEqual("100.0%", pr_comment.cell(UNIT, UNIT, "cors", "x"))
        self.assertEqual("100.0%", pr_comment.cell(UNIT, None, "cors", "x"))

    def test_a_policy_main_does_not_have_is_new(self):
        base = profile(f"{MOD}/redirect/redirect.go:10.2,12.3 4 3")
        self.assertEqual("100.0% (new)", pr_comment.cell(UNIT, base, "cors", "x"))

    def test_a_missing_report_or_policy(self):
        self.assertEqual("not reported", pr_comment.cell(None, None, "cors", "not reported"))
        self.assertEqual("Not measured", pr_comment.cell(UNIT, None, "unknown", "x"))


class ProfileTest(unittest.TestCase):
    def test_counts_the_statements_of_the_blocks_a_change_touches(self):
        self.assertEqual((4, 10), UNIT.statements("policies/redirect/redirect.go", [11, 21]))
        self.assertEqual((4, 4), UNIT.statements("policies/redirect/redirect.go", [10, 12]))
        self.assertEqual((0, 0), UNIT.statements("policies/redirect/redirect.go", [15]))

    def test_a_block_without_statements_holds_no_executable_line(self):
        unit = profile(f"{MOD}/cors/cors.go:3.15,3.15 0 0", f"{MOD}/cors/cors.go:5.2,8.3 10 1")
        self.assertIsNone(unit.line("policies/cors/cors.go", 3))
        self.assertTrue(unit.line("policies/cors/cors.go", 6))


class ReportTest(unittest.TestCase):
    def test_starts_with_the_marker_the_title_and_the_verdict(self):
        lines = report().splitlines()
        self.assertEqual([pr_comment.MARKER, "### Policy test coverage", "",
                          "ℹ️ **This pull request does not affect any policy.**"], lines[:4])
        self.assertNotIn("does not change any policy code", report())

    def test_counts_the_changed_statements_each_kind_of_test_covers(self):
        text = report(diff=diff("policies/redirect/redirect.go", "@@ -9,0 +10,3 @@", "@@ -19,0 +20,4 @@"))
        # The change touches both blocks: 4 statements that the tests run and 6 that they do not.
        self.assertIn("⚠️ **The affected policy does not meet the 80% minimum.**", text)
        self.assertIn("| Changed statements covered | 4 of 10 (40%) | 4 of 10 (40%) |", text)
        self.assertIn("| Coverage of all policies | 70.0% | 70.0% |", text)
        self.assertIn("| redirect | 40.0% | 40.0% | Unit tests: 4 of 10<br>Integration tests: 4 of 10 | "
                      "⚠️ Unit and integration test coverage is below 80% |", text)
        self.assertIn("<summary>Changed lines not covered by any test (3)</summary>", text)
        self.assertIn("- `policies/redirect/redirect.go`: lines 20–22", text)

    def test_counts_the_policies_below_the_minimum(self):
        text = report(diff=diff("policies/redirect/redirect.go", "@@ -10 +10 @@")
                      + diff("policies/cors/cors.go", "@@ -5 +5 @@"))
        self.assertIn("⚠️ **1 of 2 affected policies does not meet the 80% minimum.**", text)

    def test_a_policy_meeting_both_minimums_passes(self):
        text = report(diff=diff("policies/cors/cors.go", "@@ -5 +5 @@"))
        self.assertIn("✅ **The affected policy meets the 80% minimum.**", text)
        self.assertIn("| cors | 100.0% | 100.0% | Unit tests: 10 of 10<br>Integration tests: 10 of 10 | "
                      "✅ |", text)
        self.assertNotIn("not covered by any test", text)

    def test_a_policy_whose_tests_alone_changed_is_listed_without_statement_counts(self):
        text = report(diff=diff("policies/cors/it/features/cors.feature", "@@ -1 +1,9 @@"))
        self.assertIn("This pull request does not change any policy code.", text)
        self.assertNotIn("\n| Changed statements covered |", text)
        self.assertIn("| cors | 100.0% | 100.0% | No code changes | ✅ |", text)

    def test_a_policy_the_pull_request_does_not_touch_is_not_listed_for_a_move(self):
        base = profile(f"{MOD}/cors/cors.go:5.2,8.3 10 0")
        text = report(base_integration=base)
        self.assertNotIn("#### Affected policies", text)
        self.assertIn(r"| cors | 100.0% | 100.0% $\color{green}{\textsf{+100.0}}$ |", text)

    def test_failing_unit_tests_lead_and_hide_the_unit_figure(self):
        results = dict(PASSED, cors={"passed": False, "failed": ["TestA", "TestB", "TestC", "TestD"]})
        text = report(results=results, base_results={"cors": {"passed": False, "failed": ["TestA"]}})
        self.assertIn("❌ **Unit tests are failing in `cors`.**", text)
        self.assertIn("| cors | — | 100.0% | Not changed | ❌ Failing unit tests: `TestA`, `TestB`, `TestC` "
                      "and 1 more (also failing on `main`) |", text)

    def test_a_policy_neither_report_measures_is_not_called_below_the_minimum(self):
        text = report(diff=diff("policies/prompt-compressor/pyproject.toml", "@@ -1 +1 @@"))
        self.assertIn("ℹ️ **The test coverage of the affected policy is not measured.**", text)
        self.assertIn("| prompt-compressor | Not measured | Not measured | No code changes | "
                      "ℹ️ Unit and integration test coverage is not measured |", text)
        self.assertNotIn("below", text)

    def test_an_unmeasured_policy_does_not_count_towards_the_result(self):
        text = report(diff=diff("policies/prompt-compressor/pyproject.toml", "@@ -1 +1 @@")
                      + diff("policies/cors/cors.go", "@@ -5 +5 @@"))
        self.assertIn("✅ **The affected policy meets the 80% minimum.**", text)

    def test_a_policy_with_one_kind_unmeasured_shows_both(self):
        integration = profile(f"{MOD}/redirect/redirect.go:10.2,12.3 4 1")
        text = report(integration=integration, diff=diff("policies/cors/cors.go", "@@ -5 +5 @@"))
        self.assertIn("| cors | 100.0% | Not measured | Unit tests: 10 of 10<br>Integration tests: not measured |", text)
        self.assertIn("✅<br>ℹ️ Integration test coverage is not measured |", text)

    def test_numeric_zero_is_below_the_minimum(self):
        unit = profile(f"{MOD}/cors/cors.go:5.2,8.3 10 0")
        text = report(unit=unit, integration=unit, diff=diff("policies/cors/cors.go", "@@ -5 +5 @@"))
        self.assertIn("⚠️ Unit and integration test coverage is below 80%", text)

    def test_a_module_that_does_not_build(self):
        results = dict(PASSED, cors={"passed": False, "failed": [], "build_failed": True})
        self.assertIn("❌ Unit tests could not be built |", report(results=results))

    def test_a_missing_integration_report_is_said_not_hidden(self):
        text = report(integration=None, diff=diff("policies/cors/cors.go", "@@ -5 +5 @@"))
        self.assertIn("| Changed statements covered | 10 of 10 (100%) | Not reported |", text)
        self.assertIn("| Coverage of all policies | 70.0% | Not reported |", text)
        self.assertIn("| cors | 100.0% | Not reported | Unit tests: 10 of 10<br>Integration tests: not reported | "
                      "⚠️ Integration test coverage was not reported |", text)

    def test_an_incomplete_integration_run_is_flagged(self):
        self.assertIn("> [!WARNING]", report(integration_incomplete=True))
        self.assertNotIn("> [!WARNING]", report())
        self.assertNotIn("> [!WARNING]", report(integration=None, integration_incomplete=True))

    def test_the_footer_names_main_only_from_a_commit_id(self):
        self.assertIn("Compared with `main` at `8923aa0d049b`.", report(base_unit=UNIT, base_sha="8923aa0d049b385f"))
        self.assertIn("Compared with `main`. Changes", report(base_unit=UNIT, base_sha="`evil`"))
        self.assertIn("The coverage of `main` was not found", report())

    def test_many_passing_policies_fold_into_one_line(self):
        lines = [f"{MOD}/p{i:02d}/p.go:1.1,2.1 5 1" for i in range(20)]
        unit = profile(*lines)
        text = report(unit=unit, integration=unit, results={},
                      diff="".join(diff(f"policies/p{i:02d}/p.go", "@@ -1 +1 @@") for i in range(20)))
        self.assertEqual(pr_comment.MAX_ROWS, sum(1 for line in text.splitlines()
                                                  if line.startswith("| p") and "Unit tests: 5 of 5" in line))
        self.assertIn("5 more affected policies meet the 80% minimum.", text)

    def test_names_from_the_pull_request_cannot_inject_markdown(self):
        results = {"cors": {"passed": False, "failed": ["Test`|<img src=x>"]}}
        unit = profile(f"{MOD}/cors/a`b|<x>.go:1.1,2.1 5 0")
        text = report(unit=unit, integration=unit, results=results,
                      diff=diff("policies/cors/a`b|<x>.go", "@@ -1 +1 @@"))
        self.assertIn("Changed lines not covered by any test (1)", text)
        for forbidden in ("<img", "`b|", "|<"):
            self.assertNotIn(forbidden, text)


if __name__ == "__main__":
    unittest.main()
