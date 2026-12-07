#!/usr/bin/env python3
"""Tests for annotate-failures.py. Run: python3 scripts/it/test_annotate_failures.py"""

import contextlib
import importlib.util
import io
import tempfile
import unittest
from pathlib import Path

SPEC = importlib.util.spec_from_file_location(
    "annotate_failures", Path(__file__).resolve().parent / "annotate-failures.py"
)
af = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(af)

JOB = "advanced-ratelimit/sqlite"


def lines(job, *texts):
    return "".join(f"[{job}] {t}\n" for t in texts)


def failed_block(job=JOB, runner="ratelimit-multi-quota", scenario="Updating an API does not reset state",
                 feature="/runner/work/gateway-controllers/gateway-controllers/gateway-controllers/policies/"
                         "advanced-ratelimit/it/features/ratelimit_multi_quota.feature"):
    """The output of a block with one failed scenario, as `go test -v` and godog print it."""
    test = scenario.replace(" ", "_")
    return lines(
        job,
        "=== started on gateway 1.2.0 ===",
        "  Scenario: " + scenario + "                  # " + feature + ":110",
        "    And I send a \"GET\" request to \"/get\" until status 200      # base.go:280 -> *Base",
        "",
        "--- Failed steps:",
        "",
        "  Scenario: " + scenario + " # " + feature + ":110",
        "    And I send a \"GET\" request to \"/get\" until status 200 # " + feature + ":123",
        "      Error: the condition never held; the last response was 404",
        "",
        "",
        "3 scenarios (2 passed, 1 failed)",
        "=== NAME  TestIntegrationSuite/" + job + "/" + runner,
        "    runtime.go:224: runner \"" + runner + "\" finished with status 1",
        "--- FAIL: TestIntegrationSuite (0.51s)",
        "    --- FAIL: TestIntegrationSuite/" + job + " (4.91s)",
        "        --- PASS: TestIntegrationSuite/" + job + "/other-runner (5.00s)",
        "            --- PASS: TestIntegrationSuite/" + job + "/other-runner/Fine (5.00s)",
        "        --- FAIL: TestIntegrationSuite/" + job + "/" + runner + " (70.00s)",
        "            --- PASS: TestIntegrationSuite/" + job + "/" + runner + "/Fine (3.00s)",
        "            --- FAIL: TestIntegrationSuite/" + job + "/" + runner + "/" + test + " (63.11s)",
        "FAIL",
        "=== failed: exit status 1 in 80s ===",
    )


class SplitJobsTests(unittest.TestCase):
    def test_groups_the_lines_of_each_block_and_strips_colour(self):
        text = "[a/sqlite] one\n[b/sqlite] \x1b[31mtwo\x1b[0m\nrunning 2 blocks\n[a/sqlite] three\n"
        self.assertEqual({"a/sqlite": ["one", "three"], "b/sqlite": ["two"]}, af.split_jobs(text))


class AnnotationsTests(unittest.TestCase):
    def test_a_failed_scenario_gets_its_runner_step_error_and_feature_location(self):
        found = af.annotations(failed_block(), "1.2.0")
        self.assertEqual(1, len(found))
        a = found[0]
        self.assertEqual(f"{JOB} / ratelimit-multi-quota: Updating an API does not reset state", a["title"])
        self.assertEqual("policies/advanced-ratelimit/it/features/ratelimit_multi_quota.feature", a["file"])
        self.assertEqual(110, a["line"])
        self.assertIn('Failed step: And I send a "GET" request to "/get" until status 200', a["message"])
        self.assertIn("the last response was 404", a["message"])
        self.assertIn(f"Block {JOB}, runner ratelimit-multi-quota on gateway 1.2.0.", a["message"])

    def test_a_passing_block_has_no_annotation(self):
        text = lines("cors/sqlite", "--- PASS: TestIntegrationSuite (1s)", "=== passed in 12s ===")
        self.assertEqual([], af.annotations(text))

    def test_blocks_running_at_the_same_time_are_told_apart(self):
        first, second = failed_block(), failed_block("cors/postgres", "cors", "A request is rejected")
        woven = "".join(a + b for a, b in zip(first.splitlines(True), second.splitlines(True)))
        woven += "".join(first.splitlines(True)[len(second.splitlines()):])
        titles = sorted(a["title"] for a in af.annotations(woven))
        self.assertEqual(sorted([f"{JOB} / ratelimit-multi-quota: Updating an API does not reset state",
                                 "cors/postgres / cors: A request is rejected"]), titles)

    def test_the_same_scenario_failing_in_two_runners_keeps_each_error(self):
        job = "p/sqlite"
        text = lines(
            job,
            "--- Failed steps:", "",
            "  Scenario: Same name # /x/policies/p/it/features/a.feature:5",
            "    Then ok # /x/policies/p/it/features/a.feature:6",
            "      Error: first runner error", "", "1 scenarios (1 failed)",
            "--- Failed steps:", "",
            "  Scenario: Same name # /x/policies/p/it/features/b.feature:9",
            "    Then ok # /x/policies/p/it/features/b.feature:10",
            "      Error: second runner error", "", "1 scenarios (1 failed)",
            "--- FAIL: TestIntegrationSuite (1s)",
            "    --- FAIL: TestIntegrationSuite/p/sqlite (1s)",
            "        --- FAIL: TestIntegrationSuite/p/sqlite/one (1s)",
            "            --- FAIL: TestIntegrationSuite/p/sqlite/one/Same_name (1s)",
            "        --- FAIL: TestIntegrationSuite/p/sqlite/two (1s)",
            "            --- FAIL: TestIntegrationSuite/p/sqlite/two/Same_name (1s)",
            "=== failed: exit status 1 in 3s ===",
        )
        found = af.annotations(text)
        self.assertEqual(["p/sqlite / one: Same name", "p/sqlite / two: Same name"], [a["title"] for a in found])
        self.assertIn("first runner error", found[0]["message"])
        self.assertIn("second runner error", found[1]["message"])

    def test_a_scenario_failing_in_every_database_variant_is_one_annotation(self):
        blocks = [failed_block(f"cors/{db}", "cors", "A request is rejected") for db in ("sqlite", "postgres", "sqlserver")]
        found = af.annotations("".join(blocks), "1.2.0")
        self.assertEqual(1, len(found))
        self.assertEqual("cors / cors: A request is rejected", found[0]["title"])
        self.assertIn("Failed in 3 blocks, runner cors on gateway 1.2.0: cors/sqlite, cors/postgres, cors/sqlserver.",
                      found[0]["message"])

    def test_scenarios_that_differ_stay_apart_across_variants(self):
        blocks = [failed_block(f"cors/{db}", "cors", name) for db in ("sqlite", "postgres")
                  for name in ("First one",)] + [failed_block("cors/sqlite", "cors", "Second one")]
        found = af.annotations("".join(blocks))
        self.assertEqual(["cors / cors: First one", "cors/sqlite / cors: Second one"], [a["title"] for a in found])

    def test_a_scenario_without_a_godog_record_is_still_reported(self):
        text = lines(
            "p/sqlite",
            "--- FAIL: TestIntegrationSuite (1s)",
            "    --- FAIL: TestIntegrationSuite/p/sqlite (1s)",
            "        --- FAIL: TestIntegrationSuite/p/sqlite/r (1s)",
            "            --- FAIL: TestIntegrationSuite/p/sqlite/r/A_lonely_scenario (1s)",
            "=== failed: exit status 1 in 3s ===",
        )
        found = af.annotations(text)
        self.assertEqual("p/sqlite / r: A lonely scenario", found[0]["title"])
        self.assertNotIn("file", found[0])

    def test_a_block_that_did_not_compile_is_one_annotation_with_the_compiler_output(self):
        text = (
            lines("p build", "# github.com/x/p/it", "step.go:3:1: undefined: Foo")
            + lines("p/sqlite", "=== started on gateway 1.2.0 ===", "cannot build the suite: exit status 1",
                    "=== failed: exit status 1 in 2s ===")
        )
        found = af.annotations(text)
        self.assertEqual(["p/sqlite: block failed"], [a["title"] for a in found])
        self.assertIn("cannot build the suite", found[0]["message"])
        self.assertIn("undefined: Foo", found[0]["message"])

    def test_a_runner_that_failed_with_no_failed_scenario_is_reported_with_its_cause(self):
        text = lines(
            "p/sqlite",
            "panic: boot failed after 3 attempts",
            "--- FAIL: TestIntegrationSuite (1s)",
            "    --- FAIL: TestIntegrationSuite/p/sqlite (1s)",
            "        --- FAIL: TestIntegrationSuite/p/sqlite/r (1s)",
            "=== failed: exit status 1 in 3s ===",
        )
        found = af.annotations(text)
        self.assertEqual(["p/sqlite: runner r failed"], [a["title"] for a in found])
        self.assertIn("panic: boot failed", found[0]["message"])

    def test_only_the_last_start_of_a_restarted_block_counts(self):
        job = "p/sqlite"
        first = lines(job, "failed to boot after 3 attempts", "--- FAIL: TestIntegrationSuite (1s)",
                      "    --- FAIL: TestIntegrationSuite/p/sqlite (1s)",
                      "=== the container runtime failed to start the block; starting it again (1 of 1) ===")
        second = lines(job, "--- PASS: TestIntegrationSuite (9s)", "=== passed in 20s ===")
        self.assertEqual([], af.annotations(first + second))


class CommandTests(unittest.TestCase):
    def test_a_command_escapes_what_a_workflow_command_reserves(self):
        text = af.command({"title": "a: b, c", "message": "100%\nsecond", "file": "p/a.feature", "line": 3})
        self.assertEqual("::error file=p/a.feature,line=3,title=a%3A b%2C c::100%25%0Asecond", text)

    def test_over_the_limit_the_last_slot_names_the_failures_left_out(self):
        found = [{"title": f"t{i}", "message": "m"} for i in range(15)]
        out = af.commands(found)
        self.assertEqual(af.MAX_ANNOTATIONS, len(out))
        self.assertIn("title=6 more integration failures", out[-1])
        self.assertIn("- t14", out[-1])
        self.assertNotIn("t8::", "".join(out[-1:]))

    def test_at_the_limit_nothing_is_left_out(self):
        found = [{"title": f"t{i}", "message": "m"} for i in range(af.MAX_ANNOTATIONS)]
        self.assertEqual(af.MAX_ANNOTATIONS, len(af.commands(found)))


class MainTests(unittest.TestCase):
    def run_main(self, path):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = af.main(["--log", str(path), "--gateway-version", "1.2.0"])
        return code, out.getvalue(), err.getvalue()

    def test_prints_one_command_per_failure(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "run.log"
            path.write_text(failed_block(), encoding="utf-8")
            code, out, _ = self.run_main(path)
        self.assertEqual(0, code)
        self.assertEqual(1, len(out.strip().splitlines()))
        self.assertTrue(out.startswith("::error file=policies/advanced-ratelimit/"))

    def test_a_missing_log_exits_zero_and_prints_no_annotation(self):
        code, out, err = self.run_main(Path("/nonexistent/run.log"))
        self.assertEqual((0, ""), (code, out.strip()))
        self.assertIn("no annotations", err)


if __name__ == "__main__":
    unittest.main()
