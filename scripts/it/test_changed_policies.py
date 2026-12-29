#!/usr/bin/env python3
"""Tests for changed-policies.py. Run: python3 scripts/it/test_changed_policies.py"""

import contextlib
import importlib.util
import io
import os
import subprocess
import tempfile
import unittest
from unittest import mock
from pathlib import Path

SPEC = importlib.util.spec_from_file_location(
    "changed_policies", Path(__file__).resolve().parent / "changed-policies.py"
)
cp = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(cp)

MODULE = "github.com/wso2/gateway-controllers/policies/"


def git(root, *args):
    subprocess.run(["git", *args], cwd=root, check=True, capture_output=True)


def write(root, relative, text="x\n"):
    path = root / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def go_mod(name, *requires):
    body = f"module {MODULE}{name}\n\ngo 1.26\n"
    if requires:
        body += "\nrequire (\n" + "".join(f"\t{MODULE}{r} v1.0.0\n" for r in requires) + ")\n"
    return body


def go_source(*imports):
    """A package that imports the given policy packages, the way a policy builds on another one."""
    return "package x\n\nimport (\n" + "".join(f'\t_ "{MODULE}{i}"\n' for i in imports) + ")\n"


def write_policy(root, name, *imports):
    """A Go policy module that imports the given policies, with an integration suite."""
    write(root, f"policies/{name}/go.mod", go_mod(name, *imports))
    write(root, f"policies/{name}/x.go", go_source(*imports))
    write(root, f"policies/{name}/it/it-suite.yaml")


class PureFunctionTests(unittest.TestCase):
    def test_policy_of_import_maps_a_package_to_its_policy(self):
        existing = {"a", "b", "b/v2"}
        self.assertEqual("a", cp.policy_of_import(f"{MODULE}a", existing))
        self.assertEqual("a", cp.policy_of_import(f"{MODULE}a/limiter/gcra", existing))
        self.assertEqual("b/v2", cp.policy_of_import(f"{MODULE}b/v2/engine", existing))
        self.assertEqual("b", cp.policy_of_import(f"{MODULE}b/v3/notes", existing))  # a v<N> folder without its own policy
        self.assertIsNone(cp.policy_of_import(f"{MODULE}missing", existing))
        self.assertIsNone(cp.policy_of_import("github.com/wso2/api-platform/sdk/core/policy", existing))
        self.assertIsNone(cp.policy_of_import("fmt", existing))

    def test_policy_names_in_follows_the_rules_of_policy_names(self):
        paths = [
            "policies/a/go.mod", "policies/a/it/it-suite.yaml",
            "policies/a/v2/policy-definition.yaml", "policies/a/v2/go.mod",
            "policies/a/v3/notes.md",  # a v<N> folder without a policy-definition belongs to a
            "policies/b/policy-definition.yaml",
            "policies/README.md", "policies/Bad_Name/x.go", "docs/c/x.md",
        ]
        self.assertEqual({"a", "a/v2", "b"}, cp.policy_names_in(paths))

    def test_policies_in_imports_leaves_out_the_policy_itself(self):
        paths = {f"{MODULE}a", f"{MODULE}a/inner", f"{MODULE}b/limiter", "net/http"}
        self.assertEqual({"b"}, cp.policies_in_imports(paths, "a", {"a", "b"}))
        self.assertEqual(set(), cp.policies_in_imports({"fmt"}, "a", {"a", "b"}))

    def test_dependents_closure_is_transitive(self):
        deps = {"a": set(), "b": {"a"}, "c": {"b"}, "d": set()}
        self.assertEqual({"a", "b", "c"}, cp.dependents_closure({"a"}, deps))
        self.assertEqual({"b", "c"}, cp.dependents_closure({"b"}, deps))
        self.assertEqual({"c"}, cp.dependents_closure({"c"}, deps))  # nothing depends on c
        self.assertEqual({"d"}, cp.dependents_closure({"d"}, deps))

    def test_dependents_closure_selects_both_policies_of_a_cycle(self):
        deps = {"a": {"b"}, "b": {"a"}, "c": {"b"}, "d": set()}
        self.assertEqual({"a", "b", "c"}, cp.dependents_closure({"a"}, deps))
        self.assertEqual({"a", "b", "c"}, cp.dependents_closure({"b"}, deps))
        self.assertEqual({"c"}, cp.dependents_closure({"c"}, deps))

    def test_impacted_by_names_the_policy_each_one_was_pulled_in_through(self):
        deps = {"a": set(), "b": {"a"}, "c": {"b"}, "d": {"a"}}
        self.assertEqual({"b": "a", "c": "b", "d": "a"}, cp.impacted_by({"a"}, deps))
        self.assertEqual({"c": "b"}, cp.impacted_by({"b"}, deps))
        self.assertEqual(["c", "b", "a"], cp.dependency_chain("c", {"b": "a", "c": "b"}))

    def test_changed_policies_uses_first_directory_under_policies(self):
        files = ["policies/a/x.go", "policies/a/it/it-suite.yaml", "docs/b/v1.0/x.md", "policies/gone/x.go", "README.md"]
        self.assertEqual({"a"}, cp.changed_policies(files, {"a", "b"}))

    def test_changed_policies_keeps_a_major_version_apart_from_v1(self):
        existing = {"a", "a/v2", "b"}
        self.assertEqual({"a/v2"}, cp.changed_policies(["policies/a/v2/it/it-suite.yaml"], existing))
        self.assertEqual({"a"}, cp.changed_policies(["policies/a/it/it-suite.yaml", "policies/a/x.go"], existing))
        self.assertEqual({"a", "a/v2"}, cp.changed_policies(["policies/a/x.go", "policies/a/v2/x.go"], existing))

    def test_only_infra_changed(self):
        self.assertTrue(cp.only_infra_changed([".github/workflows/it.yml", "scripts/it/changed-policies.py"]))
        self.assertTrue(cp.only_infra_changed(["tests/it/go.mod", "tests/it/common/steps/base.go"]))
        self.assertTrue(cp.only_infra_changed(["Makefile", "tests/it/README.md"]))
        self.assertTrue(cp.only_infra_changed(["scripts/coverage/summarize-coverage.py", "codecov.yml"]))
        self.assertFalse(cp.only_infra_changed([".github/workflows/it.yml", "docs/x.md"]))
        self.assertFalse(cp.only_infra_changed([]))


class SelectionTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        git(self.root, "init", "-q", "-b", "main")
        git(self.root, "config", "user.email", "t@example.com")
        git(self.root, "config", "user.name", "t")
        write_policy(self.root, "tests-a")
        write_policy(self.root, "dependent", "tests-a")
        write(self.root, "policies/notests/go.mod", go_mod("notests"))
        write(self.root, "policies/tests-a/v2/go.mod", go_mod("tests-a/v2"))
        write(self.root, "policies/tests-a/v2/policy-definition.yaml")
        write(self.root, "policies/tests-a/v2/it/it-suite.yaml")
        write(self.root, "policies/time-based-model-routing/go.mod", go_mod("time-based-model-routing"))
        write(self.root, "policies/time-based-model-routing/it/it-suite.yaml")
        git(self.root, "add", "-A")
        git(self.root, "commit", "-q", "-m", "base")
        git(self.root, "tag", "base")

    def tearDown(self):
        self.tmp.cleanup()

    def change(self, *files, contents=None):
        for relative in files:
            write(self.root, relative, (contents or {}).get(relative, "changed\n"))
        git(self.root, "add", "-A")
        git(self.root, "commit", "-q", "-m", "change")

    def new_base(self):
        git(self.root, "tag", "-f", "base")

    def remove(self, *folders):
        for folder in folders:
            git(self.root, "rm", "-rq", folder)
        git(self.root, "commit", "-q", "-m", "remove")

    def add_policies(self, *specs):
        """Policies (name, *imports) added on top of the base, which becomes the new base."""
        for name, *imports in specs:
            write_policy(self.root, name, *imports)
        git(self.root, "add", "-A")
        git(self.root, "commit", "-q", "-m", "add policies")
        self.new_base()

    def test_changed_policy_with_tests_and_its_dependents(self):
        self.change("policies/tests-a/a.go")
        selected, skipped, _ = cp.select(self.root, "base")
        self.assertEqual(["dependent", "tests-a"], selected)
        self.assertEqual([], skipped)

    def test_a_change_in_the_dependent_alone_selects_only_the_dependent(self):
        self.change("policies/dependent/a.go")
        selected, _, _ = cp.select(self.root, "base")
        self.assertEqual(["dependent"], selected)

    def test_dependents_are_followed_down_a_chain(self):
        # chain-c depends on chain-b, which depends on tests-a
        write_policy(self.root, "chain-b", "tests-a")
        write_policy(self.root, "chain-c", "chain-b")
        git(self.root, "add", "-A")
        git(self.root, "commit", "-q", "-m", "chain")
        git(self.root, "tag", "-f", "base")
        self.change("policies/tests-a/a.go")
        self.assertEqual(["chain-b", "chain-c", "dependent", "tests-a"], cp.select(self.root, "base")[0])
        self.new_base()
        self.change("policies/chain-b/a.go")
        self.assertEqual(["chain-b", "chain-c"], cp.select(self.root, "base")[0])
        self.new_base()
        self.change("policies/chain-c/a.go")
        self.assertEqual(["chain-c"], cp.select(self.root, "base")[0])

    def test_policies_that_depend_on_each_other_run_together(self):
        write_policy(self.root, "cycle-x", "cycle-y")
        write_policy(self.root, "cycle-y", "cycle-x")
        git(self.root, "add", "-A")
        git(self.root, "commit", "-q", "-m", "cycle")
        git(self.root, "tag", "-f", "base")
        self.change("policies/cycle-x/a.go")
        self.assertEqual(["cycle-x", "cycle-y"], cp.select(self.root, "base")[0])
        self.new_base()
        self.change("policies/cycle-y/a.go")
        self.assertEqual(["cycle-x", "cycle-y"], cp.select(self.root, "base")[0])

    def test_a_dependent_in_a_subpackage_import_is_found(self):
        write(self.root, "policies/dependent/x.go", go_source("tests-a/limiter"))
        git(self.root, "add", "-A")
        git(self.root, "commit", "-q", "-m", "subpackage import")
        git(self.root, "tag", "-f", "base")
        self.change("policies/tests-a/a.go")
        self.assertEqual(["dependent", "tests-a"], cp.select(self.root, "base")[0])

    def test_a_policy_that_only_requires_another_in_go_mod_does_not_depend_on_it(self):
        write(self.root, "policies/dependent/x.go", "package x\n")
        git(self.root, "add", "-A")
        git(self.root, "commit", "-q", "-m", "no import")
        git(self.root, "tag", "-f", "base")
        self.change("policies/tests-a/a.go")
        self.assertEqual(["tests-a"], cp.select(self.root, "base")[0])

    def test_deleting_a_policy_selects_the_policies_that_still_depend_on_it(self):
        self.add_policies(("lib-x",), ("user-x", "lib-x"), ("user-y", "user-x"))
        self.remove("policies/lib-x")
        selection = cp.plan(self.root, "base")
        self.assertEqual(["user-x", "user-y"], selection.selected)  # user-y reaches lib-x through user-x
        self.assertEqual(("lib-x",), selection.deleted)
        self.assertEqual([], selection.skipped)  # the deleted policy has no suite to run, so it is not skipped
        self.assertNotIn("lib-x", selection.selected)

    def test_deleting_a_policy_that_nothing_imports_selects_nothing(self):
        self.add_policies(("orphan",))
        self.remove("policies/orphan")
        selection = cp.plan(self.root, "base")
        self.assertEqual(([], [], ("orphan",)), (selection.selected, selection.skipped, selection.deleted))

    def test_deleting_a_policy_and_all_its_dependents_selects_nothing(self):
        self.add_policies(("lib-x",), ("user-x", "lib-x"))
        self.remove("policies/lib-x", "policies/user-x")
        selection = cp.plan(self.root, "base")
        self.assertEqual(([], ("lib-x", "user-x")), (selection.selected, selection.deleted))

    def test_deleting_a_v2_policy_leaves_the_v1_beside_it_alone(self):
        self.remove("policies/tests-a/v2")
        selection = cp.plan(self.root, "base")
        self.assertEqual(("tests-a/v2",), selection.deleted)
        self.assertEqual([], selection.selected)  # tests-a is not touched and nothing depends on v2

    def test_a_policy_added_to_the_base_since_the_branch_point_is_not_a_deleted_one(self):
        git(self.root, "checkout", "-q", "-b", "base-moved", "base")
        write_policy(self.root, "added-later")
        git(self.root, "add", "-A")
        git(self.root, "commit", "-q", "-m", "added to the base")
        git(self.root, "tag", "-f", "tip")
        git(self.root, "checkout", "-q", "main")
        self.change("policies/tests-a/a.go")
        selection = cp.plan(self.root, "tip")  # the pull request's own history lacks added-later
        self.assertEqual((), selection.deleted)
        self.assertEqual(["dependent", "tests-a"], selection.selected)

    def test_the_summary_names_the_deleted_policy_behind_a_dependent(self):
        self.add_policies(("lib-x",), ("user-x", "lib-x"))
        self.remove("policies/lib-x")
        summary = cp.render_summary(cp.plan(self.root, "base"))
        self.assertIn("| `user-x` | depends on a deleted policy: `user-x` → `lib-x` |", summary)
        self.assertIn("Deleted in this pull request: `lib-x`", summary)

    def test_a_v2_change_selects_only_the_v2_suite(self):
        self.change("policies/tests-a/v2/a.go")
        selected, _, _ = cp.select(self.root, "base")
        self.assertEqual(["tests-a/v2"], selected)

    def test_a_v_folder_without_a_policy_definition_belongs_to_the_policy_around_it(self):
        write(self.root, "policies/tests-a/v3/notes.md")
        git(self.root, "add", "-A")
        git(self.root, "commit", "-q", "-m", "notes")
        git(self.root, "tag", "-f", "base")
        self.change("policies/tests-a/v3/notes.md")
        selected, _, _ = cp.select(self.root, "base")
        self.assertEqual(["dependent", "tests-a"], selected)
        self.assertNotIn("tests-a/v3", cp.policy_names(self.root))

    def test_requesting_a_v2_suite_by_id(self):
        selected, _, _ = cp.select(self.root, None, ["tests-a/v2"])
        self.assertEqual(["tests-a/v2"], selected)

    def test_policy_without_a_descriptor_is_reported_not_selected(self):
        self.change("policies/notests/a.go")
        selected, skipped, _ = cp.select(self.root, "base")
        self.assertEqual([], selected)
        self.assertEqual(["notests"], skipped)

    def test_documentation_only_change_selects_nothing(self):
        self.change("docs/notests/v1.0/a.md")
        self.assertEqual(([], [], "policies changed in the diff"), cp.select(self.root, "base"))

    def test_integration_plumbing_runs_the_smoke_policy(self):
        for relative in [".github/workflows/it.yml", "tests/it/common/steps/base.go", "Makefile"]:
            with self.subTest(relative):
                self.change(relative)
                selected, _, reason = cp.select(self.root, "base")
                self.assertEqual(["time-based-model-routing"], selected)
                self.assertIn("smoke", reason)

    def test_any_file_in_a_policy_folder_selects_the_policy(self):
        for relative in ["policies/tests-a/README.md", "policies/tests-a/it/it-suite.yaml", "policies/tests-a/policy-definition.yaml"]:
            with self.subTest(relative):
                self.change(relative)
                selected, _, _ = cp.select(self.root, "base")
                self.assertIn("tests-a", selected)

    def test_a_policy_added_in_the_pull_request_is_selected(self):
        self.change(
            "policies/fresh/go.mod",
            "policies/fresh/policy-definition.yaml",
            "policies/fresh/it/it-suite.yaml",
            "policies/fresh/it/features/fresh.feature",
            contents={"policies/fresh/go.mod": go_mod("fresh")},
        )
        selected, skipped, _ = cp.select(self.root, "base")
        self.assertEqual(["fresh"], selected)
        self.assertEqual([], skipped)

    def test_a_policy_added_without_tests_is_reported_not_selected(self):
        self.change(
            "policies/fresh/go.mod", "policies/fresh/policy-definition.yaml",
            contents={"policies/fresh/go.mod": go_mod("fresh")},
        )
        selected, skipped, _ = cp.select(self.root, "base")
        self.assertEqual([], selected)
        self.assertEqual(["fresh"], skipped)

    def test_requested_policies_override_the_diff(self):
        self.change("docs/a.md")
        self.assertEqual(["tests-a"], cp.select(self.root, None, ["tests-a"])[0])
        self.assertEqual(
            ["dependent", "tests-a", "tests-a/v2", "time-based-model-routing"], cp.select(self.root, None, ["all"])[0]
        )
        with self.assertRaises(SystemExit):
            cp.select(self.root, None, ["missing"])

    def test_the_summary_lists_why_each_policy_runs(self):
        write_policy(self.root, "chain-b", "tests-a")
        write_policy(self.root, "chain-c", "chain-b")
        git(self.root, "add", "-A")
        git(self.root, "commit", "-q", "-m", "chain")
        git(self.root, "tag", "-f", "base")
        self.change("policies/tests-a/a.go", "policies/notests/a.go")
        summary = cp.render_summary(cp.plan(self.root, "base"))
        self.assertIn("| `tests-a` | changed in this pull request |", summary)
        self.assertIn("| `dependent` | depends on a changed policy: `dependent` → `tests-a` |", summary)
        self.assertIn("| `chain-c` | depends on a changed policy: `chain-c` → `chain-b` → `tests-a` |", summary)
        self.assertIn("**4 of 6 policy suites run.**", summary)
        self.assertIn("without an `it/it-suite.yaml`, so nothing to run: `notests`", summary)

    def test_the_summary_says_when_nothing_runs(self):
        self.change("docs/a.md")
        self.assertIn("No policy suite is affected", cp.render_summary(cp.plan(self.root, "base")))

    def test_main_writes_the_outputs_and_the_summary(self):
        self.change("policies/tests-a/a.go")
        outputs, summary = self.root / "out.txt", self.root / "summary.md"
        environ = {"GITHUB_OUTPUT": str(outputs), "GITHUB_STEP_SUMMARY": str(summary)}
        with mock.patch.dict(os.environ, environ), contextlib.redirect_stdout(io.StringIO()):
            cp.main(["--repo-root", str(self.root), "--base", "base"])
        self.assertEqual("policies=dependent,tests-a\nhas_tests=true\n", outputs.read_text())
        self.assertIn("### Integration test selection", summary.read_text())

    def test_outputs(self):
        self.assertEqual(
            ["policies=tests-a,tests-b", "has_tests=true"],
            cp.write_outputs(["tests-a", "tests-b"]),
        )
        self.assertEqual(["policies=", "has_tests=false"], cp.write_outputs([]))


if __name__ == "__main__":
    unittest.main()
