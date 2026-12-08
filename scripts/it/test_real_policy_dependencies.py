#!/usr/bin/env python3
"""Tests of the policy selection on the real policies of this repository, with no stand-in policies.

The selection reads the dependencies between the policies with `go list -deps` and adds the policies
that depend on a changed one. These tests run it over the policy folders that are checked in and
compare it with a second, independent reading of the same imports: a scan of the Go source files.

Run: python3 scripts/it/test_real_policy_dependencies.py

The four combinations of dependencies, and the real policies that stand for each:

  1. Policy A depends on no other policy:          llm-cost
  2. Policy B depends on policy A:                 advanced-ratelimit and the policies that import it,
                                                   jwt-auth and mcp-auth
  3. Policy C depends on B, which depends on A:    no policy imports a policy that imports another policy
  4. Policies A and B depend on each other:        no two policies import each other

The dependencies are the Go packages a policy imports. Combinations 3 and 4 have no real example in
the imports of this repository, so `test_every_real_policy_selects_what_the_source_imports_say` holds
the transitive and the circular case to the same independent reading for every policy; the chain and
the cycle themselves are exercised in test_changed_policies.py.
"""

import importlib.util
import os
import re
import unittest
from pathlib import Path
from unittest import mock

SPEC = importlib.util.spec_from_file_location(
    "changed_policies", Path(__file__).resolve().parent / "changed-policies.py"
)
cp = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(cp)

REPO = cp.REPO_ROOT
IMPORT_RE = re.compile(r'"' + re.escape(cp.MODULE_PREFIX) + r'([^"\s]+)"')

# Combination 1: a policy that depends on no other policy.
NO_DEPENDENCY = "llm-cost"

# Combination 2: policy A, and the policies B that import it. A change in A runs A and every B; a
# change in a B runs only that B.
DEPENDENTS = {
    "advanced-ratelimit": [
        "basic-ratelimit",
        "cost-based-model-routing",
        "llm-cost-based-ratelimit",
        "mcp-ratelimit",
        "token-based-ratelimit",
    ],
    "jwt-auth": ["mcp-auth"],
}


def source_files(policy_dir):
    """The non-test Go files of a policy module, the ones `go list ./...` builds: nested modules (a v<N>
    folder, the it suite) and the folders go ignores are left out."""
    for directory, subdirectories, files in os.walk(policy_dir):
        subdirectories[:] = [
            d for d in subdirectories
            if not d.startswith((".", "_")) and d not in ("testdata", "vendor")
            and not (Path(directory) / d / "go.mod").is_file()
        ]
        for name in files:
            if name.endswith(".go") and not name.endswith("_test.go"):
                yield Path(directory) / name


def policy_imported(import_path, names):
    """The policy a package imports, matching the longest policy id that prefixes its path."""
    parts = import_path.split("/")
    if len(parts) >= 2 and f"{parts[0]}/{parts[1]}" in names:
        return f"{parts[0]}/{parts[1]}"
    return parts[0] if parts[0] in names else None


def imports_by_source(name, names):
    """The other policies a policy imports, read from its Go source files."""
    found = set()
    for path in source_files(REPO / cp.POLICIES_DIR / name):
        for import_path in IMPORT_RE.findall(path.read_text(encoding="utf-8")):
            found.add(policy_imported(import_path, names))
    return found - {None, name}


def dependents_by_source(changed, graph):
    """The changed policy and every policy that depends on it, directly or through others."""
    reached, queue = {changed}, [changed]
    while queue:
        current = queue.pop()
        for name, imported in graph.items():
            if current in imported and name not in reached:
                reached.add(name)
                queue.append(name)
    return reached


class RealPolicyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.names = set(cp.policy_names(REPO))
        # The graph the workflow reads, once: `go list -deps` in every policy module.
        cls.dependencies = cp.read_dependencies(REPO, sorted(cls.names))
        # The same dependencies, read from the source files.
        cls.source_graph = {name: imports_by_source(name, cls.names) for name in cls.names}

    def run_plan(self, *changed):
        """The policies a pull request that touches only the given policies runs, found the way the
        workflow finds them over the real policy folders. Only the diff is supplied."""
        files = [f"{cp.POLICIES_DIR}/{name}/touched.txt" for name in changed]
        with mock.patch.object(cp, "git_changed_files", return_value=files), \
                mock.patch.object(cp, "read_dependencies", return_value=self.dependencies):
            return cp.plan(REPO, base="HEAD")

    def impacted(self, *changed):
        """Every policy the selection reaches, whether or not it has an integration suite."""
        selection = self.run_plan(*changed)
        return set(selection.selected) | set(selection.skipped)

    def test_the_graph_read_with_go_list_is_the_one_the_source_files_show(self):
        self.assertEqual(self.source_graph, {name: set(found) for name, found in self.dependencies.items()})

    # Combination 1: policy A depends on no other policy.

    def test_a_policy_with_no_dependency_runs_alone(self):
        self.assertIn(NO_DEPENDENCY, self.names)
        self.assertEqual(set(), self.dependencies[NO_DEPENDENCY])
        importers = {name for name, imported in self.source_graph.items() if NO_DEPENDENCY in imported}
        self.assertEqual({NO_DEPENDENCY} | importers, self.impacted(NO_DEPENDENCY))
        self.assertIn(NO_DEPENDENCY, self.run_plan(NO_DEPENDENCY).selected)

    # Combination 2: policy B depends on policy A.

    def test_every_dependent_example_really_imports_its_policy(self):
        for a, dependents in DEPENDENTS.items():
            for b in dependents:
                with self.subTest(policy=b, imports=a):
                    self.assertIn(b, self.names)
                    self.assertIn(a, imports_by_source(b, self.names))
                    self.assertIn(a, self.dependencies[b])

    def test_a_change_in_a_runs_a_and_every_policy_that_depends_on_it(self):
        for a, dependents in DEPENDENTS.items():
            with self.subTest(changed=a):
                self.assertTrue({a, *dependents} <= self.impacted(a))
                selection = self.run_plan(a)
                for b in dependents:
                    self.assertEqual(a, selection.via[b])

    def test_a_change_in_b_runs_only_b(self):
        for a, dependents in DEPENDENTS.items():
            for b in dependents:
                with self.subTest(changed=b, depends_on=a):
                    impacted = self.impacted(b)
                    self.assertIn(b, impacted)
                    self.assertNotIn(a, impacted)
                    self.assertTrue(impacted.isdisjoint(set(dependents) - {b}))

    def test_a_change_in_both_runs_each_once(self):
        for a, dependents in DEPENDENTS.items():
            with self.subTest(changed=a):
                selection = self.run_plan(a, dependents[0])
                self.assertEqual(sorted(set(selection.selected)), selection.selected)
                self.assertTrue({a, *dependents} <= self.impacted(a, dependents[0]))

    def test_the_policies_that_share_a_dependency_do_not_run_for_each_other(self):
        dependents = DEPENDENTS["advanced-ratelimit"]
        for b in dependents:
            with self.subTest(changed=b):
                self.assertTrue(self.impacted(b).isdisjoint(set(dependents) - {b}))

    def test_the_selection_lists_the_suites_that_exist(self):
        for a in DEPENDENTS:
            with self.subTest(changed=a):
                selection = self.run_plan(a)
                for name in selection.selected:
                    self.assertTrue(cp.has_tests(REPO, name), name)
                for name in selection.skipped:
                    self.assertFalse(cp.has_tests(REPO, name), name)

    # Combinations 3 and 4, and every other policy: whatever the real imports are, the selection must
    # be what the source files say, transitively and for dependency cycles.

    def test_every_real_policy_selects_what_the_source_imports_say(self):
        for name in sorted(self.names):
            with self.subTest(changed=name):
                self.assertEqual(
                    dependents_by_source(name, self.source_graph),
                    cp.dependents_closure({name}, self.dependencies),
                )


if __name__ == "__main__":
    unittest.main()
