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

The examples are the real policies named below. A policy that a pull request deletes drops out of the
examples instead of failing the run, as long as one example is left; combination 1 then falls back to
another policy that depends on nothing.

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

# What makes up the import declarations of a Go file. They come first, before any other declaration, so
# a quoted path in a comment or in a string value further down is never read as an import.
COMMENT_RE = re.compile(r"//[^\n]*|/\*.*?\*/", re.S)
FIRST_DECLARATION_RE = re.compile(r"^(?:func|type|var|const)\b", re.M)
IMPORT_DECLARATION_RE = re.compile(r"^import\s*(?:\((.*?)\)|([^\n]+))", re.S | re.M)
IMPORT_SPEC_RE = re.compile(r'^\s*(?:[\w.]+\s+)?"([^"\n]+)"', re.M)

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


def choose_examples(names, source_graph):
    """The examples that exist in this checkout: the policy for combination 1, and {A: the B that import it}
    for combination 2. A policy that was deleted drops out; the policy for combination 1 falls back to
    one that neither imports nor is imported when NO_DEPENDENCY is gone or has gained a dependency."""
    dependents = {a: [b for b in bs if b in names] for a, bs in DEPENDENTS.items() if a in names}
    dependents = {a: bs for a, bs in dependents.items() if bs}
    importers = {other for imported in source_graph.values() for other in imported}
    if NO_DEPENDENCY in names and not source_graph.get(NO_DEPENDENCY):
        return NO_DEPENDENCY, dependents
    isolated = (n for n in sorted(names) if not source_graph.get(n) and n not in importers)
    return next(isolated, None), dependents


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


def go_imports(source):
    """The packages a Go file imports: the entries of its import declarations, single-line or in a block,
    aliased, dot or blank, and nothing else. A quoted path in a comment or a string value is not an import."""
    code = COMMENT_RE.sub("", source)
    first_declaration = FIRST_DECLARATION_RE.search(code)
    header = code[: first_declaration.start()] if first_declaration else code
    paths = []
    for declaration in IMPORT_DECLARATION_RE.finditer(header):
        paths += IMPORT_SPEC_RE.findall(declaration.group(1) or declaration.group(2))
    return paths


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
        for import_path in go_imports(path.read_text(encoding="utf-8")):
            if import_path.startswith(cp.MODULE_PREFIX):
                found.add(policy_imported(import_path[len(cp.MODULE_PREFIX):], names))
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
        cls.no_dependency, cls.dependents = choose_examples(cls.names, cls.source_graph)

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

    def test_the_examples_still_exist(self):
        self.assertIsNotNone(self.no_dependency, "no policy is left that depends on nothing; update NO_DEPENDENCY")
        self.assertTrue(self.dependents, "no example dependency is left, the imported policies in DEPENDENTS or all their dependents are gone; update DEPENDENTS")

    # Combination 1: policy A depends on no other policy.

    def test_a_policy_with_no_dependency_runs_alone(self):
        a = self.no_dependency
        self.assertIn(a, self.names)
        self.assertEqual(set(), self.dependencies[a])
        importers = {name for name, imported in self.source_graph.items() if a in imported}
        self.assertEqual({a} | importers, self.impacted(a))
        self.assertIn(a, self.run_plan(a).selected)

    # Combination 2: policy B depends on policy A.

    def test_every_dependent_example_really_imports_its_policy(self):
        for a, dependents in self.dependents.items():
            for b in dependents:
                with self.subTest(policy=b, imports=a):
                    self.assertIn(b, self.names)
                    self.assertIn(a, imports_by_source(b, self.names))
                    self.assertIn(a, self.dependencies[b])

    def test_a_change_in_a_runs_a_and_every_policy_that_depends_on_it(self):
        for a, dependents in self.dependents.items():
            with self.subTest(changed=a):
                self.assertTrue({a, *dependents} <= self.impacted(a))
                selection = self.run_plan(a)
                for b in dependents:
                    self.assertEqual(a, selection.via[b])

    def test_a_change_in_b_runs_only_b(self):
        for a, dependents in self.dependents.items():
            for b in dependents:
                with self.subTest(changed=b, depends_on=a):
                    impacted = self.impacted(b)
                    self.assertIn(b, impacted)
                    self.assertNotIn(a, impacted)
                    self.assertTrue(impacted.isdisjoint(set(dependents) - {b}))

    def test_a_change_in_both_runs_each_once(self):
        for a, dependents in self.dependents.items():
            with self.subTest(changed=a):
                selection = self.run_plan(a, dependents[0])
                self.assertEqual(sorted(set(selection.selected)), selection.selected)
                self.assertTrue({a, *dependents} <= self.impacted(a, dependents[0]))

    def test_the_policies_that_share_a_dependency_do_not_run_for_each_other(self):
        for a, dependents in self.dependents.items():
            for b in dependents:
                with self.subTest(changed=b, shares=a):
                    self.assertTrue(self.impacted(b).isdisjoint(set(dependents) - {b}))

    def test_the_selection_lists_the_suites_that_exist(self):
        for a in self.dependents:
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


class GoImportTests(unittest.TestCase):
    """Only the import declarations of a Go file give dependencies, as with `go list`."""

    POLICY = cp.MODULE_PREFIX + "jwt-auth"

    def test_every_form_of_import_declaration(self):
        source = f'''package x

import "fmt"
import alias "{self.POLICY}"
import _ "{self.POLICY}/blank"
import . "{self.POLICY}/dot"

import (
\t"strings"
\tjwt "{self.POLICY}/jwt" // trailing comment
\t_ "{self.POLICY}/algo" // register
\t. "os"
)
'''
        self.assertEqual(
            ["fmt", self.POLICY, self.POLICY + "/blank", self.POLICY + "/dot",
             "strings", self.POLICY + "/jwt", self.POLICY + "/algo", "os"],
            go_imports(source),
        )

    def test_a_quoted_path_outside_an_import_declaration_is_not_an_import(self):
        source = f'''// Package x. Compare with "{self.POLICY}" and import "{self.POLICY}/doc".
package x

/* A block comment: import "{self.POLICY}/block" */
import (
\t"fmt" // not "{self.POLICY}/trailing"
\t// "{self.POLICY}/commented-out"
)

// See "{self.POLICY}/comment".
var path = "{self.POLICY}/string"

func f() string {{
\treturn "{self.POLICY}/return" + `{self.POLICY}/raw`
}}
'''
        self.assertEqual(["fmt"], go_imports(source))

    def test_a_file_without_imports(self):
        self.assertEqual([], go_imports(f'package x\n\nconst path = "{self.POLICY}"\n'))

    def test_the_policies_a_file_imports_leave_out_comments_and_the_policy_itself(self):
        names = {"jwt-auth", "mcp-auth", "other"}
        self.assertEqual("jwt-auth", policy_imported("jwt-auth/limiter", names))
        self.assertEqual("mcp-auth", policy_imported("mcp-auth", names))
        self.assertIsNone(policy_imported("missing", names))


class ChooseExamplesTests(unittest.TestCase):
    """A policy a pull request deletes drops out of the examples; the run does not fail for it."""

    def graph(self, names):
        return {
            name: ({"advanced-ratelimit"} if name in DEPENDENTS["advanced-ratelimit"] else
                   {"jwt-auth"} if name == "mcp-auth" else set())
            for name in names
        }

    def all_names(self):
        names = {NO_DEPENDENCY, "advanced-ratelimit", "jwt-auth", "mcp-auth", "isolated", "zeta"}
        return names | {b for bs in DEPENDENTS.values() for b in bs}

    def test_every_example_that_exists_is_used(self):
        names = self.all_names()
        self.assertEqual((NO_DEPENDENCY, DEPENDENTS), choose_examples(names, self.graph(names)))

    def test_a_deleted_dependent_drops_out(self):
        names = self.all_names() - {"mcp-auth", "basic-ratelimit"}
        no_dependency, dependents = choose_examples(names, self.graph(names))
        self.assertEqual(NO_DEPENDENCY, no_dependency)
        self.assertEqual(
            ["cost-based-model-routing", "llm-cost-based-ratelimit", "mcp-ratelimit", "token-based-ratelimit"],
            dependents["advanced-ratelimit"],
        )
        self.assertNotIn("jwt-auth", dependents)  # its only dependent is gone

    def test_a_deleted_imported_policy_drops_its_group(self):
        names = self.all_names() - {"advanced-ratelimit"}
        self.assertEqual({"jwt-auth": ["mcp-auth"]}, choose_examples(names, self.graph(names))[1])

    def test_a_deleted_policy_with_no_dependency_falls_back_to_an_isolated_one(self):
        names = self.all_names() - {NO_DEPENDENCY}
        no_dependency, _ = choose_examples(names, self.graph(names))
        self.assertEqual("isolated", no_dependency)  # first by name among the policies that import and are imported by none

    def test_a_policy_that_gained_a_dependency_is_not_the_example_any_more(self):
        names = self.all_names()
        graph = self.graph(names) | {NO_DEPENDENCY: {"jwt-auth"}}
        self.assertEqual("isolated", choose_examples(names, graph)[0])

    def test_nothing_is_left_when_every_example_is_deleted(self):
        names = {"unrelated"}
        self.assertEqual(("unrelated", {}), choose_examples(names, {"unrelated": set()}))
        self.assertEqual((None, {}), choose_examples({"a", "b"}, {"a": {"b"}, "b": set()}))


if __name__ == "__main__":
    unittest.main()
