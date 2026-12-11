#!/usr/bin/env python3
"""
Select the policies whose integration tests a pull request should run.

Each policy owns an integration suite in policies/<name>/it, declared by
policies/<name>/it/it-suite.yaml and built on the shared steps in tests/it/common. A major version
of a policy released beside its v1 lives in policies/<name>/v<N> with its own module and suite
(policies/<name>/v<N>/it/it-suite.yaml); it is selected and run as the policy id "<name>/v<N>". A pull
request runs the suites of the policies it changes and of the policies they affect, not of every
policy.

Selection:
  * every policies/<name>/ directory touched by the diff against --base, whichever file in it
    changed, including a policy that is new in the pull request; a file under policies/<name>/v<N>/
    selects only "<name>/v<N>", never the v1 beside it;
  * a policy the pull request deletes counts as changed: the policies that still depend on it are
    selected, though the deleted policy itself has no suite left to run;
  * plus every policy that depends on one of them, directly or transitively. The dependencies come
    from `go list -deps` run in each policy module: a policy depends on every other policy whose
    package it imports. If B depends on A, a change in A selects A and B and a change in B selects
    only B; if C depends on B, a change in A selects A, B and C. Policies that depend on each other
    are selected together;
  * limited to policies that have an it/it-suite.yaml.

A change that only touches the integration workflow, these scripts, the shared steps
(tests/it), the coverage plumbing or the Makefile selects the smoke policies instead. --policies
overrides the diff ("all" selects every policy with tests), which is how workflow_dispatch runs are
driven.

Writes policies (comma-separated) and has_tests to $GITHUB_OUTPUT when it is set, and a Markdown
account of what was selected and why to $GITHUB_STEP_SUMMARY.
"""

import argparse
import os
import re
import subprocess
import sys
import tempfile
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import NamedTuple

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
POLICIES_DIR = "policies"
DESCRIPTOR = "it/it-suite.yaml"

# Run when only the integration plumbing changed, so a workflow edit still exercises the flow.
SMOKE_POLICIES = ["time-based-model-routing"]
# The paths the workflow triggers on besides policies/: a change to any of them alone runs the smoke policies.
INFRA_PATHS = (
    ".github/workflows/it.yml", "scripts/it/", "tests/it/", "scripts/coverage/", "codecov.yml", "Makefile",
)

# Every policy package imports as <MODULE_PREFIX><name>[/<package>] and a major version released
# beside v1 as <MODULE_PREFIX><name>/v<N>[/<package>]. The policy id is the name, with the /v<N>
# suffix for a major version directory.
MODULE_PREFIX = "github.com/wso2/gateway-controllers/policies/"
NAME_RE = re.compile(r"^[a-z0-9][a-z0-9-]*$")
VERSION_DIR_RE = re.compile(r"^v\d+$")


def policy_names(repo_root):
    """Policy ids: every policies/<name>, plus <name>/v<N> for each major version directory."""
    root = repo_root / POLICIES_DIR
    names = []
    for p in root.iterdir():
        if not (p.is_dir() and NAME_RE.match(p.name)):
            continue
        names.append(p.name)
        # A v<N> folder is a policy of its own only when it holds a policy-definition.yaml; any other
        # v<N> folder is part of the policy around it.
        names.extend(
            f"{p.name}/{v.name}"
            for v in p.iterdir()
            if v.is_dir() and VERSION_DIR_RE.match(v.name) and (v / "policy-definition.yaml").is_file()
        )
    return sorted(names)


def policy_names_in(paths):
    """Policy ids named by the file paths of a tree, by the same rules as policy_names: a policy
    folder, and a v<N> folder inside it that holds a policy-definition.yaml."""
    names = set()
    for path in paths:
        parts = path.split("/")
        if len(parts) < 3 or parts[0] != POLICIES_DIR or not NAME_RE.match(parts[1]):
            continue
        names.add(parts[1])
        if len(parts) == 4 and VERSION_DIR_RE.match(parts[2]) and parts[3] == "policy-definition.yaml":
            names.add(f"{parts[1]}/{parts[2]}")
    return names


def has_tests(repo_root, name):
    return (repo_root / POLICIES_DIR / name / DESCRIPTOR).is_file()


def policy_of_import(import_path, existing):
    """The policy id a package import path belongs to, or None for a package outside the policies."""
    if not import_path.startswith(MODULE_PREFIX):
        return None
    parts = import_path[len(MODULE_PREFIX):].split("/")
    if len(parts) >= 2 and f"{parts[0]}/{parts[1]}" in existing:
        return f"{parts[0]}/{parts[1]}"
    return parts[0] if parts[0] in existing else None


def policies_in_imports(import_paths, own_name, existing):
    """The other policies a list of package import paths reaches."""
    found = {policy_of_import(path, existing) for path in import_paths}
    return found - {None, own_name}


def impacted_by(changed, dependencies):
    """{policy: the selected policy it was pulled in through} for every policy that depends, directly or
    transitively, on a changed one. Breadth-first, so the recorded policy is on a shortest path back to
    a changed policy. A dependency cycle is harmless: a policy is only ever pulled in once."""
    reached = set(changed)
    queue = deque(sorted(changed))
    via = {}
    while queue:
        current = queue.popleft()
        for name in sorted(dependencies):
            if name not in reached and current in dependencies[name]:
                reached.add(name)
                via[name] = current
                queue.append(name)
    return via


def dependents_closure(changed, dependencies):
    """Changed policies plus every policy that depends on one of them, transitively."""
    return set(changed) | set(impacted_by(changed, dependencies))


def changed_policies(changed_files, existing):
    names = set()
    for path in changed_files:
        parts = Path(path).parts
        if len(parts) < 2 or parts[0] != POLICIES_DIR:
            continue
        versioned = f"{parts[1]}/{parts[2]}" if len(parts) >= 3 else None
        if versioned in existing:
            names.add(versioned)
        elif parts[1] in existing:
            names.add(parts[1])
    return names


def only_infra_changed(changed_files):
    return bool(changed_files) and all(
        any(path == p or path.startswith(p) for p in INFRA_PATHS) for path in changed_files
    )


def go_list_deps(policy_dir, env):
    """Import paths of every package the policy module's own packages build on, from `go list -deps`."""
    result = subprocess.run(
        ["go", "list", "-deps", "-e", "-f", "{{.ImportPath}}", "./..."],
        cwd=policy_dir, env=env, capture_output=True, text=True,
    )
    if result.returncode != 0:
        raise SystemExit(f"go list -deps failed in {policy_dir}:\n{result.stderr.strip()}")
    return set(result.stdout.split())


def read_dependencies(repo_root, names, known=None):
    """{policy: the other policies it depends on}, read from `go list -deps` in each policy module.
    `known` is every policy id an import may name; it defaults to the policies read, and also holds the
    deleted ones when a dependency on one of them has to be followed.

    The policies a policy imports are pinned by version in its go.mod, so go resolves them from the
    module cache or the network. The graph must not depend on either, so each run starts from an empty
    module cache with the network off: an import go cannot resolve (-e) is still listed by its import
    path, which is all this needs. Only packages a policy imports are listed, so the graph is the same
    on a developer's machine and on a runner, and a dependency of a dependency is found by following
    the policies' own edges, not by what a published version of it imported.
    """
    existing = set(known or names)
    with tempfile.TemporaryDirectory() as modcache:
        env = {
            **os.environ,
            "GOMODCACHE": modcache, "GOFLAGS": "-modcacherw", "GOPROXY": "off",
            "GOTOOLCHAIN": "local", "GOWORK": "off",
        }

        def read(name):
            policy_dir = repo_root / POLICIES_DIR / name
            if not (policy_dir / "go.mod").is_file():
                return name, set()  # a policy that is not a Go module has no Go dependencies
            return name, policies_in_imports(go_list_deps(policy_dir, env), name, existing)

        with ThreadPoolExecutor(max_workers=min(8, os.cpu_count() or 1)) as pool:
            return dict(pool.map(read, names))


def git_output(repo_root, *args):
    return subprocess.run(
        ["git", *args], cwd=repo_root, check=True, capture_output=True, text=True,
    ).stdout


def deleted_policies(repo_root, base, existing):
    """Policies the pull request deletes: those in the tree it branched from and not in the checkout.
    The branch point, not the tip of the base, so a policy added to the base since is not one of them."""
    branch_point = git_output(repo_root, "merge-base", base, "HEAD").strip()
    paths = git_output(repo_root, "ls-tree", "-r", "--name-only", branch_point, "--", POLICIES_DIR).splitlines()
    return policy_names_in(paths) - set(existing)


def git_changed_files(repo_root, base):
    out = subprocess.run(
        ["git", "diff", "--name-only", f"{base}...HEAD"],
        cwd=repo_root, check=True, capture_output=True, text=True,
    ).stdout
    return [line for line in out.splitlines() if line]


class Selection(NamedTuple):
    selected: list  # policies to run, sorted
    skipped: list  # policies the selection reached that have no integration suite
    reason: str
    changed: list  # policies the diff touched, or the ones requested
    via: dict  # {policy: the policy it depends on} for each policy pulled in by a dependency
    with_tests: int  # policies in the repository that have an integration suite
    deleted: tuple = ()  # policies the pull request deletes


def plan(repo_root, base=None, requested=None):
    existing = policy_names(repo_root)
    via = {}
    deleted = set()
    if requested:
        if requested == ["all"]:
            wanted = set(existing)
            reason = "all policies requested"
        else:
            unknown = sorted(set(requested) - set(existing))
            if unknown:
                raise SystemExit(f"unknown policies: {', '.join(unknown)}")
            wanted = set(requested)
            reason = "policies requested"
        changed = set(wanted)
    else:
        files = git_changed_files(repo_root, base)
        deleted = deleted_policies(repo_root, base, existing)
        # A file under a deleted v<N> folder belongs to that policy, not to the v1 beside it.
        changed = changed_policies(files, set(existing) | deleted) - deleted
        reason = "policies changed in the diff"
        if not changed and only_infra_changed(files):
            changed = set(SMOKE_POLICIES) & set(existing)
            reason = "integration plumbing changed, running the smoke policies"
        dependencies = read_dependencies(repo_root, existing, set(existing) | deleted)
        via = impacted_by(changed | deleted, dependencies)
        wanted = changed | set(via)

    selected = sorted(n for n in wanted if has_tests(repo_root, n))
    # "all" means every policy that has tests, so the others are not worth reporting.
    skipped = [] if requested == ["all"] else sorted(n for n in wanted if not has_tests(repo_root, n))
    with_tests = sum(has_tests(repo_root, n) for n in existing)
    return Selection(selected, skipped, reason, sorted(changed), via, with_tests, tuple(sorted(deleted)))


def select(repo_root, base=None, requested=None):
    """Return (policies to run, policies skipped for having no tests, reason)."""
    selection = plan(repo_root, base, requested)
    return selection.selected, selection.skipped, selection.reason


def dependency_chain(name, via):
    """name -> the policy it was pulled in through -> ... -> the changed policy at the end."""
    chain = [name]
    while chain[-1] in via:
        chain.append(via[chain[-1]])
    return chain


def render_summary(selection):
    """The selection as Markdown: every policy that runs, and why."""
    lines = ["### Integration test selection", "", f"**Selected because:** {selection.reason}", ""]
    if selection.selected:
        lines += ["| Policy | Why it runs |", "| --- | --- |"]
        for name in selection.selected:
            if name in selection.via:
                chain = dependency_chain(name, selection.via)
                kind = "deleted" if chain[-1] in selection.deleted else "changed"
                why = f"depends on a {kind} policy: " + " → ".join(f"`{n}`" for n in chain)
            elif selection.reason.endswith("requested"):
                why = "requested"
            elif selection.reason.startswith("integration plumbing"):
                why = "smoke test of the changed integration plumbing"
            else:
                why = "changed in this pull request"
            lines.append(f"| `{name}` | {why} |")
        lines += ["", f"**{len(selection.selected)} of {selection.with_tests} policy suites run.**"]
    else:
        lines.append("No policy suite is affected, so no integration test runs.")
    if selection.deleted:
        lines += ["", "Deleted in this pull request: " + ", ".join(f"`{n}`" for n in selection.deleted)]
    if selection.skipped:
        lines += ["", "Affected policies without an `it/it-suite.yaml`, so nothing to run: "
                  + ", ".join(f"`{n}`" for n in selection.skipped)]
    return "\n".join(lines) + "\n"


def write_summary(selection):
    target = os.environ.get("GITHUB_STEP_SUMMARY")
    if target:
        with open(target, "a", encoding="utf-8") as handle:
            handle.write(render_summary(selection) + "\n")


def write_outputs(selected):
    lines = [
        f"policies={','.join(selected)}",
        f"has_tests={'true' if selected else 'false'}",
    ]
    target = os.environ.get("GITHUB_OUTPUT")
    if target:
        with open(target, "a", encoding="utf-8") as handle:
            handle.write("\n".join(lines) + "\n")
    return lines


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--base", help="base commit or ref the pull request is compared with")
    parser.add_argument("--policies", default="", help="comma-separated policies, or 'all'; overrides the diff")
    parser.add_argument("--repo-root", type=Path, default=REPO_ROOT)
    args = parser.parse_args(argv)

    requested = [p.strip() for p in args.policies.split(",") if p.strip()]
    if not requested and not args.base:
        parser.error("--base is required unless --policies is given")

    selection = plan(args.repo_root, args.base, requested)
    print(f"Selection: {selection.reason}")
    if selection.deleted:
        print(f"Deleted policies: {', '.join(selection.deleted)}")
    for name, through in sorted(selection.via.items()):
        print(f"  {name} runs because it depends on {through}")
    print(f"Policies with integration tests to run: {', '.join(selection.selected) or '(none)'}")
    if selection.skipped:
        print(f"Policies selected but without {DESCRIPTOR}: {', '.join(selection.skipped)}")
    write_summary(selection)
    for line in write_outputs(selection.selected):
        print(line)
    return 0


if __name__ == "__main__":
    sys.exit(main())
