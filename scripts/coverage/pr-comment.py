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
"""Write the coverage comment of a pull request: unit and integration coverage, side by side.

The comment leads with a verdict, then the coverage of the lines the pull request changed, then one
row for every policy the pull request affects: a policy whose files it changes (code, tests or
anything else under policies/<name>), or whose unit tests fail. Each cell holds the coverage of the
pull request, with the change from main beside it only when there is one. Other policies are left to
the folded table of every policy: integration coverage varies a little between runs of the same
code, so a policy is never listed for a move alone. Every policy must reach the 80% minimum in both.

Inputs are Go coverage profiles whose file paths are module paths under
github.com/wso2/gateway-controllers/policies/ (unit-coverage.py and it-coverage-report.sh write
them), the results of the unit tests (unit-results.json), and the diff of the pull request
(`git diff -U0`). Any input may be missing: the comment then says what was not reported.

Usage:
  pr-comment.py --unit coverage/unit.txt --unit-results coverage/unit-results.json \\
      --integration coverage/coverage.txt --diff pr.diff \\
      [--base-unit main/unit.txt --base-unit-results main/unit-results.json \\
       --base-integration main/coverage.txt --base-sha <sha>] > comment.md
"""

import argparse
import importlib.util
import json
import pathlib
import re
import sys

_spec = importlib.util.spec_from_file_location(
    "summarize_coverage", pathlib.Path(__file__).with_name("summarize-coverage.py")
)
summarize = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(summarize)

MARKER = "<!-- policy-code-coverage -->"
MODULE = "github.com/wso2/gateway-controllers/"
MINIMUM = summarize.MINIMUM
# The smallest change in percentage points shown beside a value; anything smaller reads as unchanged.
VISIBLE_CHANGE = 0.1
# Rows shown before the policies that meet the minimum are folded into one line.
MAX_ROWS = 15
# Test names listed for a policy before the rest are counted.
MAX_TESTS = 3
# Files listed under the lines no test runs.
MAX_FILES = 30

BLOCK = re.compile(r"^(?P<file>.+):(?P<start>\d+)\.\d+,(?P<end>\d+)\.\d+ (?P<stmts>\d+) (?P<count>\d+)$")
HUNK = re.compile(r"^@@ -\d+(?:,\d+)? \+(?P<start>\d+)(?:,(?P<count>\d+))? @@")

KINDS = ("unit", "integration")


class Profile:
    """A Go coverage profile: per-policy totals and the blocks of every file."""

    def __init__(self, lines):
        lines = list(lines)
        self.totals = summarize.parse(lines)
        merged = {}
        for line in lines:
            match = BLOCK.match(line.strip())
            if not match:
                continue
            key = line.strip().rsplit(" ", 1)[0]
            count = int(match.group("count"))
            previous = merged.get(key)
            merged[key] = (match.group("file"), int(match.group("start")), int(match.group("end")),
                           max(count, previous[3]) if previous else count)
        self.blocks = {}
        for file, start, end, count in merged.values():
            self.blocks.setdefault(file, []).append((start, end, count))

    def percent(self, policy):
        if policy not in self.totals:
            return None
        return summarize.percent(*self.totals[policy])

    def overall(self):
        covered = sum(c for c, _ in self.totals.values())
        total = sum(t for _, t in self.totals.values())
        return summarize.percent(covered, total) if total else None

    def line(self, path, number):
        """None when no block holds the line, else whether a test ran it."""
        blocks = [b for b in self.blocks.get(MODULE + path, []) if b[0] <= number <= b[1]]
        if not blocks:
            return None
        return any(count > 0 for _, _, count in blocks)


def load_profile(path):
    if not path:
        return None
    file = pathlib.Path(path)
    if not file.is_file():
        return None
    return Profile(file.read_text(encoding="utf-8").splitlines())


def load_json(path):
    if not path or not pathlib.Path(path).is_file():
        return None
    with open(path, encoding="utf-8") as handle:
        data = json.load(handle)
    return data if isinstance(data, dict) else None


def touched_policies(diff):
    """The policies with a file under policies/<name> that the diff adds, changes or removes."""
    policies = set()
    for line in diff.splitlines():
        if line.startswith(("+++ ", "--- ")):
            target = line[4:].strip()
            if target.startswith(("a/", "b/")):
                policy = summarize.policy_of(target[2:])
                if policy:
                    policies.add(policy)
    return policies


def changed_lines(diff):
    """{repo path: [line, ...]} of the policy Go source lines a `git diff -U0` adds or changes."""
    changes, path = {}, None
    for line in diff.splitlines():
        if line.startswith("+++ "):
            target = line[4:].strip()
            path = target[2:] if target.startswith("b/") else None
            if path and not is_policy_source(path):
                path = None
            continue
        match = HUNK.match(line)
        if match and path:
            start = int(match.group("start"))
            count = 1 if match.group("count") is None else int(match.group("count"))
            changes.setdefault(path, []).extend(range(start, start + count))
    return {p: sorted(set(lines)) for p, lines in changes.items() if lines}


def is_policy_source(path):
    return (path.startswith("policies/") and path.endswith(".go") and not path.endswith("_test.go")
            and "/it/" not in path)


def safe_path(path):
    return re.sub(r"[^A-Za-z0-9._/-]", "?", path)


def safe_test(name):
    return re.sub(r"[^A-Za-z0-9_./-]", "?", name)[:100]


def safe_sha(sha):
    return sha[:12] if sha and re.fullmatch(r"[0-9a-f]{7,40}", sha) else ""


def ranges(numbers):
    """'88–91, 140' for [88, 89, 90, 91, 140]."""
    out, start, previous = [], None, None
    for number in numbers + [None]:
        if start is not None and number == previous + 1:
            previous = number
            continue
        if start is not None:
            out.append(str(start) if start == previous else f"{start}–{previous}")
        start = previous = number
    return ", ".join(out)


def change(value, base_value, base_known):
    """The change marker beside a value: nothing when unchanged or not comparable."""
    if value is None or not base_known:
        return ""
    if base_value is None:
        return " <sub>new</sub>"
    delta = value - base_value
    if abs(delta) < VISIBLE_CHANGE:
        return ""
    return f" <sub>{'▲' if delta > 0 else '▼'} {abs(delta):.1f}</sub>"


def cell(profile, base, policy, missing):
    if profile is None:
        return missing
    value = profile.percent(policy)
    if value is None:
        return "—"
    return f"{value:.1f}%" + change(value, base.percent(policy) if base else None, base is not None)


class Report:
    def __init__(self, unit, integration, results, diff, base_unit=None, base_integration=None,
                 base_results=None, base_sha="", integration_incomplete=False):
        self.profiles = {"unit": unit, "integration": integration}
        self.bases = {"unit": base_unit, "integration": base_integration}
        self.results = results or {}
        self.base_results = base_results or {}
        self.base_sha = safe_sha(base_sha)
        self.integration_incomplete = integration_incomplete and integration is not None
        self.changes = changed_lines(diff or "")
        self.touched = touched_policies(diff or "")

    # --- what the pull request changed ---------------------------------------------------------

    def changed_policies(self):
        policies = {}
        for path in self.changes:
            policy = summarize.policy_of(path)
            if policy:
                policies.setdefault(policy, []).append(path)
        return policies

    def line_stats(self, paths):
        """({kind: (run, testable)}, [(path, [line, ...])] no test runs) of the changed lines."""
        run = dict.fromkeys(KINDS, 0)
        testable, missed = 0, []
        for path in sorted(paths):
            unrun = []
            for number in self.changes[path]:
                states = {k: p.line(path, number) for k, p in self.profiles.items() if p is not None}
                if all(state is None for state in states.values()):
                    continue
                testable += 1
                for kind, state in states.items():
                    run[kind] += 1 if state else 0
                if not any(states.values()):
                    unrun.append(number)
            if unrun:
                missed.append((path, unrun))
        return {k: (run[k], testable) for k in KINDS}, missed

    # --- policies and their status -------------------------------------------------------------

    def unit_failed(self, policy):
        result = self.results.get(policy)
        return bool(result) and not result.get("passed", True)

    def all_policies(self):
        names = set(self.results)
        for profile in list(self.profiles.values()) + list(self.bases.values()):
            if profile is not None:
                names |= set(profile.totals)
        return sorted(names)

    def status(self, policy):
        """(rank, text): 0 failing, 1 needs attention, 2 meets the minimum."""
        if self.unit_failed(policy):
            result = self.results[policy]
            failed = [safe_test(t) for t in result.get("failed", [])]
            if failed:
                shown = ", ".join(f"`{t}`" for t in failed[:MAX_TESTS])
                more = f" and {len(failed) - MAX_TESTS} more" if len(failed) > MAX_TESTS else ""
                text = f"Unit tests fail: {shown}{more}"
            else:
                text = "Unit tests do not build"
            base = self.base_results.get(policy)
            if base and not base.get("passed", True):
                text += " (also on main)"
            return 0, "❌ " + text
        below, unreported = [], []
        for kind in KINDS:
            profile = self.profiles[kind]
            if profile is None:
                unreported.append(kind)
                continue
            value = profile.percent(policy)
            if value is None or value < MINIMUM:
                below.append(kind)
        problems = []
        if below:
            names = " and ".join(below)
            problems.append(f"{names[0].upper()}{names[1:]} below {MINIMUM:.0f}%")
        if unreported:
            names = " and ".join(unreported)
            problems.append(f"{names[0].upper()}{names[1:]} not reported")
        if problems:
            return 1, "⚠️ " + "; ".join(problems)
        return 2, "✅"

    # --- rendering -----------------------------------------------------------------------------

    def render(self):
        changed = self.changed_policies()
        affected = set(changed) | self.touched | {p for p in self.all_policies() if self.unit_failed(p)}
        rows = []
        for policy in affected:
            rank, text = self.status(policy)
            kind = 0 if policy in changed else (1 if policy in self.touched else 2)
            rows.append((rank, kind, policy, text))
        rows.sort()

        out = [MARKER, f"### Policy coverage · {self.verdict(rows)}", ""]
        if self.integration_incomplete:
            out.extend(["> [!WARNING]",
                        "> Some integration tests failed or did not finish, so the integration figures "
                        "are lower than they should be. Fix the run before reading them.", ""])
        out.extend(self.changed_summary(changed))
        if rows:
            out.extend(self.table(rows, changed))
        out.extend(self.overall())
        out.extend(self.missed(changed))
        out.extend(self.every_policy())
        out.append(self.footer())
        return "\n".join(out) + "\n"

    def verdict(self, rows):
        failing = [policy for rank, _, policy, _ in rows if rank == 0]
        if failing:
            shown = ", ".join(summarize.safe(p) for p in failing[:MAX_TESTS])
            more = f" and {len(failing) - MAX_TESTS} more" if len(failing) > MAX_TESTS else ""
            return f"❌ Unit tests fail in {shown}{more}"
        attention = sum(1 for rank, *_ in rows if rank == 1)
        if attention:
            verb = "needs" if attention == 1 else "need"
            noun = "policy" if len(rows) == 1 else "policies"
            return f"⚠️ {attention} of {len(rows)} {noun} {verb} attention"
        if rows:
            return "✅ All affected policies meet 80%"
        return "✅ No policy affected"

    def changed_summary(self, changed):
        if not changed:
            return ["**Changed code:** no policy code changed", ""]
        stats, _ = self.line_stats(self.changes)
        testable = stats["unit"][1]
        count = len(changed)
        noun = "policy" if count == 1 else "policies"
        if not testable:
            return [f"**Changed code:** {count} {noun}, no lines that hold code", ""]
        parts = [f"**Changed code:** {testable} lines across {count} {noun}"]
        for kind in KINDS:
            if self.profiles[kind] is None:
                parts.append(f"{kind} tests not reported")
                continue
            run = stats[kind][0]
            parts.append(f"{kind} tests run {run} ({summarize.percent(run, testable):.0f}%)")
        return [" · ".join(parts), ""]

    def changed_cell(self, policy, changed):
        if policy not in changed:
            return "*no code changed*" if policy in self.touched else "*not changed*"
        stats, _ = self.line_stats(changed[policy])
        testable = stats["unit"][1]
        if not testable:
            return "no lines that hold code"
        cells = []
        for kind in KINDS:
            cells.append("–" if self.profiles[kind] is None else f"{stats[kind][0]} / {testable}")
        return " · ".join(cells)

    def table(self, rows, changed):
        shown = rows
        hidden = 0
        if len(rows) > MAX_ROWS:
            shown = [r for r in rows if r[0] < 2]
            shown += [r for r in rows if r[0] == 2][: max(0, MAX_ROWS - len(shown))]
            hidden = len(rows) - len(shown)
        out = [
            "| Policy | Changed lines run<br><sub>unit · integration</sub> | Unit | Integration | Status |",
            "|---|---:|---:|---:|---|",
        ]
        for _, _, policy, text in shown:
            unit = "—" if self.unit_failed(policy) else cell(self.profiles["unit"], self.bases["unit"], policy, "not reported")
            integration = cell(self.profiles["integration"], self.bases["integration"], policy, "not reported")
            out.append(f"| {summarize.safe(policy)} | {self.changed_cell(policy, changed)} | {unit} | {integration} | {text} |")
        if hidden:
            out.extend(["", f"{hidden} more affected {'policy meets' if hidden == 1 else 'policies meet'} 80%."])
        out.append("")
        return out

    def overall(self):
        parts = []
        for kind in KINDS:
            profile, base = self.profiles[kind], self.bases[kind]
            if profile is None or profile.overall() is None:
                parts.append(f"{kind} not reported")
                continue
            value = profile.overall()
            parts.append(f"{kind} {value:.1f}%" + change(value, base.overall() if base else None, base is not None))
        return ["**All policies:** " + " · ".join(parts), ""]

    def missed(self, changed):
        if not changed:
            return []
        _, missed = self.line_stats(self.changes)
        if not missed:
            return []
        total = sum(len(lines) for _, lines in missed)
        out = ["<details>", f"<summary>Changed lines no test runs ({total})</summary>", ""]
        for path, lines in missed[:MAX_FILES]:
            out.append(f"- `{safe_path(path)}`: {'line' if len(lines) == 1 else 'lines'} {ranges(lines)}")
        if len(missed) > MAX_FILES:
            out.append(f"- and {len(missed) - MAX_FILES} more files")
        out.extend(["", "</details>", ""])
        return out

    def every_policy(self):
        policies = self.all_policies()
        if not policies:
            return []
        out = ["<details>", f"<summary>All {len(policies)} policies</summary>", "",
               "| Policy | Unit | Integration |", "|---|---:|---:|"]
        for policy in policies:
            unit = "—" if self.unit_failed(policy) else cell(self.profiles["unit"], self.bases["unit"], policy, "not reported")
            integration = cell(self.profiles["integration"], self.bases["integration"], policy, "not reported")
            out.append(f"| {summarize.safe(policy)} | {unit} | {integration} |")
        out.extend(["", "</details>", ""])
        return out

    def footer(self):
        if self.base_sha:
            compared = f"Compared with `main` at `{self.base_sha}`."
        elif any(self.bases.values()):
            compared = "Compared with `main`."
        else:
            compared = "No coverage of `main` was found, so changes are not shown."
        return (f"<sub>{compared} **Unit**: the policy's `go test` tests. **Integration**: the policy's "
                f"own integration suite on a real gateway. Each policy needs {MINIMUM:.0f}% in both. "
                "Only lines that hold code are counted.</sub>")


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    for name in ("unit", "unit-results", "integration", "diff", "base-unit", "base-unit-results",
                 "base-integration", "base-sha"):
        parser.add_argument(f"--{name}", default="")
    parser.add_argument("--integration-incomplete", action="store_true",
                        help="the integration run had failures, so its counters are partial")
    args = parser.parse_args(argv[1:])
    diff = ""
    if args.diff and pathlib.Path(args.diff).is_file():
        diff = pathlib.Path(args.diff).read_text(encoding="utf-8", errors="replace")
    report = Report(
        unit=load_profile(args.unit),
        integration=load_profile(args.integration),
        results=load_json(args.unit_results),
        diff=diff,
        base_unit=load_profile(args.base_unit),
        base_integration=load_profile(args.base_integration),
        base_results=load_json(args.base_unit_results),
        base_sha=args.base_sha,
        integration_incomplete=args.integration_incomplete,
    )
    sys.stdout.write(report.render())
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
