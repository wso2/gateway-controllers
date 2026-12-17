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
"""Write the test coverage comment of a pull request, reporting unit and integration test coverage
separately.

The comment contains, in order:
  - an overall result;
  - a summary of the changed statements covered and of the coverage of all policies;
  - one row for each affected policy, that is, each policy whose files the pull request changes
    (source code, tests or any other file under policies/<name>) or whose unit tests fail;
  - the changed lines that no test covers, and the coverage of every policy, both collapsed.
A change from main is shown only where a value differs from main. Policies that the pull request
does not change are not listed for a change in coverage alone, because integration test coverage
varies slightly between runs of the same code. Each policy must reach 80% coverage with unit tests
and with integration tests.

The inputs are Go coverage profiles whose file paths are module paths under
github.com/wso2/gateway-controllers/policies/ (written by unit-coverage.py and
it-coverage-report.sh), the unit test results (unit-results.json) and the diff of the pull request
(`git diff -U0`). Any input may be absent; the comment then states which report is missing.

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
# The smallest change from main, in percentage points, that is shown beside a value.
VISIBLE_CHANGE = 0.1
# The maximum number of affected policies listed; further policies that meet the minimum are counted.
MAX_ROWS = 15
# The maximum number of failing tests named for a policy; further failures are counted.
MAX_TESTS = 3
# The maximum number of files listed under the changed lines that no test covers.
MAX_FILES = 30

BLOCK = re.compile(r"^(?P<file>.+):(?P<start>\d+)\.\d+,(?P<end>\d+)\.\d+ (?P<stmts>\d+) (?P<count>\d+)$")
DIFF_HEADER = re.compile(r"^diff --git a/(\S+) b/(\S+)$")
HUNK = re.compile(r"^@@ -\d+(?:,\d+)? \+(?P<start>\d+)(?:,(?P<count>\d+))? @@")

KINDS = ("unit", "integration")


class Profile:
    """A Go coverage profile: the statement totals of each policy and the code blocks of each file."""

    def __init__(self, lines):
        lines = list(lines)
        self.totals = summarize.parse(lines)
        merged = {}
        for line in lines:
            match = BLOCK.match(line.strip())
            if not match:
                continue
            # A block without statements (an empty function) holds no executable code.
            if int(match.group("stmts")) == 0:
                continue
            key = line.strip().rsplit(" ", 1)[0]
            count = int(match.group("count"))
            previous = merged.get(key)
            merged[key] = (match.group("file"), int(match.group("start")), int(match.group("end")),
                           int(match.group("stmts")), max(count, previous[4]) if previous else count)
        self.blocks = {}
        for file, start, end, stmts, count in merged.values():
            self.blocks.setdefault(file, []).append((start, end, stmts, count))

    def percent(self, policy):
        if policy not in self.totals:
            return None
        return summarize.percent(*self.totals[policy])

    def overall(self):
        covered = sum(c for c, _ in self.totals.values())
        total = sum(t for _, t in self.totals.values())
        return summarize.percent(covered, total) if total else None

    def line(self, path, number):
        """Whether a test covers the line, or None when the line contains no statement."""
        blocks = [b for b in self.blocks.get(MODULE + path, []) if b[0] <= number <= b[1]]
        if not blocks:
            return None
        return any(count > 0 for *_, count in blocks)

    def statements(self, path, numbers):
        """Return (covered, total) for the statements of the blocks that contain any of the lines."""
        covered = total = 0
        for start, end, stmts, count in self.blocks.get(MODULE + path, []):
            if any(start <= number <= end for number in numbers):
                total += stmts
                covered += stmts if count > 0 else 0
        return covered, total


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
    """Return the policies that have a file under policies/<name> added, changed or removed by the diff."""
    paths = []
    for line in diff.splitlines():
        header = DIFF_HEADER.match(line)
        if header:
            paths.extend(header.groups())
        elif line.startswith(("rename from ", "rename to ")):
            paths.append(line.split(" ", 2)[2].strip())
        elif line.startswith(("+++ ", "--- ")):
            target = line[4:].strip()
            if target.startswith(("a/", "b/")):
                paths.append(target[2:])
    return {policy for policy in map(summarize.policy_of, paths) if policy}


def changed_lines(diff):
    """Return {repository path: [line, ...]} for the policy Go source lines that the diff adds or changes."""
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
    """Format line numbers as ranges, for example [88, 89, 90, 91, 140] as '88–91, 140'."""
    out, start, previous = [], None, None
    for number in numbers + [None]:
        if start is not None and number == previous + 1:
            previous = number
            continue
        if start is not None:
            out.append(str(start) if start == previous else f"{start}–{previous}")
        start = previous = number
    return ", ".join(out)


def sentence(kinds):
    """Join test kinds into the subject of a sentence, for example 'Unit and integration'."""
    text = " and ".join(kinds)
    return text[0].upper() + text[1:]


def change(value, base_value, base_known):
    """Return the change from main shown beside a value, or an empty string when there is none."""
    if value is None or not base_known:
        return ""
    if base_value is None:
        return " (new)"
    delta = value - base_value
    if abs(delta) < VISIBLE_CHANGE:
        return ""
    colour = "green" if delta > 0 else "red"
    return f" $\\color{{{colour}}}{{\\textsf{{{delta:+.1f}}}}}$"


def cell(profile, base, policy, missing):
    if profile is None:
        return missing
    value = profile.percent(policy)
    if value is None:
        return "Not measured"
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

    # --- Changes in the pull request ------------------------------------------------------------

    def changed_policies(self):
        policies = {}
        for path in self.changes:
            policy = summarize.policy_of(path)
            if policy:
                policies.setdefault(policy, []).append(path)
        return policies

    def change_stats(self, paths):
        """Return the changed statements covered by each kind of test, as {kind: (covered, total)},
        and the changed lines that no test covers, as [(path, [line, ...])]. A changed statement is
        one in a code block that the pull request changes."""
        stats = {kind: [0, 0] for kind in KINDS}
        missed = []
        for path in sorted(paths):
            for kind, profile in self.profiles.items():
                if profile is not None:
                    covered, total = profile.statements(path, self.changes[path])
                    stats[kind][0] += covered
                    stats[kind][1] += total
            unrun = []
            for number in self.changes[path]:
                states = [p.line(path, number) for p in self.profiles.values() if p is not None]
                if any(state is not None for state in states) and not any(states):
                    unrun.append(number)
            if unrun:
                missed.append((path, unrun))
        return {kind: tuple(value) for kind, value in stats.items()}, missed

    def changed_total(self, stats):
        return max(total for _, total in stats.values())

    # --- Policy status ---------------------------------------------------------------------------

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
        """Return the status of a policy as (rank, text). The rank orders the table: 0 when unit tests
        fail, 1 when coverage is below the minimum or not reported, 2 when the policy meets the
        minimum, and 3 when neither kind of test coverage is measured for the policy (a Python
        policy, for example)."""
        if self.unit_failed(policy):
            result = self.results[policy]
            failed = [safe_test(t) for t in result.get("failed", [])]
            if failed:
                shown = ", ".join(f"`{t}`" for t in failed[:MAX_TESTS])
                more = f" and {len(failed) - MAX_TESTS} more" if len(failed) > MAX_TESTS else ""
                text = f"Failing unit tests: {shown}{more}"
            else:
                text = "Unit tests could not be built"
            base = self.base_results.get(policy)
            if base and not base.get("passed", True):
                text += " (also failing on `main`)"
            return 0, "❌ " + text
        below, unreported, unmeasured = [], [], []
        for kind in KINDS:
            profile = self.profiles[kind]
            if profile is None:
                unreported.append(kind)
                continue
            value = profile.percent(policy)
            if value is None:
                unmeasured.append(kind)
            elif value < MINIMUM:
                below.append(kind)
        problems = []
        if below:
            problems.append(f"{sentence(below)} test coverage is below {MINIMUM:.0f}%")
        if unreported:
            problems.append(f"{sentence(unreported)} test coverage was not reported")
        notes = [f"ℹ️ {sentence(unmeasured)} test coverage is not measured"] if unmeasured else []
        if problems:
            return 1, "<br>".join(["⚠️ " + problem for problem in problems] + notes)
        if len(unmeasured) == len(KINDS):
            return 3, notes[0]
        return 2, "<br>".join(["✅"] + notes)

    # --- Rendering -------------------------------------------------------------------------------

    def render(self):
        changed = self.changed_policies()
        affected = set(changed) | self.touched | {p for p in self.all_policies() if self.unit_failed(p)}
        rows = []
        for policy in affected:
            rank, text = self.status(policy)
            kind = 0 if policy in changed else (1 if policy in self.touched else 2)
            rows.append((rank, kind, policy, text))
        rows.sort()

        out = [MARKER, "### Policy test coverage", "", self.verdict(rows), ""]
        if self.integration_incomplete:
            out.extend(["> [!WARNING]",
                        "> Some integration tests failed or did not complete. The integration test coverage "
                        "below is incomplete and may be lower than the actual value.", ""])
        out.extend(self.summary(changed, rows))
        if rows:
            out.extend(self.table(rows, changed))
        out.extend(self.missed(changed))
        out.extend(self.every_policy())
        out.append(self.footer())
        return "\n".join(out) + "\n"

    def verdict(self, rows):
        unmeasured = sum(1 for rank, *_ in rows if rank == 3)
        rows = [row for row in rows if row[0] != 3]
        failing = [policy for rank, _, policy, _ in rows if rank == 0]
        if failing:
            shown = ", ".join(f"`{summarize.safe(p)}`" for p in failing[:MAX_TESTS])
            more = f" and {len(failing) - MAX_TESTS} more" if len(failing) > MAX_TESTS else ""
            return f"❌ **Unit tests are failing in {shown}{more}.**"
        below = sum(1 for rank, *_ in rows if rank == 1)
        if below:
            if len(rows) == 1:
                return f"⚠️ **The affected policy does not meet the {MINIMUM:.0f}% minimum.**"
            verb = "does" if below == 1 else "do"
            return (f"⚠️ **{below} of {len(rows)} affected policies {verb} not meet the "
                    f"{MINIMUM:.0f}% minimum.**")
        if len(rows) == 1:
            return f"✅ **The affected policy meets the {MINIMUM:.0f}% minimum.**"
        if rows:
            return f"✅ **All {len(rows)} affected policies meet the {MINIMUM:.0f}% minimum.**"
        if unmeasured == 1:
            return "ℹ️ **The test coverage of the affected policy is not measured.**"
        if unmeasured:
            return "ℹ️ **The test coverage of the affected policies is not measured.**"
        return "ℹ️ **This pull request does not affect any policy.**"

    def summary(self, changed, rows):
        out = []
        stats, _ = self.change_stats(self.changes)
        if not changed and rows:
            out.extend(["This pull request does not change any policy code.", ""])
        elif changed and not self.changed_total(stats):
            out.extend(["The changed policy code contains no statements.", ""])
        out.extend(["#### Summary", "", "| | Unit tests | Integration tests |", "|---|---:|---:|"])
        if self.changed_total(stats):
            cells = []
            for kind in KINDS:
                covered, total = stats[kind]
                if self.profiles[kind] is None or not total:
                    cells.append("Not reported" if self.profiles[kind] is None else "Not measured")
                    continue
                cells.append(f"{covered} of {total} ({summarize.percent(covered, total):.0f}%)")
            out.append(f"| Changed statements covered | {cells[0]} | {cells[1]} |")
        cells = []
        for kind in KINDS:
            profile, base = self.profiles[kind], self.bases[kind]
            if profile is None or profile.overall() is None:
                cells.append("Not reported")
                continue
            value = profile.overall()
            cells.append(f"{value:.1f}%" + change(value, base.overall() if base else None, base is not None))
        out.extend([f"| Coverage of all policies | {cells[0]} | {cells[1]} |", ""])
        return out

    def changed_cell(self, policy, changed):
        if policy not in changed:
            return "No code changes" if policy in self.touched else "Not changed"
        stats, _ = self.change_stats(changed[policy])
        if not self.changed_total(stats):
            return "No statements"
        lines = []
        for kind in KINDS:
            covered, total = stats[kind]
            if self.profiles[kind] is None:
                value = "not reported"
            elif not total:
                value = "not measured"
            else:
                value = f"{covered} of {total}"
            lines.append(f"{kind.capitalize()} tests: {value}")
        return "<br>".join(lines)

    def coverage_cells(self, policy):
        unit = "—"
        if not self.unit_failed(policy):
            unit = cell(self.profiles["unit"], self.bases["unit"], policy, "Not reported")
        integration = cell(self.profiles["integration"], self.bases["integration"], policy, "Not reported")
        return unit, integration

    def table(self, rows, changed):
        shown = rows
        hidden = 0
        if len(rows) > MAX_ROWS:
            shown = [r for r in rows if r[0] < 2]
            shown += [r for r in rows if r[0] == 2][: max(0, MAX_ROWS - len(shown))]
            hidden = len(rows) - len(shown)
        out = [
            "#### Affected policies",
            "",
            "| Policy | Unit tests | Integration tests | Changed statements covered | Status |",
            "|---|---:|---:|---|---|",
        ]
        for _, _, policy, text in shown:
            unit, integration = self.coverage_cells(policy)
            out.append(f"| {summarize.safe(policy)} | {unit} | {integration} | "
                       f"{self.changed_cell(policy, changed)} | {text} |")
        if hidden:
            noun = "policy meets" if hidden == 1 else "policies meet"
            out.extend(["", f"{hidden} more affected {noun} the {MINIMUM:.0f}% minimum."])
        out.append("")
        return out

    def missed(self, changed):
        if not changed:
            return []
        _, missed = self.change_stats(self.changes)
        if not missed:
            return []
        total = sum(len(lines) for _, lines in missed)
        out = ["<details>", f"<summary>Changed lines not covered by any test ({total})</summary>", ""]
        for path, lines in missed[:MAX_FILES]:
            out.append(f"- `{safe_path(path)}`: {'line' if len(lines) == 1 else 'lines'} {ranges(lines)}")
        if len(missed) > MAX_FILES:
            out.append(f"- {len(missed) - MAX_FILES} more files")
        out.extend(["", "</details>", ""])
        return out

    def every_policy(self):
        policies = self.all_policies()
        if not policies:
            return []
        out = ["<details>", f"<summary>Coverage of all policies ({len(policies)})</summary>", "",
               "| Policy | Unit tests | Integration tests |", "|---|---:|---:|"]
        for policy in policies:
            unit, integration = self.coverage_cells(policy)
            out.append(f"| {summarize.safe(policy)} | {unit} | {integration} |")
        out.extend(["", "</details>", ""])
        return out

    def footer(self):
        changes = ("Changes from `main` are in percentage points: green for an increase, red for a "
                   "decrease.")
        if self.base_sha:
            compared = f"Compared with `main` at `{self.base_sha}`. {changes}"
        elif any(self.bases.values()):
            compared = f"Compared with `main`. {changes}"
        else:
            compared = "The coverage of `main` was not found, so changes are not shown."
        return (f"<sub>{compared} **Unit tests**: the policy's unit tests, `go test` for a Go policy "
                "and `unittest` for a Python policy. "
                "**Integration tests**: the policy's own integration suite, run against a gateway. "
                "All figures are statement coverage, the share of statements that the tests run, as "
                "`go test -cover` reports it for Go and coverage.py for Python. "
                f"Each policy must reach {MINIMUM:.0f}% with both.</sub>")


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
