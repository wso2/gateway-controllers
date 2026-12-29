#!/usr/bin/env python3
"""Print GitHub annotations for the scenarios and blocks that failed in one gateway version's integration run.

Input is the log `make it` writes: the `go test -v` output of every block, each line starting with the
block's name in brackets. A block is one `go test`; it runs its runners one after the other, and a runner
runs the scenarios of its feature files. For every failed scenario the log has two records: godog's
"Failed steps" section, which holds the scenario, its feature file, the step that failed and the error, and
the `--- FAIL:` tree of go test, which says which runner the scenario ran in. This script joins them and
prints one `::error` workflow command per failed scenario, titled with the block, runner and scenario and
carrying the failed step and the error (a scenario that fails in every database variant of its block is one
annotation naming the blocks), so that the run page lists the failures in its Annotations section.
A block or runner that failed without a failed scenario (it did not compile, boot or finish) gets one
annotation of its own, with the lines of its output that say why.

GitHub shows at most 10 error annotations a step. When there are more failures, the first 9 are printed and
the last annotation names the rest. A log that is missing, unreadable or cannot be parsed prints nothing
(the reason goes to stderr) and exits zero, so a reporting problem never fails the job. Only a bad
command line exits non-zero.

Usage: python3 scripts/it/annotate-failures.py --log policy-it-1.2.0.log
"""

import argparse
import re
import sys
from pathlib import Path

# GitHub keeps 10 error annotations of a step and drops the rest.
MAX_ANNOTATIONS = 10
MAX_STEP_CHARS = 200
MAX_ERROR_CHARS = 700
MAX_TITLE_CHARS = 180
ROOT_TEST = "TestIntegrationSuite"

ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
LINE = re.compile(r"^\[(?P<job>[^\]]+)\] ?(?P<text>.*)$")
FAIL = re.compile(r"^(?P<indent> *)--- FAIL: (?P<name>\S+) \(")
FAILED_STEPS = "--- Failed steps:"
SUMMARY = re.compile(r"^\d+ scenarios? \(")
SCENARIO = re.compile(r"^ {2}Scenario(?: Outline)?: (?P<name>.*?)\s+# (?P<path>\S+\.feature):(?P<line>\d+)\s*$")
STEP = re.compile(r"^ {4}(?P<step>\S.*?)\s+# \S+\.feature:\d+\s*$")
ERROR = re.compile(r"^ {6}Error: (?P<error>.*)$")
FEATURE = re.compile(r"(?:^|/)(?P<repo>policies/.+\.feature)$")
RESULT = re.compile(r"^=== (?P<result>failed: .*?) in \d+s ===$")
RESTART = "starting it again"
CAUSE = re.compile(r"(?i)(panic:|fatal error|cannot build the suite|failed to boot|timed out|test timed out|cannot list the blocks)")
BUILD_SUFFIX = " build"
DISCOVERY = "cannot list the blocks"
# run-suites prints it when the suite does not compile, and ends the block without a result line.
BUILD_FAILED = "cannot build the suite"


def split_jobs(text):
    """Return the log as {job: [line, ...]}, in the order the jobs first appear.

    A line outside every block's prefix (the summary the run prints itself) belongs to none.
    """
    jobs = {}
    for raw in text.splitlines():
        match = LINE.match(ANSI.sub("", raw))
        if match:
            jobs.setdefault(match["job"], []).append(match["text"].rstrip())
    return jobs


def scenario_key(name):
    """Return a scenario's name as go test spells it in a subtest name: spaces as underscores."""
    return re.sub(r"\s+", "_", name.strip())


def failed_steps(lines):
    """Return the scenarios godog lists under "Failed steps", as dicts of name, step, error, path and line.

    The same scenario can fail in more than one runner, so every occurrence is listed.
    """
    found, current, listing = [], None, False
    for text in lines:
        if text == FAILED_STEPS:
            listing, current = True, None
        elif listing and SUMMARY.match(text):
            listing, current = False, None
        elif listing:
            if match := SCENARIO.match(text):
                current = {"name": match["name"], "path": match["path"], "line": int(match["line"]),
                           "step": "", "error": ""}
                found.append(current)
            elif current is not None and (match := STEP.match(text)) and not current["step"]:
                current["step"] = match["step"]
            elif current is not None and (match := ERROR.match(text)) and not current["error"]:
                current["error"] = match["error"]
    return found


def failures(lines):
    """Return the leaves of the `--- FAIL:` tree of go test: the scenarios, runners or blocks that failed.

    The tree is TestIntegrationSuite, then the block, the runner and the scenario, one level of
    indentation (four spaces) each. A failed test whose children all passed, or that has none, is a leaf;
    its parents fail with it and are not reported on their own. Each leaf is a dict of its level
    ("scenario", "runner" or "block"), block, runner and scenario.
    """
    entries = [(len(m["indent"]) // 4, m["name"]) for text in lines if (m := FAIL.match(text))]
    leaves = []
    for position, (depth, name) in enumerate(entries):
        if position + 1 < len(entries) and entries[position + 1][0] > depth:
            continue
        # The ancestors of the leaf are the nearest failed entries above it, one per level.
        chain = {}
        for above_depth, above_name in entries[:position + 1]:
            chain = {d: n for d, n in chain.items() if d < above_depth}
            chain[above_depth] = above_name
        block = relative(chain.get(1), ROOT_TEST)
        runner = relative(chain.get(2), chain.get(1))
        scenario = relative(chain.get(3), chain.get(2))
        level = {0: "block", 1: "block", 2: "runner"}.get(depth, "scenario")
        leaves.append({"level": level, "block": block, "runner": runner, "scenario": scenario})
    return leaves


def relative(name, parent):
    """Return name without the leading parent test name and its slash, or "" when name is missing."""
    if not name:
        return ""
    if parent and name.startswith(parent + "/"):
        return name[len(parent) + 1:]
    return name


def causes(lines):
    """Return up to three distinct lines of a block's output that say why it failed to run."""
    out = []
    for text in lines:
        if CAUSE.search(text) and text.strip() not in out:
            out.append(text.strip())
    return out[:3]


def build_output(jobs, policy):
    """Return the first lines of the compilation output of a policy's suite, which is logged as `<policy> build`."""
    return [t.strip() for t in jobs.get(policy + BUILD_SUFFIX, []) if t.strip()][:5]


def policy_of(job, jobs):
    """Return the policy whose compilation output is logged for the block `job`, or "".

    A block's job name is its own name when that begins with its policy's (or the policy's with `/` as `-`),
    else the policy and the block, as `displayName` in run-suites spells it. The longest matching policy
    wins, so `backend-jwt/v2/sqlite` belongs to `backend-jwt/v2`, not to `backend-jwt`.
    """
    best = ""
    for name in jobs:
        if not name.endswith(BUILD_SUFFIX):
            continue
        policy = name[:-len(BUILD_SUFFIX)]
        flat = policy.replace("/", "-")
        if (job == policy or job == flat or job.startswith((policy + "/", policy + "-", flat + "-"))) \
                and len(policy) > len(best):
            best = policy
    return best


def clip(text, limit):
    text = " ".join(str(text).split())
    return text if len(text) <= limit else text[:limit - 1].rstrip() + "…"


def match_detail(details, scenario):
    """Take from details the entry of the scenario that go test names `scenario`, or None.

    godog and go test both name a scenario by its pickle name, which for an outline row already has the
    example substituted, so only the `#01` that go test adds to a repeated subtest name is ignored. A
    scenario without a record is left without one rather than given the record of a similarly named one.
    """
    wanted = re.sub(r"#\d+$", "", scenario)
    for position, detail in enumerate(details):
        if scenario_key(detail["name"]) == wanted:
            return details.pop(position)
    return None


def annotations(text, gateway_version=""):
    """Return the annotations of every failure in the log, as dicts of title, message, file and line."""
    jobs = split_jobs(text)
    where = f" on gateway {gateway_version}" if gateway_version else ""
    found, scenarios = [], {}
    for job, lines in jobs.items():
        if job.endswith(BUILD_SUFFIX):
            continue
        # A block the container runtime failed to start is started again; only its last start counts.
        for position in range(len(lines) - 1, -1, -1):
            if RESTART in lines[position]:
                lines = lines[position + 1:]
                break
        details = failed_steps(lines)
        leaves = failures(lines)
        result = next((m["result"] for t in lines if (m := RESULT.match(t))), "")
        for leaf in leaves:
            if leaf["level"] == "scenario":
                detail = match_detail(details, leaf["scenario"]) or {}
                name = detail.get("name") or leaf["scenario"].replace("_", " ")
                # The same scenario fails in every database variant of a block; those are one failure. Rows of
                # an outline whose name has no placeholder share name, file and line; go test numbers them
                # (`#01`), the same in every database, so the number tells them apart.
                row = re.search(r"#(\d+)$", leaf["scenario"])
                key = (leaf["runner"], name, detail.get("path", ""), detail.get("line", 0), int(row[1]) if row else 0)
                if key not in scenarios:
                    scenarios[key] = {"runner": leaf["runner"], "name": name, "detail": detail, "jobs": []}
                    found.append(scenarios[key])
                scenarios[key]["jobs"].append(job)
            else:
                found.append(runner_annotation(job, leaf, lines, jobs, result, where))
        if not leaves and (result or any(DISCOVERY in t or BUILD_FAILED in t for t in lines)):
            found.append(runner_annotation(job, {"level": "block", "block": job, "runner": ""}, lines, jobs, result, where))
    return [scenario_annotation(f, where) if "jobs" in f else f for f in found]


def common_block(jobs):
    """Return the block name the failing blocks share, for the title.

    One block is its own name. Several blocks of one suite differ in their last part only (the database),
    so that part is left out; blocks that share no such prefix are named by the first.
    """
    if len(jobs) > 1:
        prefixes = {j.rsplit("/", 1)[0] for j in jobs if "/" in j}
        if len(prefixes) == 1 and all("/" in j for j in jobs):
            return prefixes.pop()
    return jobs[0]


def scenario_annotation(record, where):
    """Return the annotation of one failed scenario, with every block it failed in.

    The step and error are those of the first block that failed; they differ between blocks only in
    values such as ports and generated names.
    """
    jobs, detail = record["jobs"], record["detail"]
    parts = []
    if detail.get("step"):
        parts.append("Failed step: " + clip(detail["step"], MAX_STEP_CHARS))
    parts.append(clip(detail.get("error") or "The scenario failed; the log of the block has the steps.", MAX_ERROR_CHARS))
    if len(jobs) == 1:
        parts.append(f"Block {jobs[0]}, runner {record['runner']}{where}.")
    else:
        parts.append(f"Failed in {len(jobs)} blocks, runner {record['runner']}{where}: {', '.join(jobs)}.")
    title = f"{common_block(jobs)} / {record['runner']}: {record['name']}"
    annotation = {"title": clip(title, MAX_TITLE_CHARS), "message": "\n".join(parts)}
    match = FEATURE.search(detail.get("path", ""))
    if match:
        annotation.update(file=match["repo"], line=detail["line"])
    return annotation


def runner_annotation(job, leaf, lines, jobs, result, where):
    """Return the annotation of a runner or block that failed without a failed scenario."""
    what = f"runner {leaf['runner']}" if leaf["level"] == "runner" else "block"
    parts = [f"The {what} failed without a failed scenario" + (f" ({result})." if result else ".")]
    parts += causes(lines)
    if any(BUILD_FAILED in t for t in lines):
        parts += build_output(jobs, policy_of(job, jobs))
    parts.append(f"Block {job}{where}.")
    title = f"{job}: {what} failed" if leaf["level"] == "runner" else f"{job}: block failed"
    return {"title": clip(title, MAX_TITLE_CHARS), "message": "\n".join(clip(p, MAX_ERROR_CHARS) for p in parts)}


def escape_data(value):
    return value.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def escape_property(value):
    return escape_data(str(value)).replace(":", "%3A").replace(",", "%2C")


def command(annotation):
    """Return the workflow command that makes the annotation an error of the step."""
    props = []
    if "file" in annotation:
        props.append(f"file={escape_property(annotation['file'])},line={annotation['line']}")
    props.append(f"title={escape_property(annotation['title'])}")
    return f"::error {','.join(props)}::{escape_data(annotation['message'])}"


def commands(found):
    """Return the workflow commands for the annotations, within what a step can show.

    Over the limit, the last slot of the step names the failures that did not fit.
    """
    if len(found) <= MAX_ANNOTATIONS:
        return [command(a) for a in found]
    shown, rest = found[:MAX_ANNOTATIONS - 1], found[MAX_ANNOTATIONS - 1:]
    names = "\n".join("- " + clip(a["title"], 120) for a in rest[:25])
    more = f"\n… and {len(rest) - 25} more" if len(rest) > 25 else ""
    last = {"title": f"{len(rest)} more integration failures",
            "message": f"GitHub shows {MAX_ANNOTATIONS} annotations a step. The failures not shown:\n{names}{more}"}
    return [command(a) for a in shown] + [command(last)]


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--log", required=True, type=Path, help="the log of `make it`, with every block's output")
    parser.add_argument("--gateway-version", default="", help="named in the annotations")
    args = parser.parse_args(argv)
    try:
        text = args.log.read_text(encoding="utf-8", errors="replace")
        lines = commands(annotations(text, args.gateway_version))
    except Exception as error:
        print(f"annotate-failures: no annotations: {type(error).__name__}: {error}", file=sys.stderr)
        return 0
    print("\n".join(lines))
    return 0


if __name__ == "__main__":
    sys.exit(main())
