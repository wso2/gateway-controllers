#!/usr/bin/env python3
"""Print the time graph of one gateway version's integration run, as GitHub job summary markdown.

Input is the timeline JSON `run-suites -timeline` writes (schemaVersion 1). A run keeps `blockParallel`
lanes busy: each lane runs one block at a time and takes the next waiting block when it ends the
last. The graph is a Mermaid Gantt chart with one section per lane and one bar per block, placed at
the block's real start and as long as the block ran. The machine's CPU and RAM during the run are two
line charts over the same time. Tables give the time of every lane, every block and every suite. A
missing or unreadable timeline prints a note and exits zero, so a reporting problem never fails the job.

Usage: python3 scripts/it/render-timeline.py --input it-timeline-1.2.0.json >> "$GITHUB_STEP_SUMMARY"
"""

import argparse
import json
import math
import sys
from datetime import datetime, timedelta
from pathlib import Path

SCHEMA_VERSION = 1
MAX_DIAGRAM_CHARS = 40_000
MAX_CHART_POINTS = 60
# Mermaid's Gantt chart needs dates, so every offset from the start of the run is added to this one.
# Only the elapsed time is ever shown, never the date.
EPOCH = datetime(2024, 1, 1)
# The summary shows on a light or a dark page, and Mermaid gives a chart no background of its own, so every
# colour that falls on the page itself (the labels, the title, the axis and the grid) is a mid-tone grey that
# reads on both, and the lane bands are transparent. Light text or bands would vanish on a light page, dark
# ones on a dark page. Only the bars carry their own fill: a passed block has a white bar with a green border
# and dark text, a failed one (`crit`) a red bar.
PAGE_TEXT = "#768390"
GRID_LINE = "#8b949e"
GANTT_THEME = (
    "%%{init: {'theme': 'base', 'themeVariables': {"
    f"'textColor': '{PAGE_TEXT}', 'titleColor': '{PAGE_TEXT}', 'sectionTitleColor': '{PAGE_TEXT}', "
    f"'taskTextOutsideColor': '{PAGE_TEXT}', 'taskTextDarkColor': '{PAGE_TEXT}', 'gridColor': '#8b949e', "
    "'sectionBkgColor': 'transparent', 'sectionBkgColor2': 'transparent', 'altSectionBkgColor': 'transparent', "
    "'taskBkgColor': '#ffffff', 'taskBorderColor': '#d1d9e0', 'taskTextColor': '#1f2328', "
    "'doneTaskBkgColor': '#ffffff', 'doneTaskBorderColor': '#1a7f37', 'doneTaskTextColor': '#1f2328', "
    "'critBkgColor': '#ffebe9', 'critBorderColor': '#cf222e', 'critTaskTextColor': '#82071e'"
    f"}}, 'themeCSS': '.grid .tick {{ opacity: 1; }} .grid .tick line {{ stroke: {GRID_LINE}; }}'}}}}%%"
)


def duration(milliseconds):
    """Return milliseconds as "1h 2m 3s", leaving out the leading units that are zero."""
    seconds = max(0, int(milliseconds) // 1000)
    hours, seconds = divmod(seconds, 3600)
    minutes, seconds = divmod(seconds, 60)
    if hours:
        return f"{hours}h {minutes}m {seconds}s"
    if minutes:
        return f"{minutes}m {seconds}s"
    return f"{seconds}s"


def clock(milliseconds):
    """Return an offset from the start of the run as "m:ss", or "h:mm:ss" from the first hour on."""
    seconds = max(0, int(milliseconds) // 1000)
    hours, seconds = divmod(seconds, 3600)
    minutes, seconds = divmod(seconds, 60)
    return f"{hours}:{minutes:02d}:{seconds:02d}" if hours else f"{minutes}:{seconds:02d}"


def gigabytes(megabytes):
    """Return megabytes as gigabytes with one decimal."""
    return f"{megabytes / 1024:.1f} GB"


def load(samples, start, end):
    """Return the machine's load between two moments of the run, or None without a sample.

    The result holds the average and peak CPU and the average and peak memory in use of the samples
    taken in the window. A window shorter than the sampling interval may hold none, and then the
    sample nearest its middle stands in for it.
    """
    if not samples:
        return None
    inside = [s for s in samples if start <= s["atMs"] <= end]
    if not inside:
        middle = (start + end) / 2
        inside = [min(samples, key=lambda s: abs(s["atMs"] - middle))]
    return {
        "cpuAvg": sum(s["cpuPercent"] for s in inside) / len(inside),
        "cpuPeak": max(s["cpuPercent"] for s in inside),
        "memAvg": sum(s["memUsedMb"] for s in inside) / len(inside),
        "memPeak": max(s["memUsedMb"] for s in inside),
        "memTotal": max(s["memTotalMb"] for s in inside),
    }


def block_name(block):
    """Return the block's name, with its policy in front when the name does not begin with it."""
    name, policy = block["block"], block["policy"]
    if name == policy or name.startswith((policy + "/", policy + "-")):
        return name
    return f"{policy}: {name}"


def end_of(block):
    return block["startMs"] + block["durationMs"]


def lanes(report):
    """Return the lanes as (number, blocks) pairs, with each lane's blocks in the order it ran them.

    The timeline records the lane of every block. For a timeline that does not, blocks are placed on
    the first lane that is free when they start.
    """
    blocks = sorted(report["blocks"], key=lambda b: (b["startMs"], b["block"]))
    if blocks and all(b.get("slot", 0) >= 1 for b in blocks):
        by_number = {}
        for block in blocks:
            by_number.setdefault(block["slot"], []).append(block)
        return sorted(by_number.items())
    placed = []
    for block in blocks:
        for lane in placed:
            if end_of(lane[-1]) <= block["startMs"]:
                lane.append(block)
                break
        else:
            placed.append([block])
    return [(number, lane) for number, lane in enumerate(placed, start=1)]


def lane_totals(blocks):
    """Return how long a lane was busy and when it finished its last block."""
    return sum(b["durationMs"] for b in blocks), max(end_of(b) for b in blocks)


def gantt_text(value):
    """Return a name made safe for a Gantt task title: `:` ends the title, `#` and `;` end the line."""
    return " ".join(str(value).replace(":", "-").replace("#", "").replace(";", ",").split())


def gantt_date(seconds):
    """Return an offset from the start of the run, in seconds, as a Gantt date-time."""
    return (EPOCH + timedelta(seconds=seconds)).strftime("%Y-%m-%d %H:%M:%S")


def axis_format(wall_ms):
    """Return the axis labels as hours and minutes from the first hour on, else minutes and seconds."""
    return "%H:%M" if wall_ms >= 3_600_000 else "%M:%S"


def run_ms(report):
    """Return how long the whole run lasted: its wall time, or the end of its last block if later."""
    return max(report["wallMs"], max((end_of(b) for b in report["blocks"]), default=0))


def gantt(group, report, title):
    """Return one fenced Gantt chart that holds the given lanes.

    The chart has one section per lane and one task per block, in the order the lane ran them. A
    block is drawn from its start to its end, rounded out to whole seconds, which is all the chart can
    show; one shorter than a second is drawn a second long, as the chart draws no bar of zero length.

    A chart sizes its time axis to its own tasks, so every chart opens with a `Run` section whose two
    milestones mark the start and the end of the whole run. Charts that hold different lanes then share
    one axis, and it matches the one of the machine charts, which run to the end of the run.
    """
    whole = run_ms(report)
    out = [GANTT_THEME, "gantt", f"    title {gantt_text(title)}",
           "    dateFormat YYYY-MM-DD HH:mm:ss", f"    axisFormat {axis_format(whole)}", "    todayMarker off",
           "    section Run",
           f"    Run start : milestone, m0, {gantt_date(0)}, 0s",
           f"    Run end ({duration(whole)}) : milestone, m1, {gantt_date(math.ceil(whole / 1000))}, 0s"]
    task = 0
    for number, lane in group:
        out.append(f"    section Lane {number}")
        for block in lane:
            start = block["startMs"] // 1000
            end = max(math.ceil(end_of(block) / 1000), start + 1)
            tag = "done" if block["passed"] else "crit"
            out.append(f'    {gantt_text(block_name(block))} ({duration(block["durationMs"])}) : '
                       f"{tag}, b{task}, {gantt_date(start)}, {gantt_date(end)}")
            task += 1
    return "```mermaid\n" + "\n".join(out) + "\n```\n\n"


def gantts(report):
    """Yield the lanes as one Gantt chart, or as several when they do not fit in one.

    A chart is bounded by the size the summary can render, so the lanes are split over as many charts
    as needed, each named for the lanes it holds.
    """
    version = report["gatewayVersion"]
    everything = lanes(report)

    def title(group, split):
        if not split:
            return f"Integration suites on gateway {version}"
        return f"Integration suites on gateway {version}, lanes {group[0][0]} to {group[-1][0]}"

    groups, group = [], []
    for lane in everything:
        candidate = group + [lane]
        if group and len(gantt(candidate, report, title(candidate, True))) > MAX_DIAGRAM_CHARS:
            groups.append(group)
            group = [lane]
        else:
            group = candidate
    if group:
        groups.append(group)
    for group in groups:
        yield gantt(group, report, title(group, len(groups) > 1))


def chart_points(samples, wall_ms):
    """Reduce the samples to at most MAX_CHART_POINTS evenly spaced windows of the run.

    Each window keeps the peak CPU and the peak memory of its samples, so a spike is not averaged away.
    A window without a sample takes the one before it, and a leading one takes the first window that has one.
    """
    count = min(MAX_CHART_POINTS, len(samples))
    width = max(wall_ms, 1) / count
    windows = [[] for _ in range(count)]
    for sample in samples:
        windows[min(int(sample["atMs"] // width), count - 1)].append(sample)
    peaks = [(max(s["cpuPercent"] for s in w), max(s["memUsedMb"] for s in w)) if w else None for w in windows]
    first = next(peak for peak in peaks if peak)
    points, previous = [], first
    for peak in peaks:
        previous = peak or previous
        points.append(previous)
    return points


def machine_charts(report):
    """Return the CPU and RAM of the machine as two line charts, or "" without at least two samples."""
    samples = report.get("samples", [])
    if len(samples) < 2:
        return ""
    wall_ms = max(report["wallMs"], max(s["atMs"] for s in samples))
    points = chart_points(samples, wall_ms)
    minutes = round(wall_ms / 60_000, 3)
    total_gb = math.ceil(max(s["memTotalMb"] for s in samples) / 1024)
    cpu = ", ".join(f"{cpu:.0f}" for cpu, _ in points)
    ram = ", ".join(f"{mem / 1024:.1f}" for _, mem in points)
    return (
        "```mermaid\nxychart-beta\n"
        '    title "CPU of the machine (% of all cores, peak of each window)"\n'
        f'    x-axis "minutes into the run" 0 --> {minutes}\n'
        '    y-axis "CPU %" 0 --> 100\n'
        f"    line [{cpu}]\n```\n\n"
        "```mermaid\nxychart-beta\n"
        f'    title "RAM in use (GB, the machine has {total_gb} GB, peak of each window)"\n'
        f'    x-axis "minutes into the run" 0 --> {minutes}\n'
        f'    y-axis "RAM GB" 0 --> {total_gb}\n'
        f"    line [{ram}]\n```\n\n"
    )


def suites(report):
    """Group the blocks by policy and return the suites, the slowest first.

    A suite's wall time runs from the start of its first block to the end of its last one, so it
    includes the time its blocks waited for a free lane.
    """
    compiles = {c["policy"]: c["durationMs"] for c in report["compiles"]}
    grouped = {}
    for block in report["blocks"]:
        grouped.setdefault(block["policy"], []).append(block)
    rows = []
    for policy, blocks in grouped.items():
        slowest = max(blocks, key=lambda b: b["durationMs"])
        rows.append({
            "policy": policy,
            "blocks": len(blocks),
            "failed": sum(1 for b in blocks if not b["passed"]),
            "wallMs": max(end_of(b) for b in blocks) - min(b["startMs"] for b in blocks),
            "blockMs": sum(b["durationMs"] for b in blocks),
            "slowest": slowest,
            "compileMs": compiles.get(policy),
        })
    return sorted(rows, key=lambda r: (-r["wallMs"], r["policy"]))


def table_cell(value):
    return str(value).replace("|", "\\|")


def render(report):
    """Return the whole summary for one timeline."""
    if report.get("schemaVersion") != SCHEMA_VERSION:
        raise ValueError("unsupported timeline schema")
    version = report["gatewayVersion"]
    blocks = report["blocks"]
    out = [f"### Integration suites on gateway {version}: time graph\n\n"]
    if not blocks:
        out.append("No block ran.\n")
        return "".join(out)

    lane_list = lanes(report)
    samples = report.get("samples", [])
    failed = sum(1 for b in blocks if not b["passed"])
    block_ms = sum(b["durationMs"] for b in blocks)
    wall_ms = report["wallMs"]
    suite_rows = suites(report)
    facts = [
        ("Gateway build", duration(report["buildSeconds"] * 1000) if report.get("buildSeconds") else "not recorded"),
        ("Suites", f"{len(suite_rows)}" + (f" ({len(report['skipped'])} with nothing to run on this version)" if report.get("skipped") else "")),
        ("Blocks", f"{len(blocks)} ({len(blocks) - failed} passed, {failed} failed)"),
        ("Lanes (blocks at the same time, at most)", f"{report['blockParallel']} ({len(lane_list)} used)"),
        ("Time running the suites", duration(wall_ms)),
        ("Time of all blocks added up", duration(block_ms)),
    ]
    out.append("| | |\n| --- | --- |\n" + "".join(f"| {k} | {v} |\n" for k, v in facts))
    out.append("\n<details>\n<summary>Time graph, CPU and RAM usage, and time per lane</summary>\n\n")
    out.append("Each lane runs one block at a time and takes the next waiting block when it "
               "ends the last one. A bar starts where its block started, counted from the start of the run, "
               "and is as long as the block ran, including the wait for its policy's test binary to "
               "compile; its label gives the block and its time. A green border is a passed block, a red "
               "bar a failed one. Space after the last bar of a lane is time that lane had nothing left "
               "to run.\n\n")
    out.extend(gantts(report))
    charts = machine_charts(report)
    whole = load(samples, 0, wall_ms)
    if whole:
        out.append("#### Machine during the run\n\n")
        out.append("CPU is the share of all cores that was busy and RAM the memory in use, of the whole "
                   "machine, sampled every 5 seconds. The lanes share the machine, so each cannot be "
                   "measured alone. Both charts run along the same time as the bars above.\n\n")
        out.append(charts)
        out.append("| Cores | RAM | CPU average | CPU peak | RAM average | RAM peak |\n"
                   "| ---: | ---: | ---: | ---: | ---: | ---: |\n"
                   f"| {report.get('cores', 0)} | {gigabytes(whole['memTotal'])} | {whole['cpuAvg']:.0f}% | "
                   f"{whole['cpuPeak']:.0f}% | {gigabytes(whole['memAvg'])} | {gigabytes(whole['memPeak'])} |\n\n")

    out.append("#### Time per lane\n\n| Lane | Blocks | Busy | Finished at | Busy share |\n| ---: | ---: | ---: | ---: | ---: |\n")
    for number, lane in lane_list:
        busy, finished = lane_totals(lane)
        share = f"{round(100 * busy / finished)}%" if finished else ""
        out.append(f"| {number} | {len(lane)} | {duration(busy)} | {duration(finished)} | {share} |\n")
    out.append("\n</details>\n")

    out.append("\n<details>\n<summary>Time per block</summary>\n\n"
               "| Block | Lane | Result | Start | End | Time | CPU average | RAM peak |\n"
               "| --- | ---: | --- | ---: | ---: | ---: | ---: | ---: |\n")
    lane_of = {id(b): number for number, lane in lane_list for b in lane}
    for b in sorted(blocks, key=lambda b: (-b["durationMs"], b["block"])):
        stats = load(samples, b["startMs"], end_of(b))
        cpu = f"{stats['cpuAvg']:.0f}%" if stats else ""
        ram = gigabytes(stats["memPeak"]) if stats else ""
        out.append(f"| {table_cell(block_name(b))} | {lane_of[id(b)]} | {'✅' if b['passed'] else '❌'} | "
                   f"{clock(b['startMs'])} | {clock(end_of(b))} | {duration(b['durationMs'])} | {cpu} | {ram} |\n")
    out.append("\n</details>\n")

    out.append("\n<details>\n<summary>Time per suite</summary>\n\n"
               "| Policy | Result | Blocks | Wall time | Blocks added up | Slowest block | Compile |\n"
               "| --- | --- | ---: | ---: | ---: | --- | ---: |\n")
    for r in suite_rows:
        result = "✅" if not r["failed"] else f"❌ {r['failed']} failed"
        slowest = f"{r['slowest']['block']} ({duration(r['slowest']['durationMs'])})"
        compile_time = duration(r["compileMs"]) if r["compileMs"] is not None else ""
        out.append(f"| {r['policy']} | {result} | {r['blocks']} | {duration(r['wallMs'])} | "
                   f"{duration(r['blockMs'])} | {slowest} | {compile_time} |\n")
    out.append("\n</details>\n")
    return "".join(out)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--input", required=True, type=Path, help="the timeline JSON written by run-suites")
    args = parser.parse_args(argv)
    try:
        print(render(json.loads(args.input.read_text(encoding="utf-8"))))
    except (OSError, ValueError, KeyError, TypeError) as error:
        print(f"### Integration suite timing\n\nNo timing is available: {error}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
