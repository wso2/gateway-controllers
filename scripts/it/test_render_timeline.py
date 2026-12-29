#!/usr/bin/env python3
"""Tests for render-timeline.py. Run: python3 scripts/it/test_render_timeline.py"""

import contextlib
import importlib.util
import io
import json
import re
import tempfile
import unittest
from pathlib import Path

SPEC = importlib.util.spec_from_file_location(
    "render_timeline", Path(__file__).resolve().parent / "render-timeline.py"
)
rt = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(rt)


def block(policy, name, slot, start, took, passed=True):
    return {"slot": slot, "policy": policy, "block": name, "startMs": start, "durationMs": took, "passed": passed}


def report(**overrides):
    base = {
        "schemaVersion": 1,
        "gatewayVersion": "1.2.0",
        "blockParallel": 2,
        "buildSeconds": 190.4,
        "wallMs": 145_000,
        "blocks": [
            block("cors", "cors/sqlite", 1, 0, 90_000),
            block("cors", "cors/postgres", 2, 0, 100_000),
            block("basic-auth", "basic-auth/sqlite", 1, 90_000, 30_000),
            block("basic-auth", "basic-auth/postgres", 2, 100_000, 40_000, passed=False),
        ],
        "compiles": [{"policy": "cors", "durationMs": 20_000, "passed": True}],
        "skipped": ["jwt-auth"],
    }
    base.update(overrides)
    return base


def mermaid_blocks(text):
    return re.findall(r"```mermaid\n(.*?)```", text, re.S)


class FormatTests(unittest.TestCase):
    def test_duration_leaves_out_the_leading_zero_units(self):
        self.assertEqual("0s", rt.duration(0))
        self.assertEqual("59s", rt.duration(59_999))
        self.assertEqual("1m 5s", rt.duration(65_000))
        self.assertEqual("1h 1m 1s", rt.duration(3_661_000))
        self.assertEqual("0s", rt.duration(-5000))

    def test_clock_counts_from_the_start_of_the_run(self):
        self.assertEqual("0:00", rt.clock(0))
        self.assertEqual("2:05", rt.clock(125_000))
        self.assertEqual("1:01:01", rt.clock(3_661_000))

    def test_a_block_name_that_begins_with_its_policy_stands_alone(self):
        self.assertEqual("cors/sqlite", rt.block_name(block("cors", "cors/sqlite", 1, 0, 1)))
        self.assertEqual("cors", rt.block_name(block("cors", "cors", 1, 0, 1)))
        self.assertEqual("a-b-disabled/sqlite", rt.block_name(block("a-b", "a-b-disabled/sqlite", 1, 0, 1)))

    def test_a_block_name_without_its_policy_gets_the_policy_in_front(self):
        self.assertEqual("policy: other/sqlite", rt.block_name(block("policy", "other/sqlite", 1, 0, 1)))


class LaneTests(unittest.TestCase):
    def test_every_lane_lists_the_blocks_it_ran_in_order(self):
        lanes = dict(rt.lanes(report()))
        self.assertEqual(["cors/sqlite", "basic-auth/sqlite"], [b["block"] for b in lanes[1]])
        self.assertEqual(["cors/postgres", "basic-auth/postgres"], [b["block"] for b in lanes[2]])

    def test_lanes_are_numbered_from_the_recorded_slot(self):
        blocks = [block("a", "a/x", 3, 0, 10), block("b", "b/x", 1, 0, 10)]
        self.assertEqual([1, 3], [number for number, _ in rt.lanes(report(blocks=blocks))])

    def test_blocks_without_a_recorded_lane_go_to_the_first_free_one(self):
        blocks = [
            {"policy": "a", "block": "a/1", "startMs": 0, "durationMs": 100, "passed": True},
            {"policy": "b", "block": "b/1", "startMs": 10, "durationMs": 50, "passed": True},
            {"policy": "c", "block": "c/1", "startMs": 60, "durationMs": 10, "passed": True},
            {"policy": "d", "block": "d/1", "startMs": 120, "durationMs": 10, "passed": True},
        ]
        lanes = [[b["block"] for b in lane] for _, lane in rt.lanes(report(blocks=blocks))]
        self.assertEqual([["a/1", "d/1"], ["b/1", "c/1"]], lanes)

    def test_a_lane_reports_how_long_it_was_busy_and_when_it_finished(self):
        lanes = dict(rt.lanes(report()))
        self.assertEqual((120_000, 120_000), rt.lane_totals(lanes[1]))
        self.assertEqual((140_000, 140_000), rt.lane_totals(lanes[2]))

    def test_a_lane_that_waited_between_blocks_was_busy_for_less_than_it_ran(self):
        lane = [block("a", "a/1", 1, 0, 10_000), block("a", "a/2", 1, 30_000, 10_000)]
        self.assertEqual((20_000, 40_000), rt.lane_totals(lane))


def gantt_tasks(graph):
    """Return the tasks of a Gantt chart as (section, title, tag, start, end) tuples."""
    section, tasks = None, []
    for line in graph.splitlines():
        line = line.strip()
        if line.startswith("section "):
            section = line[len("section "):]
        elif " : " in line and re.search(r", b\d+, ", line):
            title, rest = line.split(" : ", 1)
            tag, _, start, end = [part.strip() for part in rest.split(",")]
            tasks.append((section, title, tag, start, end))
    return tasks


class GanttTests(unittest.TestCase):
    def setUp(self):
        self.graph = mermaid_blocks(rt.render(report()))[0]
        self.tasks = gantt_tasks(self.graph)

    def test_draws_a_gantt_chart_with_a_section_for_every_lane(self):
        self.assertIn("\ngantt\n", self.graph)
        self.assertIn("section Lane 1", self.graph)
        self.assertIn("section Lane 2", self.graph)
        self.assertNotIn("flowchart", self.graph)

    def test_every_block_is_a_bar_from_its_start_to_its_end_in_its_lane(self):
        self.assertIn(("Lane 1", "cors/sqlite (1m 30s)", "done", "2024-01-01 00:00:00", "2024-01-01 00:01:30"), self.tasks)
        self.assertIn(("Lane 1", "basic-auth/sqlite (30s)", "done", "2024-01-01 00:01:30", "2024-01-01 00:02:00"), self.tasks)
        self.assertIn(("Lane 2", "cors/postgres (1m 40s)", "done", "2024-01-01 00:00:00", "2024-01-01 00:01:40"), self.tasks)

    def test_a_lane_lists_its_blocks_in_the_order_it_ran_them(self):
        lane_one = [title for section, title, *_ in self.tasks if section == "Lane 1"]
        self.assertEqual(["cors/sqlite (1m 30s)", "basic-auth/sqlite (30s)"], lane_one)

    def test_a_failed_block_is_tagged_crit_and_a_passed_one_done(self):
        tags = {title: tag for _, title, tag, *_ in self.tasks}
        self.assertEqual("crit", tags["basic-auth/postgres (40s)"])
        self.assertEqual("done", tags["cors/sqlite (1m 30s)"])

    def test_the_bar_ids_are_unique(self):
        ids = re.findall(r", (b\d+), ", self.graph)
        self.assertEqual(len(ids), len(set(ids)))
        self.assertEqual(4, len(ids))

    def test_a_block_under_a_second_is_drawn_a_second_long(self):
        blocks = [block("a", "a/x", 1, 2_000, 300)]
        task = gantt_tasks(mermaid_blocks(rt.render(report(blocks=blocks)))[0])[0]
        self.assertEqual(("2024-01-01 00:00:02", "2024-01-01 00:00:03"), task[3:])
        self.assertIn("(0s)", task[1])

    def test_a_block_is_rounded_out_to_whole_seconds(self):
        blocks = [block("a", "a/x", 1, 1_900, 1_300)]
        task = gantt_tasks(mermaid_blocks(rt.render(report(blocks=blocks)))[0])[0]
        self.assertEqual(("2024-01-01 00:00:01", "2024-01-01 00:00:04"), task[3:])

    def test_characters_the_chart_reads_as_syntax_are_taken_out_of_a_name(self):
        self.assertEqual("a-b c, d", rt.gantt_text("a:b #c; d"))
        blocks = [block("p", "p/a:b", 1, 0, 5000)]
        graph = mermaid_blocks(rt.render(report(blocks=blocks)))[0]
        self.assertIn("p/a-b (5s) : done", graph)

    def test_the_axis_shows_minutes_and_seconds_until_the_run_passes_an_hour(self):
        self.assertIn("axisFormat %M:%S", self.graph)
        long_run = [block("a", "a/x", 1, 0, 4_000_000)]
        self.assertIn("axisFormat %H:%M", mermaid_blocks(rt.render(report(blocks=long_run)))[0])

    def test_the_colours_mark_a_passed_block_green_and_a_failed_one_red(self):
        self.assertIn("doneTaskBorderColor': '#1a7f37'", self.graph)
        self.assertIn("critBorderColor': '#cf222e'", self.graph)

    def test_a_run_section_marks_the_start_and_the_end_of_the_whole_run(self):
        self.assertIn("section Run\n    Run start : milestone, m0, 2024-01-01 00:00:00, 0s\n"
                      "    Run end (2m 25s) : milestone, m1, 2024-01-01 00:02:25, 0s\n    section Lane 1", self.graph)

    def test_the_run_ends_at_its_last_block_when_that_is_later_than_the_wall_time(self):
        blocks = [block("a", "a/x", 1, 0, 200_000)]
        graph = mermaid_blocks(rt.render(report(blocks=blocks, wallMs=145_000)))[0]
        self.assertIn("Run end (3m 20s) : milestone, m1, 2024-01-01 00:03:20, 0s", graph)

    def test_the_milestones_are_not_counted_as_blocks(self):
        self.assertEqual(4, len(self.tasks))
        self.assertNotIn("Run", [section for section, *_ in self.tasks])

    def test_every_split_chart_carries_the_bounds_of_the_whole_run_and_its_axis(self):
        blocks = [block(f"policy-{lane:02d}", f"policy-{lane:02d}/block-{i:02d}", lane, i * 1000, 900)
                  for lane in range(1, 41) for i in range(30)]
        blocks.append(block("late", "late/x", 41, 0, 3_700_000))
        text = rt.render(report(blocks=blocks, blockParallel=41, wallMs=30_000))
        graphs = [g for g in mermaid_blocks(text) if "\ngantt\n" in g]
        self.assertGreater(len(graphs), 1)
        for graph in graphs:
            self.assertIn("Run start : milestone, m0, 2024-01-01 00:00:00, 0s", graph)
            self.assertIn("Run end (1h 1m 40s) : milestone, m1, 2024-01-01 01:01:40, 0s", graph)
            self.assertIn("axisFormat %H:%M", graph)

    def test_draws_no_cpu_chart_without_samples(self):
        self.assertNotIn("xychart", rt.render(report()))

    def test_a_run_with_many_lanes_is_split_into_charts_the_summary_can_render(self):
        blocks = [block(f"policy-{lane:02d}", f"policy-{lane:02d}/block-{i:02d}", lane, i * 1000, 900)
                  for lane in range(1, 41) for i in range(30)]
        text = rt.render(report(blocks=blocks, blockParallel=40, wallMs=30_000))
        graphs = [g for g in mermaid_blocks(text) if "\ngantt\n" in g]
        self.assertGreater(len(graphs), 1)
        for graph in graphs:
            self.assertLessEqual(len(graph), rt.MAX_DIAGRAM_CHARS)
        self.assertIn("lanes 1 to ", graphs[0])
        drawn = sorted(int(n) for graph in graphs for n in re.findall(r"section Lane (\d+)", graph))
        self.assertEqual(list(range(1, 41)), drawn)
        self.assertEqual(1200, sum(len(gantt_tasks(graph)) for graph in graphs))


SAMPLES = [
    {"atMs": 0, "cpuPercent": 10, "memUsedMb": 4096, "memTotalMb": 16384},
    {"atMs": 50_000, "cpuPercent": 80, "memUsedMb": 9216, "memTotalMb": 16384},
    {"atMs": 100_000, "cpuPercent": 60, "memUsedMb": 8192, "memTotalMb": 16384},
    {"atMs": 140_000, "cpuPercent": 30, "memUsedMb": 5120, "memTotalMb": 16384},
]


class GanttThemeTests(unittest.TestCase):
    """The chart shows on a light or a dark page, so what falls on the page must read on both."""

    def theme(self):
        return dict(re.findall(r"'(\w+)': '([^']*)'", rt.GANTT_THEME))

    def test_the_text_on_the_page_is_a_mid_tone_that_reads_on_light_and_dark(self):
        theme = self.theme()
        for name in ("textColor", "titleColor", "sectionTitleColor", "taskTextOutsideColor", "taskTextDarkColor"):
            self.assertEqual(rt.PAGE_TEXT, theme[name], name)

    def test_the_vertical_grid_lines_are_set_by_a_rule_and_contrast_with_a_light_and_a_dark_page(self):
        css = self.theme()["themeCSS"]
        self.assertIn(f".grid .tick line {{ stroke: {rt.GRID_LINE}; }}", css)
        self.assertIn(".grid .tick { opacity: 1; }", css)

        def luminance(colour):
            channels = [int(colour[i:i + 2], 16) / 255 for i in (1, 3, 5)]
            r, g, b = [c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4 for c in channels]
            return 0.2126 * r + 0.7152 * g + 0.0722 * b

        for page in ("#ffffff", "#0d1117"):
            light, dark = sorted((luminance(rt.GRID_LINE), luminance(page)), reverse=True)
            self.assertGreaterEqual((light + 0.05) / (dark + 0.05), 3, page)

    def test_the_lane_bands_are_transparent_so_the_page_shows_through(self):
        theme = self.theme()
        for name in ("sectionBkgColor", "sectionBkgColor2", "altSectionBkgColor"):
            self.assertEqual("transparent", theme[name], name)

    def test_the_bars_keep_their_own_fill_and_text(self):
        theme = self.theme()
        self.assertEqual("#ffffff", theme["doneTaskBkgColor"])
        self.assertEqual("#1a7f37", theme["doneTaskBorderColor"])
        self.assertEqual("#cf222e", theme["critBorderColor"])


class LoadTests(unittest.TestCase):
    def test_a_window_holds_the_average_and_peak_of_the_samples_inside_it(self):
        stats = rt.load(SAMPLES, 0, 90_000)
        self.assertEqual(45, stats["cpuAvg"])
        self.assertEqual(80, stats["cpuPeak"])
        self.assertEqual(6656, stats["memAvg"])
        self.assertEqual(9216, stats["memPeak"])
        self.assertEqual(16384, stats["memTotal"])

    def test_a_window_without_a_sample_uses_the_sample_nearest_its_middle(self):
        stats = rt.load(SAMPLES, 60_000, 62_000)
        self.assertEqual(80, stats["cpuAvg"])

    def test_there_is_no_load_without_samples(self):
        self.assertIsNone(rt.load([], 0, 10))

    def test_gigabytes_have_one_decimal(self):
        self.assertEqual("9.0 GB", rt.gigabytes(9216))
        self.assertEqual("0.5 GB", rt.gigabytes(512))


class MachineChartTests(unittest.TestCase):
    def setUp(self):
        self.report = report(samples=SAMPLES, cores=4)
        self.text = rt.render(self.report)
        self.charts = [g for g in mermaid_blocks(self.text) if g.startswith("xychart-beta")]

    def test_draws_a_cpu_chart_and_a_ram_chart(self):
        self.assertEqual(2, len(self.charts))
        self.assertIn('y-axis "CPU %" 0 --> 100', self.charts[0])
        self.assertIn('y-axis "RAM GB" 0 --> 16', self.charts[1])
        self.assertIn("the machine has 16 GB", self.charts[1])

    def test_the_charts_run_along_the_time_of_the_whole_run(self):
        for chart in self.charts:
            self.assertIn('x-axis "minutes into the run" 0 --> 2.4', chart)

    def test_every_window_keeps_its_peak(self):
        self.assertIn("line [10, 80, 60, 30]", self.charts[0])
        self.assertIn("line [4.0, 9.0, 8.0, 5.0]", self.charts[1])

    def test_a_long_run_is_reduced_to_a_bounded_number_of_points_keeping_the_spikes(self):
        samples = [{"atMs": i * 5000, "cpuPercent": 100 if i == 301 else 20, "memUsedMb": 1024, "memTotalMb": 8192}
                   for i in range(600)]
        points = rt.chart_points(samples, 3_000_000)
        self.assertEqual(rt.MAX_CHART_POINTS, len(points))
        self.assertEqual(100, max(cpu for cpu, _ in points))

    def test_a_window_without_a_sample_repeats_the_one_before_it(self):
        samples = [{"atMs": 0, "cpuPercent": 50, "memUsedMb": 1024, "memTotalMb": 8192},
                   {"atMs": 100_000, "cpuPercent": 10, "memUsedMb": 2048, "memTotalMb": 8192}]
        self.assertEqual([(50, 1024), (10, 2048)], rt.chart_points(samples, 100_000))

    def test_a_leading_window_without_a_sample_takes_the_first_one_that_has_a_sample(self):
        samples = [{"atMs": 5100, "cpuPercent": 10, "memUsedMb": 1024, "memTotalMb": 8192},
                   {"atMs": 10100, "cpuPercent": 30, "memUsedMb": 2048, "memTotalMb": 8192}]
        self.assertEqual([(30, 2048), (30, 2048)], rt.chart_points(samples, 10_200))

    def test_the_chart_axis_ends_where_the_run_ends(self):
        samples = [{"atMs": 5000, "cpuPercent": 10, "memUsedMb": 1024, "memTotalMb": 8192},
                   {"atMs": 10000, "cpuPercent": 20, "memUsedMb": 1024, "memTotalMb": 8192}]
        charts = rt.machine_charts(report(samples=samples, wallMs=14_000))
        self.assertIn('x-axis "minutes into the run" 0 --> 0.233', charts)

    def test_there_is_no_chart_without_two_samples(self):
        self.assertEqual("", rt.machine_charts(report(samples=SAMPLES[:1])))
        self.assertEqual("", rt.machine_charts(report()))


class LoadTableTests(unittest.TestCase):
    def setUp(self):
        self.text = rt.render(report(samples=SAMPLES, cores=4))

    def test_a_table_gives_the_load_of_the_whole_run(self):
        self.assertIn("| 4 | 16.0 GB | 45% | 80% | 6.5 GB | 9.0 GB |", self.text)

    def test_the_block_table_gives_every_blocks_cpu_and_ram_slowest_first(self):
        self.assertIn("| cors/sqlite | 1 | ✅ | 0:00 | 1:30 | 1m 30s | 45% | 9.0 GB |", self.text)
        self.assertIn("| basic-auth/postgres | 2 | ❌ | 1:40 | 2:20 | 40s | 45% | 8.0 GB |", self.text)
        self.assertLess(self.text.index("| cors/postgres |"), self.text.index("| basic-auth/sqlite |"))

    def test_a_timeline_without_samples_shows_no_cpu_or_ram(self):
        text = rt.render(report())
        self.assertNotIn("Machine during the run", text)
        self.assertIn("| cors/sqlite | 1 | ✅ | 0:00 | 1:30 | 1m 30s |  |  |", text)

    def test_a_timeline_from_before_samples_existed_still_renders(self):
        old = report()
        old.pop("samples", None)
        old.pop("cores", None)
        self.assertIn("\ngantt\n", rt.render(old))


class SuiteTests(unittest.TestCase):
    def test_a_suite_runs_from_its_first_block_start_to_its_last_block_end(self):
        rows = {r["policy"]: r for r in rt.suites(report())}
        self.assertEqual(100_000, rows["cors"]["wallMs"])
        self.assertEqual(50_000, rows["basic-auth"]["wallMs"])
        self.assertEqual(190_000, rows["cors"]["blockMs"])
        self.assertEqual(1, rows["basic-auth"]["failed"])
        self.assertEqual("cors/postgres", rows["cors"]["slowest"]["block"])
        self.assertEqual(20_000, rows["cors"]["compileMs"])
        self.assertIsNone(rows["basic-auth"]["compileMs"])

    def test_the_slowest_suite_comes_first_and_equal_ones_by_name(self):
        self.assertEqual(["cors", "basic-auth"], [r["policy"] for r in rt.suites(report())])
        blocks = [block("b", "b/x", 1, 0, 10_000), block("a", "a/x", 2, 0, 10_000)]
        self.assertEqual(["a", "b"], [r["policy"] for r in rt.suites(report(blocks=blocks))])


class RenderTests(unittest.TestCase):
    def test_summarises_the_run(self):
        text = rt.render(report())
        self.assertIn("### Integration suites on gateway 1.2.0: time graph", text)
        self.assertIn("| Gateway build | 3m 10s |", text)
        self.assertIn("| Blocks | 4 (3 passed, 1 failed) |", text)
        self.assertIn("1 with nothing to run on this version", text)
        self.assertIn("| Lanes (blocks at the same time, at most) | 2 (2 used) |", text)
        self.assertIn("| Time running the suites | 2m 25s |", text)
        self.assertIn("| Time of all blocks added up | 4m 20s |", text)

    def test_lists_the_time_of_every_lane(self):
        text = rt.render(report())
        self.assertIn("| 1 | 2 | 2m 0s | 2m 0s | 100% |", text)
        self.assertIn("| 2 | 2 | 2m 20s | 2m 20s | 100% |", text)

    def test_keeps_the_graphs_and_the_lane_table_in_one_collapsed_section(self):
        text = rt.render(report(samples=SAMPLES, cores=4))
        opening = "<details>\n<summary>Time graph, CPU and RAM usage, and time per lane</summary>"
        self.assertEqual(1, text.count(opening))
        self.assertNotIn("<details open", text)
        start = text.index(opening)
        end = text.index("</details>", start)
        section = text[start:end]
        # the Gantt chart, the CPU and RAM charts, their load table and the lane table are all inside it
        self.assertEqual(3, section.count("```mermaid"))
        self.assertIn("#### Machine during the run", section)
        self.assertIn("| Cores | RAM |", section)
        self.assertIn("#### Time per lane", section)
        # the summary line, the facts and the heading stay visible, and the other tables follow it
        self.assertLess(text.index("| Time of all blocks added up |"), start)
        self.assertEqual(text.index("<details>"), start)
        self.assertGreater(text.index("<summary>Time per block</summary>"), end)
        self.assertGreater(text.index("<summary>Time per suite</summary>"), end)

    def test_a_blank_line_follows_the_summary_so_the_markdown_inside_renders(self):
        text = rt.render(report())
        self.assertIn("<summary>Time graph, CPU and RAM usage, and time per lane</summary>\n\n", text)

    def test_keeps_the_time_of_every_suite_in_a_collapsed_table(self):
        text = rt.render(report())
        self.assertIn("<summary>Time per suite</summary>", text)
        self.assertIn("| cors | ✅ | 2 | 1m 40s | 3m 10s | cors/postgres (1m 40s) | 20s |", text)
        self.assertIn("| basic-auth | ❌ 1 failed | 2 | 50s | 1m 10s | basic-auth/postgres (40s) |  |", text)

    def test_a_run_without_blocks_says_so_and_draws_nothing(self):
        text = rt.render(report(blocks=[], compiles=[]))
        self.assertIn("No block ran.", text)
        self.assertNotIn("mermaid", text)

    def test_a_missing_build_time_is_reported_as_not_recorded(self):
        text = rt.render(report(buildSeconds=0))
        self.assertIn("| Gateway build | not recorded |", text)
        self.assertNotIn("gateway built in", text)

    def test_rejects_an_unknown_schema(self):
        with self.assertRaises(ValueError):
            rt.render(report(schemaVersion=2))


class MainTests(unittest.TestCase):
    def run_main(self, path):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = rt.main(["--input", str(path)])
        return code, out.getvalue()

    def test_prints_the_summary_of_a_timeline_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "timeline.json"
            path.write_text(json.dumps(report()), encoding="utf-8")
            code, text = self.run_main(path)
        self.assertEqual(0, code)
        self.assertIn("### Integration suites on gateway 1.2.0: time graph", text)

    def test_a_missing_file_prints_a_note_and_still_exits_zero(self):
        with tempfile.TemporaryDirectory() as tmp:
            code, text = self.run_main(Path(tmp) / "missing.json")
        self.assertEqual(0, code)
        self.assertIn("No timing is available", text)

    def test_a_malformed_file_prints_a_note_and_still_exits_zero(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "timeline.json"
            path.write_text("{not json", encoding="utf-8")
            code, text = self.run_main(path)
        self.assertEqual(0, code)
        self.assertIn("No timing is available", text)


if __name__ == "__main__":
    unittest.main()
