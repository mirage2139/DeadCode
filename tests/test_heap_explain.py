"""Opt-in explanation tests share the same bounded object-analysis run."""
import ast
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from deadcode_suite.discovery import Source
from deadcode_suite.engine import Analyzer
from deadcode_suite.object_analysis import ObjectAnalysis


def analyze(text, **limits):
    source = Source("example.py", ast.parse(text), text)
    return ObjectAnalysis([source], **limits).report()


class HeapExplainTests(unittest.TestCase):
    def test_default_reports_and_inference_are_identical(self):
        text = ("def probe(flag):\n"
                "    state = [1]\n"
                "    if flag is None:\n"
                "        state[0] = 'private literal'\n"
                "    return state\n")
        default = analyze(text, include_flow=True)
        self.assertNotIn("heap_explanation", default)
        opt_in = analyze(text, include_flow=True, include_explain=True)
        explanation = opt_in.pop("heap_explanation")
        self.assertEqual(opt_in, default)
        self.assertTrue(explanation["observations_only"])
        pairs = {(event["reason"], event["line"]) for event in explanation["events"]}
        self.assertTrue({("allocation", 2), ("precise-slot-write", 4),
                         ("modeled-normal-return", 5)} <= pairs)
        self.assertNotIn("private literal", json.dumps(explanation))

    def test_root_filter_keeps_nested_frame_and_source_path(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "helper.py").write_text("def change(state):\n    external(state)\n    return state\n", encoding="utf-8")
            (root / "main.py").write_text("from helper import change\ndef probe():\n    box = ['literal']\n    return change(box)[0]\n", encoding="utf-8")
            report, errors = Analyzer(root).explain_heap("main:probe")
            self.assertFalse(errors)
            explanation = report["heap_explanation"]
            self.assertTrue(explanation["function_found"])
            self.assertTrue(explanation["events"])
            self.assertEqual({event["root"] for event in explanation["events"]}, {"main:probe"})
            reasons = {(event["function"], event["path"], event["line"], event["reason"])
                       for event in explanation["events"]}
            self.assertIn(("helper:change", "helper.py", 2, "unresolved-call"), reasons)
            self.assertIn(("main:probe", "main.py", 4, "opaque-index-read"), reasons)

    def test_modeled_methods_and_alias_inference_have_positive_witnesses(self):
        src = ("def probe():\n    box = []\n    alias = box\n    alias.append(1)\n"
               "    if alias is box:\n        box.clear()\n    return box\n")
        report = analyze(src, include_explain=True)
        events = {(e["reason"], e["line"]) for e in report["heap_explanation"]["events"]}
        self.assertTrue({("modeled-list-append", 4), ("must-alias-identity-test", 5),
                         ("modeled-container-clear", 6)} <= events)

    def test_recursive_limit_also_names_the_unproven_corridor(self):
        src = "def probe(flag):\n    if flag is None:\n        return 2\n    return 1 + probe(flag)\n"
        report = analyze(src, include_explain=True, depth=4)
        reasons = {e["reason"] for e in report["heap_explanation"]["events"]}
        self.assertTrue({"unproven-tail-footprint", "call-depth"} <= reasons)

    def test_tiny_limit_retains_budget_reason_over_context_and_unknown_names(self):
        text = "def probe(flag):\n    flag\n    return 17\n"
        default = analyze(text, budget=2)
        report = analyze(text, budget=2, include_explain=True, explain_max_events=1)
        trace = report.pop("heap_explanation")
        self.assertEqual(report, default)
        self.assertTrue(trace["truncated"])
        self.assertEqual(len(trace["events"]), 1)
        detail = trace["events"][0]
        self.assertEqual((detail["kind"], detail["reason"], detail["line"], detail["column"]),
                         ("limit", "step-budget", 3, 4))

    def test_trace_is_deterministic_and_deduplicates_an_observed_site(self):
        text = ("def probe(flag):\n    if flag is None:\n        state = [1]\n"
                "    else:\n        state = ['private']\n    opaque(state)\n    return state\n")
        first = analyze(text, include_explain=True)["heap_explanation"]
        self.assertEqual(first, analyze(text, include_explain=True)["heap_explanation"])
        unresolved = [event for event in first["events"] if event["reason"] == "unresolved-call"]
        self.assertEqual(len(unresolved), 1)
        self.assertEqual(unresolved[0]["line"], 6)

    def test_cut_has_a_location_but_is_not_reported_as_a_normal_return(self):
        text = ("def probe(flag):\n    if flag is None:\n        return 2\n"
                "    return probe(flag)\n")
        trace = analyze(text, include_flow=True, include_explain=True)["heap_explanation"]
        events = {(event["kind"], event["reason"], event["line"]) for event in trace["events"]}
        self.assertIn(("flow", "repeated-tail-context-cut", 4), events)
        self.assertIn(("return", "modeled-normal-return", 3), events)
        self.assertNotIn(("return", "modeled-normal-return", 4), events)

    def test_nested_call_depth_marks_caller_expression_without_executing_source(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            marker = root / "would-execute.txt"
            (root / "app.py").write_text(
                f"open({str(marker)!r}, 'w').write('not an observation')\n"
                "def leaf():\n    return 17\n"
                "def probe():\n    return leaf()\n",
                encoding="utf-8")
            report, errors = Analyzer(root).explain_heap("app:probe", depth=1)
            self.assertFalse(errors)
            self.assertFalse(marker.exists())
            limits = [event for event in report["heap_explanation"]["events"] if event["kind"] == "limit"]
            self.assertEqual(len(limits), 1)
            self.assertEqual((limits[0]["function"], limits[0]["line"], limits[0]["reason"]),
                             ("app:probe", 5, "call-depth"))
            self.assertNotIn("not an observation", json.dumps(report["heap_explanation"]))

    def test_unmatched_filter_and_invalid_cap_are_explicit(self):
        text = "def probe():\n    return 17\n"
        report = analyze(text, include_explain=True, explain_function="example:absent")
        self.assertFalse(report["heap_explanation"]["function_found"])
        self.assertEqual(report["heap_explanation"]["events"], [])
        for invalid in (0, 513, True):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                analyze(text, include_explain=True, explain_max_events=invalid)
