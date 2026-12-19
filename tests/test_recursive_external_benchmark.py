"""Integrity, population and conservative-abstention tests for the pinned CPython slice."""
import ast
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch


path = Path(__file__).resolve().parents[1] / "benchmarks/recursive_external.py"
spec = importlib.util.spec_from_file_location("recursive_external", path)
gate = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gate)


class RecursiveExternalBenchmarkTests(unittest.TestCase):
    def test_pinned_oracles_and_reproduced_scores(self):
        report = gate.measure()
        expected = json.loads(gate.BASELINE.read_text(encoding="utf-8"))
        self.assertEqual(report, expected)
        self.assertEqual(report["summary"]["recursive"]["total"], 4)
        self.assertEqual(report["summary"]["open-control"]["total"], 2)
        for group in report["summary"].values():
            for engine in ("scalar", "heap"):
                self.assertEqual(sum(group[engine].values()), group["total"])
                self.assertEqual(group[engine]["unsupported_claim"], 0)
                self.assertEqual(group[engine]["disagreement"], 0)
        self.assertTrue(all(row["self_calls"]
                            for sample in report["samples"] for row in sample["rows"]
                            if row["population"] == "recursive"))

    def test_reject_tampering_before_running_either_engine(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            for module in gate.SAMPLES:
                name = f"{module}.py.txt"
                (root / name).write_bytes((gate.FIXTURES / name).read_bytes())
            altered = root / "rlcompleter.py.txt"
            raw = altered.read_bytes()
            with patch.object(gate, "analyze", side_effect=AssertionError("unverified corpus reached analyzer")):
                for changed in (raw + b"\n", b"a" * (gate.BYTE_CAP + 1)):
                    altered.write_bytes(changed)
                    with self.assertRaisesRegex(ValueError, "digest/size"):
                        gate.measure(root)
                altered.unlink()
                with self.assertRaisesRegex(ValueError, "missing"):
                    gate.measure(root)

    def test_nested_function_and_lambda_are_not_outer_self_calls(self):
        tree = ast.parse(
            "def tail(flag):\n"
            "    def helper():\n"
            "        return tail(False)\n"
            "    callback = lambda: tail(False)\n"
            "    if flag:\n"
            "        return tail(False)\n"
            "    return ()\n"
        )
        self.assertEqual(gate.direct_self_call_lines(tree.body[0]), [6])

    def test_open_input_limited_and_unknown_are_distinct(self):
        unknown = {"listed": True, "types": None, "limits": []}
        known = {"listed": True, "types": ["str"], "limits": []}
        self.assertEqual(gate.score({"expected": None, "engine": unknown}, "engine"), "abstained")
        self.assertEqual(gate.score({"expected": None, "engine": known}, "engine"), "unsupported_claim")
        self.assertEqual(gate.score({"expected": ["list"], "engine": known}, "engine"), "disagreement")
        self.assertEqual(gate.score({"expected": ["str"], "engine": known}, "engine"), "exact")
        self.assertEqual(gate.score({"expected": ["str"], "engine": {**known, "limits": ["call-depth"]}},
                                    "engine"), "limited")
        self.assertEqual(gate.score({"expected": None, "engine": {**unknown, "listed": False}},
                                    "engine"), "unlisted")
