"""Integrity and evidence boundaries for the CPython bisect behavior sample."""
from contextlib import redirect_stdout
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch


path = Path(__file__).resolve().parents[1] / "benchmarks/bisect_behavior.py"
spec = importlib.util.spec_from_file_location("bisect_behavior", path)
gate = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gate)


class BisectBehaviorBenchmark(unittest.TestCase):
    def test_strict_snapshot_and_exact_rank_witnesses(self):
        baseline = json.loads(gate.REFERENCE.read_text(encoding="utf-8"))
        self.assertEqual(gate.measure(), baseline)
        self.assertEqual(baseline["verdict"], "incomplete")
        code, probes = gate.adapters()
        self.assertEqual(baseline["adapter_sha256"], hashlib.sha256(code.encode("utf-8")).hexdigest())
        self.assertEqual(len(probes), 32)
        self.assertEqual(len({p["case"] for p in probes}), 32)
        full = baseline["views"]["full-module"]
        reference = baseline["views"]["python-definitions"]
        self.assertEqual(full["resolved_external_probe_calls"], {"scalar": 0, "heap": 0})
        self.assertEqual(full["summary"]["rank"]["heap"]["exact"], 0)
        self.assertEqual(reference["summary"]["rank"]["heap"]["exact"], 24)
        self.assertEqual(reference["summary"]["in-place"]["heap"]["exact"], 6)
        for view in baseline["views"].values():
            self.assertEqual(view["violations"], [])
            for engine in ("scalar", "heap"):
                self.assertEqual(view["summary"]["alternatives"][engine]["exact"], 2)

    def test_rank_oracle_handles_exact_duplicate_positions_and_clipped_ranges(self):
        cases = [
            ((0, 2, 2, 4), 2, 0, 4, (1, 3)),
            ((0, 2, 2, 2, 4), 2, 2, 4, (2, 4)),
            ((-2, -1, 0), -3, 0, None, (0, 0)),
            ((1, 2, 3), 9, 2, 2, (2, 2)),
        ]
        for data, x, a, b, expected in cases:
            self.assertEqual(tuple(gate.rank(data, x, a, b, side) for side in gate.SIDES), expected)
        with self.assertRaises(ValueError):
            gate.rank((3, 1), 2, 0, 2, "left")

    def test_python_projection_is_verbatim_prefix_not_resolved_by_guessing(self):
        full = gate.verified_source(gate.FIXTURE)
        prefix = gate.python_reference(full)
        self.assertTrue(full.startswith(prefix))
        self.assertNotIn("from _bisect import", prefix)
        self.assertIn("from _bisect import *", full)
        self.assertEqual(prefix.count("\ndef "), 4)
        with self.assertRaisesRegex(ValueError, "boundary"):
            gate.python_reference("def unknown(): pass\n")

    def test_unverified_bytes_cannot_reach_the_parser(self):
        with tempfile.TemporaryDirectory() as work:
            path = Path(work) / "bisect.py.txt"
            with patch.object(gate.ast, "parse", side_effect=AssertionError("invalid input reached parser")):
                with self.assertRaisesRegex(ValueError, "expected the pinned"):
                    gate.measure(path)
                for data in (gate.FIXTURE.read_bytes() + b"\n", b"a" * (gate.SOURCE_CAP + 1)):
                    path.write_bytes(data)
                    with self.assertRaisesRegex(ValueError, "digest/size"):
                        gate.measure(path)

    def test_distinguishes_sound_overapproximation_from_lost_concrete_cases(self):
        outcomes = ["bytes", "int", "str"]
        self.assertEqual(gate.classify(outcomes, ["str"]), "lost-alternatives")
        self.assertEqual(gate.classify(outcomes, None), "abstained")
        self.assertEqual(gate.classify(outcomes, outcomes + ["list"]), "extra-alternatives")
        self.assertEqual(gate.classify(outcomes, ["float"]), "disagreement")
        self.assertEqual(gate.classify(outcomes, outcomes, limits=("step-budget",)), "limited")

    def test_strict_and_ordinary_modes_fail_on_contradiction_even_if_snapshot_agrees(self):
        report = {"verdict": "contradiction", "views": {}}
        with tempfile.TemporaryDirectory() as work:
            path = Path(work) / "saved.json"
            path.write_text(json.dumps(report), encoding="utf-8")
            with patch.object(gate, "measure", return_value=report), patch.object(gate, "REFERENCE", path):
                with redirect_stdout(io.StringIO()):
                    self.assertEqual(gate.main([]), 1)
                    self.assertEqual(gate.main(['--strict']), 1)
