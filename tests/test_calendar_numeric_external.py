"""Integrity, acceptance and fail-closed checks for the CPython numeric sample."""
from contextlib import redirect_stdout
import importlib.util
from io import StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch


path = Path(__file__).resolve().parents[1] / "benchmarks/calendar_numeric_external.py"
spec = importlib.util.spec_from_file_location("calendar_numeric_external", path)
sample = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sample)


class CalendarNumericExternalTests(unittest.TestCase):
    def test_pinned_oracles_reproduce_without_claiming_unmodeled_values(self):
        report = json.loads(json.dumps(sample.measure()))
        expected = json.loads(sample.BASELINE.read_text(encoding="utf-8"))
        self.assertEqual(report, expected)
        self.assertTrue(sample.safe(report))
        self.assertEqual(report["summary"]["value"]["scalar"]["total"], 19)
        self.assertEqual(report["summary"]["open-control"]["heap"]["exact"], 2)
        self.assertTrue(all(not limits for limits in report["module_limits"].values()))
        epoch = next(row for row in report["rows"] if row["case"] == "unix_epoch")
        self.assertEqual(epoch["scalar"]["value"]["outcome"], "abstained")
        self.assertEqual(epoch["heap"]["value"]["outcome"], "abstained")

    def test_tampering_is_rejected_before_parsing_or_constructing_analyzers(self):
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "calendar.py.txt"
            path.write_bytes(sample.FIXTURE.read_bytes() + b"\n")
            with patch.object(sample.ast, "parse") as parse, patch.object(sample, "Semantic") as scalar:
                with self.assertRaisesRegex(ValueError, "digest/size"):
                    sample.measure(path)
                parse.assert_not_called()
                scalar.assert_not_called()

    def test_closed_and_open_value_witnesses_are_distinct(self):
        def observation(types):
            return {"listed": True, "types": types}
        both = [sample.BAD, sample.GOOD]
        self.assertEqual(sample.score_witness(observation(both), opened=False), "abstained")
        self.assertEqual(sample.score_witness(observation(both), opened=True), "exact")
        self.assertEqual(sample.score_witness(observation([sample.BAD]), opened=False), "disagreement")
        self.assertEqual(sample.score_witness(observation([sample.GOOD]), opened=True), "disagreement")
        self.assertEqual(sample.score_witness(observation(["str"]), opened=False), "invalid-witness")

    def test_strict_rejects_bad_raw_evidence_even_if_baseline_and_summary_match(self):
        report = json.loads(json.dumps(sample.measure()))
        report["rows"][0]["scalar"]["value"]["types"] = [sample.BAD]
        # Simulate both a stale success summary and a snapshot blessed with the
        # exact bad evidence: neither can override the independent witness.
        with TemporaryDirectory() as tmp:
            baseline = Path(tmp) / "bad.json"
            baseline.write_text(json.dumps(report), encoding="utf-8")
            with patch.object(sample, "measure", return_value=report), patch.object(sample, "BASELINE", baseline):
                with redirect_stdout(StringIO()):
                    self.assertEqual(sample.main(["--strict"]), 1)

    def test_known_bad_shape_is_not_confused_with_abstention(self):
        self.assertEqual(sample.score_shape({"listed": True, "types": None}, "int"), "abstained")
        self.assertEqual(sample.score_shape({"listed": True, "types": ["str"]}, "int"), "disagreement")
        self.assertEqual(sample.score_shape({"listed": True, "types": ["int", "str"]}, "int"), "overapproximate")
