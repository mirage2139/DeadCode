"""Contract tests for the optional Grimp differential harness."""
import copy
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path
import tempfile
import unittest

from architecture_grimp_sample import GRIMP_VERSION, compare, run_worker


class GrimpDifferential(unittest.TestCase):
    def setUp(self):
        self.native = {
            "complete": True,
            "modules": [{"name": n} for n in ("sample.a", "sample.b", "sample.c")],
            "edges": [{"source": "sample.a", "target": "sample.b", "line": 2}],
            "boundary_rules": [
                {"id": "positive", "phase": "any", "status": "violation", "witness": [None]},
                {"id": "negative", "phase": "any", "status": "no-observed-path", "witness": []},
                {"id": "not-comparable", "phase": "module-scope", "status": "violation", "witness": [None]},
            ],
        }
        self.reference = {
            "modules": ["sample.a", "sample.b", "sample.c"],
            "pairs": [["sample.a", "sample.b"]],
            "sites": [["sample.a", "sample.b", 2]],
            "lengths": {"positive": 1, "negative": None},
        }

    def test_equal_records_and_skip_explicit_different_phase(self):
        result = compare(self.native, self.reference)
        self.assertTrue(result["passed"])
        self.assertEqual(result["not_compared_phase_restricted"], ["not-comparable"])

    def test_same_counts_different_locations_fail_and_preserve_sources_of_difference(self):
        self.reference["sites"][0][2] = 3
        result = compare(self.native, self.reference)
        self.assertFalse(result["passed"])
        self.assertEqual(result["import_pairs"]["shared"], 1)
        self.assertEqual(result["located_import_sites"]["flowtrellis_only"], [("sample.a", "sample.b", 2)])
        self.assertEqual(result["located_import_sites"]["grimp_only"], [("sample.a", "sample.b", 3)])

    def test_route_difference_and_unreported_control_do_not_pass(self):
        for changed in ({"positive": 2, "negative": None}, {"positive": 1},
                        {"positive": 1, "negative": None, "extra": None}):
            with self.subTest(lengths=changed):
                reference = copy.copy(self.reference)
                reference["lengths"] = changed
                self.assertFalse(compare(self.native, reference)["passed"])

    def test_incomplete_native_scan_does_not_pass_even_when_counts_match(self):
        self.native["complete"] = False
        self.assertFalse(compare(self.native, self.reference)["passed"])

    def test_worker_statically_reads_source_without_executing_target(self):
        try:
            if version("grimp") != GRIMP_VERSION:
                self.skipTest("pinned Grimp not installed")
        except PackageNotFoundError:
            self.skipTest("optional Grimp not installed")
        with tempfile.TemporaryDirectory() as tmp:
            package = Path(tmp, "ft_grimp_check")
            package.mkdir()
            (package / "__init__.py").write_text("raise RuntimeError('package must not execute')\n", encoding="utf-8")
            (package / "consumer.py").write_text("from . import adapter\n", encoding="utf-8")
            (package / "adapter.py").write_text("from . import storage\n", encoding="utf-8")
            (package / "storage.py").write_text("raise RuntimeError('module must not execute')\n", encoding="utf-8")
            base = {"source": "ft_grimp_check.consumer", "target": "ft_grimp_check.storage", "phase": "any"}
            result = run_worker({"roots": {"ft_grimp_check": tmp}, "rules": [
                {**base, "id": "direct", "mode": "direct", "allow_via": []},
                {**base, "id": "transitive", "mode": "transitive", "allow_via": []},
                {**base, "id": "sanctioned", "mode": "transitive", "allow_via": ["ft_grimp_check.adapter"]},
            ]})
        self.assertEqual(result["lengths"], {"direct": None, "transitive": 2, "sanctioned": None})
        self.assertIn(["ft_grimp_check.consumer", "ft_grimp_check.adapter", 1], result["sites"])
