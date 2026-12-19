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

    def require_grimp(self):
        try:
            if version("grimp") != GRIMP_VERSION:
                self.skipTest("pinned Grimp not installed")
        except PackageNotFoundError:
            self.skipTest("optional Grimp not installed")
    def test_worker_statically_reads_source_without_executing_target(self):
        self.require_grimp()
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
                {**base, "id": "public", "mode": "transitive", "allow_via": [],
                 "allow_entry": ["ft_grimp_check.storage"]},
            ]})
        self.assertEqual(result["lengths"], {"direct": None, "transitive": 2, "sanctioned": None,
                                             "public": None})
        self.assertIn(["ft_grimp_check.consumer", "ft_grimp_check.adapter", 1], result["sites"])

    def test_worker_reads_split_namespace_portions_without_running_initializers(self):
        self.require_grimp()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            left, right = root / "left", root / "right"
            left_pkg, right_pkg = left / "ft_split" / "app", right / "ft_split" / "storage"
            for package in (left_pkg, right_pkg):
                package.mkdir(parents=True)
                (package / "__init__.py").write_text("raise RuntimeError('initializer executed')\n", encoding="utf-8")
            (left_pkg / "consumer.py").write_text("from ft_split.storage.provider import read\n", encoding="utf-8")
            (right_pkg / "provider.py").write_text("raise RuntimeError('provider executed')\n", encoding="utf-8")
            base = {"source": "ft_split.app", "target": "ft_split.storage", "phase": "any", "allow_via": []}
            result = run_worker({"roots": {"ft_split.app": str(left), "ft_split.storage": str(right)},
                                 "rules": [{**base, "id": "cross", "mode": "direct"}]})
        self.assertEqual(result["lengths"], {"cross": 1})
        self.assertIn(["ft_split.app.consumer", "ft_split.storage.provider", 1], result["sites"])
        self.assertNotIn("ft_split", result["modules"])

    def test_worker_refuses_to_treat_regular_parent_as_an_implicit_namespace(self):
        self.require_grimp()
        with tempfile.TemporaryDirectory() as tmp:
            parent = Path(tmp, "ft_regular_parent")
            child = parent / "app"
            child.mkdir(parents=True)
            (parent / "__init__.py").write_text("raise RuntimeError('parent executed')\n", encoding="utf-8")
            (child / "__init__.py").write_text("raise RuntimeError('child executed')\n", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "prepared implicit namespace parents"):
                run_worker({"roots": {"ft_regular_parent.app": tmp}, "rules": []})
