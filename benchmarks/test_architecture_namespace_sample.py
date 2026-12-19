"""Optional Matplotlib namespace comparison and independently labeled paths."""
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path
import tempfile
import unittest

from architecture_external_sample import prepare
from architecture_grimp_sample import GRIMP_VERSION
from architecture_namespace_sample import DIST, EXPLICIT_BASE, PORTIONS, VERSION, WITNESSES, run
from flowtrellis.architecture import architecture_report


class MatplotlibNamespaceSample(unittest.TestCase):
    def test_real_namespace_paths_and_single_reported_reference_difference(self):
        try:
            if version("matplotlib") != VERSION or version("grimp") != GRIMP_VERSION:
                self.skipTest("pinned Matplotlib and Grimp wheels required")
        except PackageNotFoundError:
            self.skipTest("optional Matplotlib or Grimp wheel absent")
        with tempfile.TemporaryDirectory() as tmp:
            result = run(Path(tmp))
        self.assertTrue(result["passed"])
        self.assertFalse(result["differential"]["exact_match"])
        self.assertEqual(result["differential"]["located_import_sites"]["flowtrellis_only"], [EXPLICIT_BASE])
        self.assertEqual(result["differential"]["located_import_sites"]["grimp_only"], [])
        self.assertEqual(set(c["id"] for c in result["controls"] if c["match"]), set(WITNESSES))

    def test_matplotlib_difference_distinguishes_explicit_base_and_child_candidate(self):
        try:
            if version(DIST) != VERSION:
                self.skipTest("pinned Matplotlib wheel required")
        except PackageNotFoundError:
            self.skipTest("optional Matplotlib wheel absent")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name, prefix in PORTIONS.items():
                prepare(root, DIST, VERSION, name, prefix, exclude_tests=True)
            result = architecture_report(root, source_roots=tuple(PORTIONS.values()),
                                         include_import_evidence=True)
        rows = {}
        for record in result["import_evidence"]["edges"]:
            edge = result["edges"][record["edge_index"]]
            if edge["source"] == EXPLICIT_BASE[0] and edge["line"] == EXPLICIT_BASE[2]:
                rows[edge["target"]] = record
        self.assertEqual(set(rows), {EXPLICIT_BASE[1], EXPLICIT_BASE[1] + ".mpl_axes"})
        base = rows[EXPLICIT_BASE[1]]
        self.assertEqual((base["basis"], base["origins"][0]["kind"]), ("direct-or-base", "from-base"))
        child = rows[EXPLICIT_BASE[1] + ".mpl_axes"]
        self.assertEqual((child["basis"], child["origins"][0]["kind"], child["origins"][0]["member"]),
                         ("child-candidate-only", "from-child-candidate", "mpl_axes"))
