"""Optional Matplotlib namespace comparison and independently labeled paths."""
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path
import tempfile
import unittest

from architecture_grimp_sample import GRIMP_VERSION
from architecture_namespace_sample import EXPLICIT_BASE, VERSION, WITNESSES, run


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
