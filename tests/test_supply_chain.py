import tempfile
import unittest
from pathlib import Path
from deadcode_suite import Analyzer

class SupplyChainTests(unittest.TestCase):
    def test_lock_provenance(self):
        with tempfile.TemporaryDirectory() as root:
            Path(root, "uv.lock").write_text('[[package]]\nname="example"\nversion="1.0"\nsource={registry="http://example.invalid/simple"}\n[[package]]\nname="other"\nversion="2.0"\nsource={git="https://example.invalid/repo#main"}\n', encoding="utf-8")
            report = Analyzer(root, checks=("security",)).run()
            self.assertTrue(report.complete)
            self.assertEqual({f.rule for f in report.findings}, {"DC700", "DC702"})

    def test_verified_registry(self):
        with tempfile.TemporaryDirectory() as root:
            Path(root, "poetry.lock").write_text('[[package]]\nname="example"\nversion="1.0"\nsource={url="https://example.invalid/simple"}\n', encoding="utf-8")
            self.assertEqual(Analyzer(root, checks=("security",)).run().findings, ())
