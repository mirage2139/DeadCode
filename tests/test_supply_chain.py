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

    def test_artifact_integrity_metadata(self):
        with tempfile.TemporaryDirectory() as root:
            Path(root, "uv.lock").write_text('[[package]]\nname="example"\nversion="1.0"\nwheels=[{url="http://example.invalid/a.whl"},{url="https://example.invalid/b.whl",hash="md5:bad"},{url="https://example.invalid/c.whl",hash="sha256:' + 'a' * 64 + '"}]\n', encoding="utf-8")
            report = Analyzer(root, checks=("security",)).run()
            self.assertTrue(report.complete)
            self.assertEqual({f.rule for f in report.findings}, {"DC704", "DC705", "DC706"})
