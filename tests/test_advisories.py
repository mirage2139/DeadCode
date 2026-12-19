import json
import tempfile
import unittest
from pathlib import Path
from deadcode_suite import Analyzer

class AdvisoryTests(unittest.TestCase):
    def test_locked_versions(self):
        with tempfile.TemporaryDirectory() as root:
            Path(root, "deadcode-advisories.json").write_text(json.dumps({"schema_version": 1, "advisories": [{"package": "Example_Pkg", "id": "OSV-TEST-1", "affected": ">=1,<2"}]}), encoding="utf-8")
            Path(root, "uv.lock").write_text('[[package]]\nname="example-pkg"\nversion="1.5"\n[[package]]\nname="example-pkg"\nversion="2.0"\n', encoding="utf-8")
            report = Analyzer(root, checks=("security",)).run()
            self.assertTrue(report.complete)
            self.assertEqual([f.rule for f in report.findings], ["DC703"])
            self.assertIn("1.5", report.findings[0].message)
