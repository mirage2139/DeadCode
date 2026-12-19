import tempfile
import unittest
from pathlib import Path
from deadcode_suite import Analyzer

class InfrastructureTests(unittest.TestCase):
    def test_dockerfile(self):
        with tempfile.TemporaryDirectory() as root:
            Path(root, "Dockerfile").write_text("FROM python:latest\nUSER root\nADD https://example.invalid/a /tmp/a\nRUN curl https://example.invalid/a | sh\n", encoding="utf-8")
            report = Analyzer(root, checks=("security",)).run()
            self.assertTrue(report.complete)
            self.assertEqual({f.rule for f in report.findings}, {"DC710", "DC711", "DC712", "DC713"})

    def test_safe_dockerfile(self):
        with tempfile.TemporaryDirectory() as root:
            Path(root, "Dockerfile").write_text("FROM python:3.12\nUSER 1000\nCOPY app.py /app/\n", encoding="utf-8")
            self.assertEqual(Analyzer(root, checks=("security",)).run().findings, ())
