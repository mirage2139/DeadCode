"""Contract tests for the product surface and its bundled read-only skill."""
import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import yaml
import flowtrellis
from flowtrellis.cli import main
from deadcode_suite import Analyzer as LegacyAnalyzer


class FlowTrellisTests(unittest.TestCase):
    def invoke(self, args):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            try:
                status = main(args)
            except SystemExit as exc:
                status = exc.code
        return status, out.getvalue()

    def test_product_and_engine_versions_are_distinct(self):
        status, message = self.invoke(["--version"])
        self.assertEqual(status, 0)
        self.assertIn(flowtrellis.__version__, message)
        self.assertIn(flowtrellis.engine_version, message)
        self.assertEqual(self.invoke(["code", "--version"]), (status, message))
        self.assertIs(flowtrellis.Analyzer, LegacyAnalyzer)

    def test_bundled_skill_can_be_copied_standalone(self):
        status, directory = self.invoke(["skill-path"])
        self.assertEqual(status, 0)
        work = Path(directory.strip())
        self.assertEqual(work.name, "flowtrellis")
        text = (work / "SKILL.md").read_text(encoding="utf-8")
        _, fields, instructions = text.split("---", 2)
        metadata = yaml.safe_load(fields)
        self.assertEqual(metadata["name"], work.name)
        self.assertTrue(metadata["description"])
        self.assertIn("--offline", instructions)

    def test_interactive_product_header(self):
        with tempfile.TemporaryDirectory() as root, patch("deadcode_suite.cli.is_terminal", return_value=True):
            status, text = self.invoke(["code", root, "--offline", "--no-animation"])
        self.assertEqual(status, 0)
        self.assertIn("FlowTrellis", text)
        self.assertIn("v" + flowtrellis.__version__, text)

    def test_module_reports_unused_import_without_running_project(self):
        with tempfile.TemporaryDirectory() as root:
            script = Path(root) / "sample.py"
            script.write_text("import os\nraise RuntimeError('must not run')\n", encoding="utf-8")
            status, output = self.invoke(["code", root, "--offline", "--format", "json"])
            report = json.loads(output)
            self.assertEqual(status, 0)
            self.assertTrue(report["complete"])
            self.assertIn("DC101", [item["rule"] for item in report["findings"]])
            self.assertEqual(list(Path(root).iterdir()), [script])
