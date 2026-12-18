import contextlib
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from deadcode_suite import Analyzer
from deadcode_suite.cli import main
from deadcode_suite.model import Finding, Report, ScanError
from deadcode_suite.terminal import Terminal, safe_text, Spinner


class TTY(io.StringIO):
    def isatty(self):
        return True


class TerminalTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        (self.root / "sample.py").write_text("import os\neval('2+2')\n", encoding="utf-8")

    def invoke(self, *args, tty=True):
        stream = TTY() if tty else io.StringIO()
        with contextlib.redirect_stdout(stream), patch("deadcode_suite.cli.virtual_terminal") as vt:
            vt.return_value = contextlib.nullcontext(True)
            with patch.dict(os.environ, {"TERM": "xterm", "NO_COLOR": ""}):
                code = main(list(args))
        return code, stream.getvalue()

    def test_interactive_compact_and_verbose(self):
        args = ["audit", str(self.root), "--no-animation"]
        code, result = self.invoke(*args)
        self.assertEqual(code, 1)
        self.assertIn("HIGH  (1)", result)
        self.assertIn("DC101", result)
        self.assertIn("THRESHOLD EXCEEDED", result)
        self.assertNotIn("Fix:", result)
        self.assertNotIn("\x1b", result)
        _, verbose = self.invoke(*args, "--verbose")
        self.assertIn("Fix:", verbose)

    def test_json_is_never_decorated(self):
        code, output = self.invoke("security", str(self.root), "--format", "json")
        self.assertEqual(code, 1)
        self.assertEqual(json.loads(output)["summary"]["high"], 1)
        self.assertNotIn("\x1b", output)

    def test_plain_and_redirect(self):
        args = ["security", str(self.root)]
        _, plain = self.invoke(*args, "--plain")
        _, redirected = self.invoke(*args, tty=False)
        self.assertEqual(plain, redirected)
        self.assertIn('[HIGH] DC201', plain)

    def test_stage_callbacks(self):
        stages = []
        Analyzer(self.root, checks=["code"]).run(on_stage=stages.append)
        self.assertEqual(stages, ["Discovering and parsing Python files", "Analyzing code quality", "Indexing names and lexical scopes", "Preparing report"])

    def test_narrow_output_and_sanitized_control_chars(self):
        stream = io.StringIO()
        terminal = Terminal(stream, colors=False, animate=False, width=30)
        terminal.header("test", "target", "audit")
        report = Report(("code",), 1, (Finding("DC101", "code", "low", "evil\x1b.py", 1,
                                             "test\nmessage", "fix"),),
                        (ScanError("test.py", "bad"),))
        terminal.report(report, 0.1, 2, verbose=True)
        text = stream.getvalue()
        self.assertIn("DEADCODE", text)
        self.assertIn("INCOMPLETE", text)
        self.assertIn(r"evil\x1b.py", text)
        self.assertNotIn("\x1b", text)
        self.assertEqual(safe_text("a\rb"), r"a\rb")
        self.assertTrue(all(len(line) <= 30 for line in text.splitlines()))

    def test_spinner_cleanup_even_if_interrupted(self):
        stream = io.StringIO()
        spinner = Spinner(stream, 80, enabled=True)
        with self.assertRaises(KeyboardInterrupt):
            with spinner:
                spinner.update("Testing")
                raise KeyboardInterrupt
        self.assertFalse(spinner.thread.is_alive())
        self.assertTrue(stream.getvalue().endswith("\r\x1b[2K"))

    def test_duplicate_dependency_does_not_duplicate_environment_finding(self):
        (self.root / "requirements.txt").write_text("missing-pkg\nMissing_Pkg\n", encoding="utf-8")
        from importlib.metadata import PackageNotFoundError
        with patch("deadcode_suite.checks.project.metadata.version", side_effect=PackageNotFoundError):
            report = Analyzer(self.root, checks=["dependencies", "env"]).run()
        self.assertEqual([f.rule for f in report.findings], ["DC302", "DC502", "DC301"])

    def test_dynamic_access_downgrades_import_confidence(self):
        report = Analyzer(self.root, checks=["code"]).run()
        self.assertEqual(len(report.findings), 1)
        self.assertEqual(report.findings[0].rule, "DC101")
        self.assertEqual(report.findings[0].confidence, "low")
