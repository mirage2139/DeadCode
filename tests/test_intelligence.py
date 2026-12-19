import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest

from deadcode_suite import Analyzer, __version__
from deadcode_suite.cli import main
from deadcode_suite.terminal import format_duration


class IntelligenceTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def write(self, name, content):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")

    def scan(self, *checks):
        return Analyzer(self.root, checks=checks).run()

    def test_project_reference_index_and_unused_symbols(self):
        self.write("library.py", """
def used():
    pass
def forgotten_function():
    pass
class Unused:
    pass
class Used:
    pass
@register
def handler():
    pass
def exported():
    pass
__all__ = ["exported"]
""")
        self.write("app.py", "from library import used as other\nimport library\nother()\nlibrary.Used()\n")
        report = self.scan("code")
        findings = [f for f in report.findings if f.rule in {"DC104", "DC105"}]
        self.assertEqual(len(findings), 2)
        self.assertTrue(any("forgotten_function" in f.message for f in findings))
        self.assertTrue(any("Unused" in f.message for f in findings))
        self.assertTrue(all(f.confidence == "low" for f in findings))

    def test_scope_and_captured_names(self):
        self.write("app.py", """
def compute(used, unused):
    captured = used
    unused_local = 1
    _ignored = 0
    def nested():
        return captured
    return nested()
compute(1, 2)
""")
        findings = [f for f in self.scan("code").findings if f.rule in {"DC106", "DC107"}]
        self.assertEqual(len(findings), 2)
        self.assertTrue(any("unused_local" in f.message for f in findings))
        self.assertTrue(any("Parameter not read: unused " in f.message for f in findings))

    def test_dynamic_scope_and_callback_arguments(self):
        self.write("app.py", """
def dynamic(unused):
    local = 1
    return locals()
@decorator
def callback(unused):
    pass
""")
        self.assertFalse(any(f.rule in {"DC106", "DC107"} for f in self.scan("code").findings))

    def test_new_security_patterns(self):
        self.write("app.py", """
import requests
import ssl
requests.get("https://example.invalid", verify=False)
ssl._create_unverified_context()
cursor.execute(f"SELECT * FROM example WHERE id={value}")
api_key = "synthetic-credential-for-testing"
""")
        report = self.scan("security")
        self.assertEqual([f.rule for f in report.findings], ["DC206", "DC225", "DC206", "DC207", "DC208"])
        self.assertNotIn("synthetic-credential-for-testing", json.dumps(report.to_dict()))

    def test_safe_patterns(self):
        self.write("app.py", """
import requests
requests.get("https://example.invalid", verify=True, timeout=5)
cursor.execute("SELECT * FROM example WHERE id=?", (value,))
api_key = os.getenv("KEY")
""")
        self.assertEqual(self.scan("security").findings, ())

    def test_context_hidden_when_credential_found(self):
        self.write("app.py", 'api_key = "synthetic-credential-for-testing"\neval("2+2")\n')
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            self.assertEqual(main(["security", str(self.root), "--plain", "--context"]), 1)
        self.assertNotIn("synthetic-credential-for-testing", output.getvalue())
        self.assertIn("source context withheld", output.getvalue())

    def test_context_from_snapshot(self):
        self.write("app.py", "x = 1\neval('2+2')\n")
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            self.assertEqual(main(["security", str(self.root), "--context", "--plain"]), 1)
        self.assertIn("x = 1", output.getvalue())
        self.assertIn("eval('2+2')", output.getvalue())

    def test_filter_does_not_change_exit_status(self):
        self.write("app.py", "import os\neval('2+2')\n")
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            self.assertEqual(main(["audit", str(self.root), "--format", "json", "--min-severity", "high"]), 1)
        data = json.loads(output.getvalue())
        self.assertGreater(data["hidden_findings"], 0)
        self.assertTrue(all(f["severity"] == "high" for f in data["findings"]))
        # Hidden low finding still trips the threshold.
        self.write("app.py", "import os\n")
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            self.assertEqual(main(["code", str(self.root), "--min-severity", "high", "--fail-on", "low"]), 1)

    def test_duration_and_version(self):
        self.assertEqual(format_duration(.003), "3.0 ms")
        self.assertEqual(format_duration(1.25), "1.25 s")
        output = io.StringIO()
        with contextlib.redirect_stdout(output), self.assertRaises(SystemExit) as exc:
            main(["--version"])
        self.assertEqual(exc.exception.code, 0)
        self.assertEqual(output.getvalue().strip(), __version__)
