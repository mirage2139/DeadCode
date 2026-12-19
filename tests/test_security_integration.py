import tempfile
import unittest
from pathlib import Path
from deadcode_suite import Analyzer

class SecurityIntegrationTests(unittest.TestCase):
    def scan(self, code):
        with tempfile.TemporaryDirectory() as root:
            Path(root, "app.py").write_text(code, encoding="utf-8")
            report = Analyzer(root, checks=("security",)).run()
            self.assertTrue(report.complete)
            return [f.rule for f in report.findings]

    def test_tls_specific_rule_not_duplicated(self):
        self.assertEqual(self.scan("import httpx\nhttpx.Client(verify=False)\n"), ["DC271"])

    def test_assert_in_test_and_application(self):
        self.assertEqual(self.scan("def test_example():\n    assert True\ndef enforce(ok):\n    assert ok\n"), ["DC252"])

    def test_silent_continue(self):
        self.assertIn("DC707", self.scan("for item in []:\n    try:\n        work(item)\n    except ValueError:\n        continue\n"))
        self.assertNotIn("DC707", self.scan("for item in []:\n    try:\n        work(item)\n    except ValueError:\n        log_error()\n        continue\n"))

    def test_mako_template_review(self):
        for code in (
            "from mako.template import Template\nTemplate('hello')\n",
            "import mako.template as mt\nmt.Template('hello')\n",
        ):
            with self.subTest(code=code):
                self.assertIn("DC708", self.scan(code))
        self.assertNotIn("DC708", self.scan("from string import Template\nTemplate('hello')\n"))

    def test_shared_temporary_path(self):
        for path in ("/tmp/file", "/var/tmp/file", "/dev/shm/file"):
            self.assertIn("DC709", self.scan("path = " + repr(path)))
        for path in ("/tmpfiles/file", "/var/tmpbackup", "/home/user/tmp/file"):
            self.assertNotIn("DC709", self.scan("path = " + repr(path)))
        self.assertNotIn("DC709", self.scan("import tempfile\ntempfile.TemporaryDirectory()\n"))
