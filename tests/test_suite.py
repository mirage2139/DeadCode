import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from deadcode_suite import Analyzer, Config
from deadcode_suite.cli import main


class SuiteTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def write(self, name, content):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        return path

    def scan(self, *checks, config=None):
        return Analyzer(self.root, checks=checks, config=config).run()

    def rules(self, *checks, config=None):
        return {f.rule for f in self.scan(*checks, config=config).findings}

    def test_unused_import_and_reachable_code(self):
        self.write("app.py", "import os\nimport sys\nprint(sys.version)\ndef f():\n    return 0\n    print(1)\n")
        report = self.scan("code")
        self.assertEqual({f.rule for f in report.findings} & {"DC101", "DC102"}, {"DC101", "DC102"})
        self.assertEqual(report.findings[0].line, 1)

    def test_future_exports_side_effects_and_string_annotations(self):
        self.write("pkg/__init__.py", "from .core import Thing\n")
        self.write("app.py", 'from __future__ import annotations\nfrom typing import Any as Any\nfrom core import Thing\ndef f(x: "Thing"): pass\n')
        self.assertNotIn("DC101", self.rules("code"))

    def test_complexity_skips_nested_function(self):
        self.write("app.py", "def outer():\n    def inner(x):\n        if x and x > 2: return 1\n")
        report = self.scan("code", config=Config(complexity_threshold=2))
        complexity = [f for f in report.findings if f.rule == "DC103"]
        self.assertEqual(len(complexity), 1)
        self.assertIn("inner", complexity[0].message)

    def test_security_rules_and_aliases(self):
        self.write("app.py", "import subprocess as sp\nfrom pickle import loads as load\nimport hashlib\neval('1')\nsp.run('x', shell=True)\nload(b'x')\nhashlib.md5(b'x')\ntry: pass\nexcept: pass\n")
        self.assertEqual(self.rules("security"), {"DC201", "DC202", "DC203", "DC204", "DC205", "DC210", "DC250", "DC769"})

    def test_security_negative(self):
        self.write("app.py", "import subprocess\nsubprocess.run(['/usr/bin/echo', 'x'], shell=False)\n")
        self.assertEqual(self.rules("security"), set())

    def test_no_execution_and_exclusion(self):
        self.write("app.py", "raise RuntimeError('not executed')\n")
        self.write(".venv/no.py", "this is not valid Python !!!")
        self.write("ignored/no.py", "this is not valid Python !!!")
        report = self.scan("code", config=Config(exclude=("ignored",)))
        self.assertTrue(report.complete)
        self.assertEqual(report.files_analyzed, 1)

    def test_parse_failure(self):
        self.write("bad.py", "x = (")
        report = self.scan("code")
        self.assertFalse(report.complete)
        self.assertEqual(report.errors[0].path, "bad.py")

    def test_config_ignores(self):
        self.write("pyproject.toml", '[tool.deadcode-suite]\nignore=["DC101"]\n')
        self.write("app.py", "import os\n")
        self.assertEqual(self.rules("code"), set())

    def test_invalid_config(self):
        self.write("pyproject.toml", '[tool.deadcode-suite]\ncomplexity_threshold=0\n')
        with self.assertRaises(ValueError):
            Analyzer(self.root)

    def test_dependency_duplicates_and_bounds(self):
        self.write("requirements.txt", "foo>=2\nFoo>=2\nbar\n")
        self.assertEqual(self.rules("dependencies"), {"DC301", "DC302"})

    def test_dependency_marker(self):
        self.write("requirements.txt", 'notinstalled; python_version < "2"\n')
        self.assertEqual(self.rules("dependencies", "env"), set())

    def test_unsupported_requirements_are_incomplete(self):
        self.write("requirements.txt", "-r other.txt\n")
        self.assertFalse(self.scan("dependencies").complete)

    def test_environment_versions(self):
        self.write("pyproject.toml", '[project]\nrequires-python=">=99"\ndependencies=["foo>=2", "bar"]\n')
        from importlib.metadata import PackageNotFoundError
        def installed(name):
            if name == "foo":
                return "1"
            raise PackageNotFoundError(name)
        with patch("deadcode_suite.checks.project.metadata.version", side_effect=installed):
            self.assertEqual(self.rules("env"), {"DC501", "DC502", "DC503"})

    def test_repo_presence_checks(self):
        self.assertEqual(self.rules("repo"), {"DC401", "DC402", "DC403", "DC404"})
        for name in ("README.md", "LICENSE", ".gitignore", "tests/test_app.py"):
            self.write(name, "")
        self.assertEqual(self.rules("repo"), set())

    def test_import_cycles(self):
        self.write("src/demo/__init__.py", "")
        self.write("src/demo/a.py", "from . import b\n")
        self.write("src/demo/b.py", "import demo.a\n")
        self.write("src/demo/c.py", "import demo.a\n")
        report = self.scan("architecture")
        self.assertEqual(len(report.findings), 1)
        self.assertIn("demo.a, demo.b", report.findings[0].message)

    def test_symlink_skipped(self):
        target = self.write("actual.txt", "eval('x')\n")
        try:
            (self.root / "linked.py").symlink_to(target)
        except OSError:
            self.skipTest("symlinks unavailable")
        self.assertEqual(self.scan("security").files_analyzed, 0)

    def test_json_and_exit_codes(self):
        self.write("app.py", "eval('x')\n")
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            self.assertEqual(main(["security", str(self.root), "--format", "json"]), 1)
        data = json.loads(output.getvalue())
        self.assertEqual(data["summary"]["high"], 1)
        self.assertTrue(data["complete"])
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(main(["security", str(self.root), "--fail-on", "never"]), 0)
            self.write("bad.py", "!")
            self.assertEqual(main(["security", str(self.root)]), 2)

    def test_deterministic_reports(self):
        self.write("z.py", "import os\n")
        self.write("a.py", "import sys\n")
        self.assertEqual(self.scan("code").to_dict(), self.scan("code").to_dict())
        self.assertEqual([f.path for f in self.scan("code").findings], ["a.py", "z.py"])


if __name__ == "__main__":
    unittest.main()
