import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from deadcode_suite import Analyzer, Config
from deadcode_suite.cli import main
from deadcode_suite.environment import select_environment


class GraphEnvTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)

    def write(self, name, text):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")

    def graph(self, entries=()):
        graph, errors = Analyzer(self.root, entry_points=entries).graph()
        self.assertEqual(errors, ())
        return graph

    def test_dead_chain_and_opt_in(self):
        self.write("app.py", "def calculate(): pass\ndef wrapper(): calculate()\ndef entry(): pass\n")
        g = self.graph()
        self.assertIn(("app:wrapper", "app:calculate", "call"), [(e.caller, e.callee, e.kind) for e in g.edges])
        self.assertEqual(set(g.unreachable), {"app:calculate", "app:wrapper", "app:entry"})
        default = Analyzer(self.root, checks=["code"]).run()
        self.assertFalse(any(f.rule == "DC108" for f in default.findings))
        closed = Analyzer(self.root, checks=["code"], closed_world=True, entry_points=["app:entry"]).run()
        self.assertEqual({f.message for f in closed.findings if f.rule == "DC108"},
                         {"No modeled path from graph roots to app:calculate.", "No modeled path from graph roots to app:wrapper."})
        self.assertFalse(any(f.rule == "DC104" for f in closed.findings))

    def test_cross_module_alias_and_recursive_graph(self):
        self.write("src/demo/__init__.py", "")
        self.write("src/demo/a.py", "from .b import helper as h\ndef run(): h()\n")
        self.write("src/demo/b.py", "from . import a\ndef helper(): a.run()\n")
        self.assertEqual(set(self.graph(["demo.a:run"]).reachable), {"demo.a:run", "demo.b:helper"})
        self.assertEqual(len(self.graph().edges), 2)

    def test_shadowed_name_not_resolved(self):
        self.write("app.py", "def leaf(): pass\ndef entry(leaf): leaf()\n")
        graph = self.graph(["app:entry"])
        self.assertIn("app:leaf", graph.unreachable)
        self.assertEqual(graph.edges, ())

    def test_module_roots_callback_reference_and_exports(self):
        self.write("app.py", """
def called(): pass
def callback(): pass
def exported(): pass
@register
def decorated(): pass
__all__ = ["exported"]
called()
register(callback)
""")
        graph = self.graph()
        self.assertEqual(set(graph.roots), {"app:called", "app:callback", "app:exported", "app:decorated"})
        self.assertEqual(graph.unreachable, ())

    def test_rebound_global_not_resolved(self):
        self.write("app.py", "def leaf(): pass\nleaf = external\ndef entry(): leaf()\n")
        graph = self.graph(["app:entry"])
        self.assertEqual(graph.edges, ())

    def test_config_entry_and_validation(self):
        self.write("app.py", "def run(): pass\n")
        self.write("pyproject.toml", '[tool.deadcode-suite]\nentry_points=["app:run"]\n')
        self.assertEqual(self.graph().roots, ("app:run",))
        with self.assertRaises(ValueError):
            self.graph(["app:missing"])

    def test_graph_cli_and_incomplete(self):
        self.write("app.py", "def main(): pass\n")
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            self.assertEqual(main(["graph", str(self.root), "--entry-point", "app:main", "--format", "json"]), 0)
        self.assertEqual(json.loads(output.getvalue())["reachable"], ["app:main"])
        self.write("bad.py", "!")
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(main(["graph", str(self.root), "--format", "json"]), 2)

    def make_env(self, name=".venv", *, windows=True):
        self.write(f"{name}/pyvenv.cfg", "version = 3.11.9\ninclude-system-site-packages = false\n")
        site = f"{name}/Lib/site-packages" if windows else f"{name}/lib/python3.11/site-packages"
        self.write(f"{site}/sample-1.0.dist-info/METADATA", "Metadata-Version: 2.1\nName: Sample\nVersion: 1.0\n")
        return site

    def test_windows_venv_metadata_and_marker(self):
        site = self.make_env()
        self.write("pyproject.toml", '[project]\nrequires-python=">=3.12"\ndependencies=["sample>=2", "missing; python_version < \'3.12\'"]\n')
        self.write(f"{site}/malicious.py", "raise RuntimeError('must never import')")
        with patch("deadcode_suite.environment.metadata.version", side_effect=AssertionError("active metadata consulted")):
            report = Analyzer(self.root, checks=["env"]).run()
        self.assertTrue(report.complete)
        self.assertEqual({f.rule for f in report.findings}, {"DC501", "DC502", "DC503", "DC504"})
        self.assertEqual(select_environment(self.root).version("SAMPLE"), "1.0")
        self.assertEqual(Analyzer(self.root, checks=["code"]).run().files_analyzed, 0)

    def test_unix_venv_and_ambiguity(self):
        self.make_env(windows=False)
        self.assertEqual(select_environment(self.root).python_version, "3.11.9")
        self.make_env("venv")
        self.assertFalse(Analyzer(self.root, checks=["env"]).run().complete)
        self.assertTrue(Analyzer(self.root, checks=["env"], environment="venv").run().complete)
        self.assertIsNone(select_environment(self.root, "active").packages)

    def test_unsupported_system_site_packages(self):
        self.make_env()
        self.write(".venv/pyvenv.cfg", "version=3.11.9\ninclude-system-site-packages=true\n")
        self.assertFalse(Analyzer(self.root, checks=["env"]).run().complete)

    def test_unsafe_venv_outside_root(self):
        self.assertFalse(Analyzer(self.root, checks=["env"], environment="..").run().complete)

    def test_secret_hash_and_exception_suppression(self):
        self.write("app.py", "import hashlib\nhashlib.md5(password.encode())\nhashlib.md5(b'cache')\ntry: pass\nexcept Exception: pass\n")
        report = Analyzer(self.root, checks=["security"]).run()
        self.assertEqual({f.rule for f in report.findings}, {"DC204", "DC209", "DC210"})

    def test_filtered_summary_has_full_totals(self):
        self.write("app.py", "import os\neval('2+2')\n")
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            self.assertEqual(main(["code", str(self.root), "--min-severity", "high", "--format", "json"]), 0)
        data = json.loads(output.getvalue())
        self.assertEqual(data["summary"]["low"], 0)
        self.assertEqual(data["total_summary"]["low"], 1)
