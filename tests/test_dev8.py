import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest

from deadcode_suite import Analyzer
from deadcode_suite.benchmark import CASES, run_benchmark
from deadcode_suite.cli import main
from deadcode_suite.environment import select_environment
from deadcode_suite.reporting import load_baseline
from deadcode_suite.profiling import profile_project


class PrecisionTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)
        self.root = self.base / "project"
        self.root.mkdir()

    def write(self, name, text):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        return path

    def rules(self, source):
        self.write("app.py", source)
        report = Analyzer(self.root).taint()
        self.assertTrue(report.complete, report.errors)
        return {f.rule for f in report.findings}

    def test_uv_windows_unicode_and_bom(self):
        self.write(".venv/pyvenv.cfg", "\ufeffhome = C:\\Users\\Тест\\Python314\nimplementation = CPython\nuv = 0.13.8\nversion_info = 3.14.6\ninclude-system-site-packages = false\nprompt = DeadCode\n")
        self.write(".venv/Lib/site-packages/demo-1.dist-info/METADATA", "Name: demo\nVersion: 1.0\n")
        env = select_environment(self.root)
        self.assertEqual(env.python_version, "3.14.6")
        self.assertEqual(env.version("demo"), "1.0")

    def test_tuple_style_version_info(self):
        self.write(".venv/pyvenv.cfg", "version_info=3.14.6.final.0\n")
        self.write(".venv/Lib/site-packages/demo-1.dist-info/METADATA", "Name: demo\nVersion: 1.0\n")
        self.assertEqual(select_environment(self.root).python_version, "3.14.6")

    def test_conflicting_environment_versions(self):
        self.write(".venv/pyvenv.cfg", "version=3.12.1\nversion_info=3.14.6\n")
        with self.assertRaisesRegex(ValueError, "consistent"):
            select_environment(self.root)

    def test_no_baseline_diagnostic(self):
        with self.assertRaisesRegex(ValueError, "Baseline file does not exist"):
            load_baseline(self.base / "missing.json")

    def test_sarif_utf8_exclusive_output(self):
        self.write("тест.py", "eval(input())\n")
        path = self.base / "report.sarif"
        args = ["security", str(self.root), "--format", "sarif", "--output", str(path)]
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(main(args), 1)
            raw = path.read_bytes()
            self.assertFalse(raw.startswith((b"\xff\xfe", b"\xef\xbb\xbf")))
            self.assertEqual(json.loads(raw.decode("utf-8"))["version"], "2.1.0")
            self.assertEqual(main(args), 2)
            self.assertEqual(path.read_bytes(), raw)

    def test_disk_cache_cross_process_equivalent_and_dependency_invalidation(self):
        self.write("helper.py", "def get(): return input()\n")
        self.write("app.py", "from helper import get\neval(get())\n")
        directory = self.base / "cache"
        a = Analyzer(self.root, cache_dir=directory)
        first = a.taint()
        self.assertFalse(a.disk_cache.hit)
        b = Analyzer(self.root, cache_dir=directory)
        self.assertEqual(first, b.taint())
        self.assertTrue(b.disk_cache.hit)
        self.write("helper.py", "def get(): return 'safe'\n")
        self.assertFalse(b.taint().findings)
        self.assertFalse(b.disk_cache.hit)
        b.disk_cache.path.write_text("not JSON")
        self.assertFalse(b.taint().findings)
        self.assertFalse(b.disk_cache.hit)
        self.write("helper.py", "!")
        self.assertFalse(b.taint().complete)
        self.assertFalse(Analyzer(self.root, cache_dir=directory).taint().complete)

    def test_disk_cache_outside_scan_root(self):
        with self.assertRaises(ValueError):
            Analyzer(self.root, cache_dir=self.root / "cache")
        self.assertFalse((self.root / "cache").exists())

    def test_callback_context_isolation(self):
        source = "def sink(x): eval(x)\ndef safe(x): return 'safe'\ndef apply(fn,x): return fn(x)\napply(sink,'safe')\napply(safe,input())\n"
        self.assertEqual(self.rules(source), set())
        self.assertEqual(self.rules(source + "apply(sink,input())\n"), {"DC211"})

    def test_callback_alias_rebound(self):
        self.assertEqual(self.rules("def sink(v): eval(v)\ndef safe(v): pass\nf=sink\nf=safe\nf(input())\n"), set())

    def test_constant_and_boolean_path(self):
        source = "flag=bool(input())\nif flag:\n    raise SystemExit\nif flag:\n    eval(input())\n"
        self.assertEqual(self.rules(source), set())
        self.assertEqual(self.rules(source.replace("if flag:\n    eval", "if not flag:\n    eval")), {"DC211"})

    def test_deferred_import_cycle_classification(self):
        self.write("a.py", "def f():\n    import b\n")
        self.write("b.py", "import a\n")
        report = Analyzer(self.root, checks=["architecture"]).run()
        self.assertEqual([(f.rule, f.severity) for f in report.findings], [("DC601", "low")])
        self.write("a.py", "import b\n")
        self.assertEqual(Analyzer(self.root, checks=["architecture"]).run().findings[0].severity, "medium")

    def test_comprehension_binding_not_unused(self):
        self.write("a.py", "def f(items):\n    used=1\n    unused=3\n    return [used*x for x in items]\n")
        report = Analyzer(self.root, checks=["code"]).run()
        self.assertEqual([f.message for f in report.findings if f.rule == "DC106"], ["Local variable not read: unused (f)"])

    def test_graph_local_import_and_alias(self):
        self.write("helper.py", "def target(): pass\n")
        self.write("app.py", "def main():\n    from helper import target as t\n    alias=t\n    alias()\n    import os as o\n    o.getenv('Q')\n")
        graph, errors = Analyzer(self.root).graph()
        self.assertFalse(errors)
        self.assertIn(("app:main", "helper:target", "call"), {(e.caller, e.callee, e.kind) for e in graph.edges})
        self.assertEqual(graph.external_calls, 1)
        self.assertEqual(graph.dynamic_calls, 0)

    def test_profile_cold_warm(self):
        self.write("app.py", "x=1\n")
        p = profile_project(self.root, repeat=2, incremental=True, timing_only=True)
        self.assertEqual(p["cold_ms"], p["samples_ms"][0])
        self.assertEqual(p["warm_median_ms"], p["samples_ms"][1])
        self.assertIsNone(p["python_peak_bytes"])

    def test_corpus_size_and_unique_names(self):
        self.assertGreaterEqual(len(CASES), 100)
        self.assertEqual(len({case[0] for case in CASES}), len(CASES))
        self.assertTrue(all(c["pass"] for c in run_benchmark()["cases"]))
