import contextlib
import io
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

from deadcode_suite import Analyzer, baseline_data, apply_baseline, to_sarif
from deadcode_suite.cli import main
from deadcode_suite.reporting import changed_paths, filter_paths, write_baseline
from deadcode_suite.profiling import profile_project


class Dev7Tests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)

    def write(self, source, name="app.py"):
        (self.root / name).write_text(source, encoding="utf-8")

    def taint(self):
        report = Analyzer(self.root).taint()
        self.assertTrue(report.complete, report.errors)
        return report.findings

    def test_incremental_edit_same_mtime_and_delete(self):
        self.write("eval(input())\n")
        a = Analyzer(self.root, checks=["security"], incremental=True)
        self.assertEqual(len(a.run().findings), 2)
        a.run()
        self.assertEqual(a.cache.stats()["hits"], 1)
        import os
        path = self.root / "app.py"
        stat = path.stat()
        self.write("eval('1234')\n")
        os.utime(path, ns=(stat.st_atime_ns, stat.st_mtime_ns))
        self.assertEqual({f.rule for f in a.run().findings}, {"DC201"})
        self.assertEqual(a.cache.stats()["misses"], 1)
        path.unlink()
        self.assertEqual(a.run().findings, ())
        self.assertEqual(a.cache.stats()["entries"], 0)

    def test_incremental_interfile_invalidation(self):
        self.write("def get():\n    return input()\n", "helper.py")
        self.write("from helper import get\neval(get())\n")
        a = Analyzer(self.root, checks=["security"], incremental=True)
        self.assertIn("DC211", [f.rule for f in a.run().findings])
        self.write("def get():\n    return 'safe'\n", "helper.py")
        self.assertNotIn("DC211", [f.rule for f in a.run().findings])
        self.assertEqual(a.cache.stats()["hits"], 1)
        self.assertEqual(a.run().to_dict(), Analyzer(self.root, checks=["security"]).run().to_dict())

    def test_cache_callback_isolation(self):
        self.write("eval(input())\n")
        a = Analyzer(self.root, checks=["security"], incremental=True)
        a.run(on_source=lambda source: source.tree.body.clear())
        self.assertIn("DC211", [f.rule for f in a.run().findings])

    def test_incremental_parse_failure(self):
        self.write("eval(input())\n")
        a = Analyzer(self.root, incremental=True)
        self.assertTrue(a.run().complete)
        self.write("eval(\n")
        self.assertFalse(a.run().complete)
        self.assertEqual(a.cache.stats()["entries"], 0)

    @unittest.skipUnless(shutil.which("git"), "git is not installed")
    def test_git_diff_and_trace_filter(self):
        def git(*args):
            subprocess.run(["git", "-C", str(self.root), *args], check=True, capture_output=True)
        git("init")
        git("config", "user.email", "test@example.invalid")
        git("config", "user.name", "Regression")
        self.write("def get():\n    return 'safe'\n", "helper.py")
        self.write("from helper import get\neval(get())\n")
        git("add", ".")
        git("commit", "-m", "fixture")
        self.write("def get():\n    return input()\n", "helper.py")
        self.write("x=1\n", "new file.py")
        paths = changed_paths(self.root)
        self.assertEqual(paths, {"helper.py", "new file.py"})
        a = Analyzer(self.root, checks=["security"])
        self.assertEqual({f.rule for f in a.diff().findings}, {"DC211"})
        self.assertEqual(filter_paths(a.run(), set()).findings, ())
        with self.assertRaises(ValueError):
            changed_paths(self.root, "--help")

    def test_baseline_counts_and_line_shift(self):
        self.write("eval(input())\n")
        a = Analyzer(self.root, checks=["security"])
        baseline = baseline_data(a.run())
        self.write("\n\neval(input())\n")
        self.assertEqual(apply_baseline(a.run(), baseline).findings, ())
        self.write("\n\neval(input())\neval(input())\n")
        self.assertEqual(len(apply_baseline(a.run(), baseline).findings), 2)
        path = self.root / "baseline.json"
        write_baseline(a.run(), path)
        with self.assertRaises(FileExistsError):
            write_baseline(a.run(), path)
        with self.assertRaises(ValueError):
            apply_baseline(a.run(), {"schema": 1})

    def test_sarif_trace_and_cli(self):
        self.write("eval(input())\n", "space file.py")
        self.write("eval(input())\n")
        report = Analyzer(self.root, checks=["security"]).run()
        sarif = to_sarif(report)
        self.assertEqual(sarif["version"], "2.1.0")
        results = sarif["runs"][0]["results"]
        self.assertTrue(any("codeFlows" in f for f in results))
        self.assertTrue(any("space%20file.py" == f["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] for f in results))
        stream = io.StringIO()
        with contextlib.redirect_stdout(stream):
            self.assertEqual(main(["security", str(self.root), "--format", "sarif"]), 1)
        self.assertEqual(json.loads(stream.getvalue())["version"], "2.1.0")

    def test_c3_diamond(self):
        self.write("class A:\n    def run(self,x):\n        eval(x)\nclass B(A):\n    pass\nclass C(A):\n    def run(self,x):\n        return x\nclass D(B,C):\n    pass\nD().run(input())\n")
        self.assertEqual(self.taint(), ())
        self.write("class A:\n    def run(self,x):\n        return x\nclass B(A):\n    pass\nclass C(A):\n    def run(self,x):\n        eval(x)\nclass D(B,C):\n    pass\nD().run(input())\n")
        item, = self.taint()
        self.assertEqual(item.line, 8)
        graph, errors = Analyzer(self.root).graph()
        self.assertFalse(errors)
        self.assertIn("app.C:run", graph.roots)

    def test_factory_return_and_identity(self):
        self.write("class R:\n    def run(self,x):\n        eval(x)\ndef factory():\n    return R()\ndef identity(x):\n    return x\na=identity(factory())\na.run(input())\n")
        item, = self.taint()
        self.assertEqual(item.line, 3)

    def test_factory_returned_heap(self):
        self.write("class R:\n    def run(self):\n        eval(self.x)\ndef factory():\n    a=R()\n    a.x=input()\n    return a\na=factory()\na.run()\n")
        self.assertEqual(len(self.taint()), 1)

    def test_parameter_heap_mutation(self):
        self.write("class R:\n    def run(self):\n        eval(self.x)\ndef fill(a,x):\n    a.x=x\nr=R()\nfill(r,input())\nr.run()\n")
        self.assertEqual(len(self.taint()), 1)
        self.write("class R:\n    def run(self):\n        eval(self.x)\ndef fill(a,x):\n    a.x=x\nr=R()\ns=R()\nfill(s,input())\nr.run()\n")
        self.assertEqual(self.taint(), ())

    def test_field_passed_to_function(self):
        self.write("class R:\n    pass\ndef run(o):\n    eval(o.x)\na=R()\na.x=input()\nrun(a)\n")
        self.assertEqual(len(self.taint()), 1)

    def test_alias_trace_and_receiver_binding(self):
        self.write("class R:\n    def run(self):\n        eval(self.x)\na=R()\nb=a\nb.x=input()\na.run()\n")
        item, = self.taint()
        self.assertTrue(any("alias binding" in s.label for s in item.trace))
        self.assertTrue(any("receiver binding" in s.label for s in item.trace))

    def test_call_classification(self):
        self.write("import os\nprint(1)\nos.getenv('x')\nunknown()\n")
        graph, errors = Analyzer(self.root).graph()
        self.assertFalse(errors)
        self.assertEqual((graph.builtin_calls, graph.external_calls, graph.dynamic_calls), (1, 1, 1))
        self.assertEqual(graph.unresolved_calls, 3)

    def test_long_summary_chain(self):
        parts = ["def f0():\n    return input()\n"]
        for i in range(1, 24):
            parts.append(f"def f{i}():\n    return f{i-1}()\n")
        self.write("".join(parts) + "eval(f23())\n")
        self.assertEqual(len(self.taint()), 1)

    def test_baseline_refuses_incomplete(self):
        self.write("invalid(\n")
        report = Analyzer(self.root).run()
        self.assertFalse(report.complete)
        with self.assertRaises(ValueError):
            baseline_data(report)

    def test_self_return_alias(self):
        self.write("class R:\n    def chain(self):\n        return self\n    def run(self):\n        eval(self.x)\na=R()\na.x=input()\na.chain().run()\n")
        self.assertEqual(len(self.taint()), 1)

    def test_profile_warm(self):
        self.write("x=1\n")
        p = profile_project(self.root, repeat=2, incremental=True)
        self.assertEqual(p["cache"]["hits"], 1)
        self.assertGreater(p["ast_nodes"], 0)
        self.assertAlmostEqual(sum(p["stage_percent"].values()), 100)
