import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest

from deadcode_suite import Analyzer
from deadcode_suite.benchmark import run_benchmark
from deadcode_suite.cli import main
from deadcode_suite.terminal import Terminal


class Dev5Tests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)

    def write(self, source, name="app.py"):
        (self.root / name).write_text(source, encoding="utf-8")

    def findings(self):
        report = Analyzer(self.root).taint()
        self.assertTrue(report.complete, report.errors)
        return {(f.rule, f.line) for f in report.findings}

    def test_handler_else_and_finally(self):
        self.write("try:\n    raise ValueError()\nexcept ValueError:\n    eval(input())\nelse:\n    eval(input())\nfinally:\n    eval(input())\n")
        self.assertEqual(self.findings(), {("DC211", 4), ("DC211", 8)})
        graphs, errors = Analyzer(self.root).flow()
        self.assertFalse(errors)
        graph, = graphs
        self.assertTrue(any(e["kind"] == "handler" for e in graph["edges"]))
        self.assertFalse(any(b["reachable"] for b in graph["blocks"] if b["line"] == 6))

    def test_return_through_finally_no_fallthrough(self):
        self.write("def f():\n    try:\n        return 1\n    finally:\n        eval(input())\n    eval(input())\nf()\n")
        self.assertEqual(self.findings(), {("DC211", 5)})

    def test_loop_break_through_finally(self):
        self.write("while True:\n    try:\n        break\n    finally:\n        x=input()\neval(x)\n")
        self.assertEqual(self.findings(), {("DC211", 6)})

    def test_exception_preassignment_state(self):
        self.write("x=input()\ntry:\n    x='safe'\nexcept Exception:\n    eval(x)\n")
        self.assertEqual(self.findings(), {("DC211", 5)})

    def test_constructor_and_receiver_field(self):
        self.write("class Runner:\n    def __init__(self, value):\n        self.value=value\n    def run(self):\n        eval(self.value)\nr=Runner(input())\nr.run()\n")
        self.assertEqual(self.findings(), {("DC211", 5)})
        self.write("class Runner:\n    def __init__(self, value):\n        self.value=value\n    def run(self):\n        eval(self.value)\nr=Runner('safe')\nr.run()\n")
        self.assertEqual(self.findings(), set())

    def test_method_setter_and_self_call(self):
        self.write("class Runner:\n    def set(self, x):\n        self.value=x\n    def run(self):\n        self.inner()\n    def inner(self):\n        eval(self.value)\nr=Runner()\nr.set(input())\nr.run()\n")
        self.assertEqual(self.findings(), {("DC211", 7)})

    def test_instance_overwrite_and_shadow(self):
        self.write("class Runner:\n    def run(self, value):\n        eval(value)\nr=Runner()\nr.run('safe')\nr=object()\nr.run(input())\n")
        self.assertEqual(self.findings(), set())

    def test_cross_module_method(self):
        self.write("class Runner:\n    def run(self, value):\n        eval(value)\n", "helper.py")
        self.write("from helper import Runner as R\nr=R()\nr.run(input())\n")
        self.assertTrue(any(f.path == "helper.py" and f.trace[0].path == "app.py" for f in Analyzer(self.root).taint().findings))

    def test_source_models_and_shadow(self):
        self.write("import os\nimport sys\nfrom flask import request as req\neval(os.environ['X'])\neval(sys.argv[1])\neval(req.form.get('x'))\n")
        self.assertEqual(self.findings(), {("DC211", 4), ("DC211", 5), ("DC211", 6)})
        self.write("class Fake:\n    def getenv(self, key):\n        return 'safe'\nos=Fake()\neval(os.getenv('x'))\n")
        self.assertEqual(self.findings(), set())

    def test_sql_parameterization_and_numeric_scope(self):
        self.write("db.execute('SELECT ?', (input(),))\ndb.execute('SELECT '+input())\nx=int(input())\ndb.execute(f'SELECT {x}')\nopen(str(x))\n")
        self.assertEqual(self.findings(), {("DC212", 2), ("DC213", 5)})

    def test_numeric_unknown_call_and_branch(self):
        self.write("def transform(x):\n    return unknown(x)\nx=int(input())\ndb.execute(f'SELECT {transform(x)}')\nif flag:\n    x=input()\ndb.execute(f'SELECT {x}')\n")
        self.assertEqual(self.findings(), {("DC212", 4), ("DC212", 7)})

    def test_numeric_across_parameter(self):
        self.write("def run(x):\n    db.execute(f'SELECT {x}')\nrun(int(input()))\n")
        self.assertEqual(self.findings(), set())

    def test_correlated_raw_counts_and_render(self):
        self.write("eval(input())\ntry:\n    pass\nexcept:\n    pass\n")
        report = Analyzer(self.root, checks=["security"]).run()
        self.assertEqual(len(report.findings), 4)
        self.assertEqual(len(report.correlated()), 2)
        self.assertEqual(len(report.to_dict()["findings"]), 4)
        stream = io.StringIO()
        Terminal(stream, colors=False, width=100).report(report, 0, 1, verbose=True)
        self.assertIn("+ DC201", stream.getvalue())
        self.assertIn("2 displayed groups", stream.getvalue())

    def test_compact_flow_and_plain(self):
        self.write("x=1\nif x:\n    x=2\nprint(x)\n")
        graphs, _ = Analyzer(self.root).flow()
        lines = [b["line"] for b in graphs[0]["blocks"] if b["id"] > 1]
        self.assertEqual(lines, sorted(lines))
        outputs = []
        for args in ([], ["-v"], ["--plain"]):
            stream = io.StringIO()
            with contextlib.redirect_stdout(stream):
                self.assertEqual(main(["flow", str(self.root), *args]), 0)
            outputs.append(stream.getvalue())
        self.assertIn("true -> B", outputs[0])
        self.assertNotIn("-> use B", outputs[0])
        self.assertIn("-> use B", outputs[1])
        self.assertIn("--true-->", outputs[2])

    def test_benchmark(self):
        result = run_benchmark()
        self.assertEqual(result["errors"], 0)
        self.assertEqual(result["fp"], 0)
        self.assertEqual(result["fn"], 0)
        self.assertGreater(result["tp"], 0)
        stream = io.StringIO()
        with contextlib.redirect_stdout(stream):
            self.assertEqual(main(["benchmark", "--format", "json"]), 0)
        self.assertTrue(all(c["pass"] for c in json.loads(stream.getvalue())["cases"]))
