import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest

from deadcode_suite import Analyzer
from deadcode_suite.cli import main


class FlowTaintTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)

    def write(self, name, text):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")

    def taint(self):
        report = Analyzer(self.root).taint()
        self.assertTrue(report.complete, report.errors)
        return report.findings

    def test_interprocedural_trace(self):
        self.write("app.py", "def get_data():\n    return input()\ndef process(data):\n    return data.strip()\ndef main():\n    command=process(get_data())\n    eval(command)\nmain()\n")
        item, = self.taint()
        self.assertEqual(item.rule, "DC211")
        self.assertEqual(item.line, 7)
        self.assertEqual(item.trace[0].line, 2)
        self.assertEqual(item.trace[-1].line, 7)
        self.assertTrue(any("process" in step.label for step in item.trace))

    def test_cross_module_argument_to_sink(self):
        self.write("helper.py", "def run(value):\n    eval(value)\n")
        self.write("app.py", "from helper import run as invoke\ninvoke(input())\n")
        item, = self.taint()
        self.assertEqual(item.path, "helper.py")
        self.assertEqual(item.trace[0].path, "app.py")
        self.assertEqual(item.trace[-1].path, "helper.py")

    def test_constants_overwrites_and_unreachable(self):
        self.write("app.py", "def safe():\n    data=input()\n    data='2+2'\n    eval(data)\n    if False:\n        eval(input())\n    return\n    eval(input())\nsafe()\n")
        self.assertEqual(self.taint(), ())
        report = Analyzer(self.root, checks=["code"]).run()
        self.assertTrue(any(f.rule == "DC109" and f.line == 6 for f in report.findings))
        self.assertEqual(sum(f.line == 8 and f.rule in {"DC102", "DC109"} for f in report.findings), 1)

    def test_join_may_taint_and_all_branch_overwrites(self):
        self.write("app.py", "x=input()\nif condition:\n    x='safe'\neval(x)\n")
        self.assertEqual(len(self.taint()), 1)
        self.write("app.py", "x=input()\nif condition:\n    x='safe'\nelse:\n    x='also safe'\neval(x)\n")
        self.assertEqual(self.taint(), ())

    def test_loop_fixed_point(self):
        self.write("app.py", "x='safe'\nwhile running:\n    x=input()\neval(x)\n")
        self.assertEqual(len(self.taint()), 1)

    def test_shadowed_source_and_sink(self):
        self.write("app.py", "def input():\n    return 'safe'\neval(input())\n")
        self.assertEqual(self.taint(), ())
        self.write("app.py", "def run(eval):\n    eval(input())\n")
        self.assertEqual(self.taint(), ())

    def test_safe_callee_return_and_symbolic_only(self):
        self.write("app.py", "def clean(data):\n    return 'safe'\neval(clean(input()))\ndef library(value):\n    eval(value)\n")
        self.assertEqual(self.taint(), ())

    def test_shell_sink_and_non_shell_call(self):
        self.write("app.py", "import subprocess as sp\nsp.run(input(), shell=True)\nsp.run(['echo', input()], shell=False)\n")
        item, = self.taint()
        self.assertEqual(item.line, 2)

    def test_reaching_definitions_branch_and_kill(self):
        self.write("app.py", "x=1\nif condition:\n    x=2\nprint(x)\nx=3\nprint(x)\n")
        graphs, errors = Analyzer(self.root).flow()
        self.assertEqual(errors, ())
        graph, = graphs
        by_id = {b["id"]: b["line"] for b in graph["blocks"]}
        links = [(by_id[l["definition"]], by_id[l["use"]]) for l in graph["reaching_definitions"] if l["name"]=="x"]
        self.assertEqual(set(links), {(1,4), (3,4), (5,6)})

    def test_cfg_if_both_return_and_loop_break(self):
        self.write("app.py", "def f(x):\n    if x:\n        return 1\n    else:\n        return 2\n    print(3)\nwhile True:\n    break\nprint(4)\n")
        graphs, errors = Analyzer(self.root).flow()
        self.assertEqual(errors, ())
        self.assertTrue(any(b["line"]==6 and not b["reachable"] for g in graphs for b in g["blocks"]))
        self.assertTrue(any(b["line"]==9 and b["reachable"] for g in graphs for b in g["blocks"]))

    def test_cfg_cli_and_trace_json(self):
        self.write("app.py", "eval(input())\n")
        for command in ("flow", "taint"):
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                self.assertEqual(main([command, str(self.root), "--format", "json"]), 0 if command=="flow" else 1)
            data = json.loads(out.getvalue())
            if command == "taint":
                self.assertTrue(data["findings"][0]["trace"])
            else:
                self.assertTrue(data["graphs"][0]["edges"])
