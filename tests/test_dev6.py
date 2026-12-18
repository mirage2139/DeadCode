import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest

from deadcode_suite import Analyzer
from deadcode_suite.cli import main
from deadcode_suite.terminal import Terminal
from deadcode_suite.profiling import profile_project


class Dev6Tests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)

    def write(self, source, name="app.py"):
        (self.root / name).write_text(source, encoding="utf-8")

    def report(self):
        report = Analyzer(self.root).taint()
        self.assertTrue(report.complete, report.errors)
        return report

    def test_alias_shared_field(self):
        self.write("class Runner:\n    def run(self):\n        eval(self.value)\na=Runner()\nb=a\nb.value=input()\na.run()\n")
        item, = self.report().findings
        self.assertEqual(item.line, 3)
        self.assertEqual(item.taint_kinds, ("stdin",))

    def test_alias_rebind_and_distinct_allocations(self):
        self.write("class Runner:\n    def run(self):\n        eval(self.value)\na=Runner()\nb=a\nb=Runner()\nb.value=input()\na.run()\n")
        self.assertEqual(self.report().findings, ())
        self.write("class Runner:\n    def run(self):\n        eval(self.value)\na=Runner()\nb=Runner()\na.value=input()\nb.value='safe'\nb.run()\n")
        self.assertEqual(self.report().findings, ())

    def test_alias_method_mutation(self):
        self.write("class Runner:\n    def set(self, x):\n        self.value=x\n    def run(self):\n        eval(self.value)\na=Runner()\nb=a\nb.set(input())\na.run()\n")
        self.assertEqual(len(self.report().findings), 1)

    def test_inheritance_graph_and_taint(self):
        self.write("class Base:\n    def run(self,x):\n        eval(x)\n", "base.py")
        self.write("from base import Base\nclass Child(Base):\n    pass\na=Child()\nb=a\nb.run(input())\n")
        item, = self.report().findings
        self.assertEqual(item.path, "base.py")
        graph, errors = Analyzer(self.root).graph()
        self.assertFalse(errors)
        self.assertIn("base.Base:run", graph.roots)
        self.assertTrue(any(e.callee == "base.Base:run" for e in graph.edges))

    def test_override_goes_to_child(self):
        self.write("class Base:\n    def run(self,x):\n        eval(x)\nclass Child(Base):\n    def run(self,x):\n        return x\na=Child()\na.run(input())\n")
        self.assertEqual(self.report().findings, ())
        graph, errors = Analyzer(self.root).graph()
        self.assertFalse(errors)
        self.assertIn("app.Child:run", graph.roots)
        self.assertNotIn("app.Base:run", graph.roots)

    def test_multiple_possible_receiver_types(self):
        self.write("class A:\n    def run(self,x):\n        eval(x)\nclass B:\n    def run(self,x):\n        return x\nif flag:\n    r=A()\nelse:\n    r=B()\nr.run(input())\n")
        self.assertEqual(len(self.report().findings), 1)
        graph, errors = Analyzer(self.root).graph()
        self.assertFalse(errors)
        self.assertTrue({"app.A:run", "app.B:run"} <= set(graph.roots))

    def test_container_slots_alias_and_nested(self):
        self.write("a={'outer': [input(), 'safe']}\nb=a\neval(b['outer'][0])\neval(a['outer'][1])\n")
        item, = self.report().findings
        self.assertEqual(item.line, 3)

    def test_container_mutation_and_unknown_slot(self):
        self.write("a={}\nb=a\nb['bad']=input()\neval(a['safe'])\neval(a[key])\n")
        item, = self.report().findings
        self.assertEqual(item.line, 5)
        self.write("a=[]\nb=a\nb.append(input())\neval(a[0])\n")
        self.assertEqual(len(self.report().findings), 1)

    def test_nested_receiver(self):
        self.write("class Runner:\n    def run(self,x):\n        eval(x)\nclass Holder:\n    pass\na=Holder()\na.child=Runner()\na.child.run(input())\n")
        self.assertEqual(len(self.report().findings), 1)

    def test_boolean_branch_refinement(self):
        self.write("flag=False\nif flag:\n    eval(input())\nif not flag:\n    eval(input())\n")
        item, = self.report().findings
        self.assertEqual(item.line, 5)
        self.write("if other:\n    flag=True\nelse:\n    flag=False\nif flag:\n    if not flag:\n        eval(input())\n")
        self.assertEqual(self.report().findings, ())

    def test_category_union_sdk_json(self):
        self.write("import os\nimport sys\nx=input() if flag else os.getenv('X')\neval(x+sys.argv[1])\n")
        item, = self.report().findings
        self.assertEqual(item.taint_kinds, ("argv", "environment", "stdin"))
        self.assertEqual(self.report().to_dict()["findings"][0]["taint_kinds"], ["argv", "environment", "stdin"])

    def test_secret_detection_and_context_redaction(self):
        token = "ghp_" + "Ab9X" * 9
        self.write(f"data={{'token': '{token}'}}\neval(input())\n")
        report = Analyzer(self.root, checks=["security"]).run()
        self.assertTrue(any(f.rule == "DC208" for f in report.findings))
        self.assertNotIn(token, json.dumps(report.to_dict()))
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            main(["taint", str(self.root), "--context", "--plain"])
        self.assertNotIn(token, output.getvalue())
        self.assertIn("withheld", output.getvalue())
        self.write("api_key='your_api_key'\ntoken='aaaaaaaaaaaaaaaaaaaa'\n")
        self.assertFalse(any(f.rule == "DC208" for f in Analyzer(self.root, checks=["security"]).run().findings))

    def test_flow_names_and_module_exit(self):
        self.write("class A:\n    def run(self):\n        pass\na=A()\n")
        graphs, errors = Analyzer(self.root).flow()
        self.assertFalse(errors)
        self.assertEqual(graphs[0]["blocks"][1]["line"], 4)
        self.assertIn("A.run@2", [g["scope"] for g in graphs])

    def test_trace_compact_and_verbose(self):
        self.write("x=input()\ny=x\neval(y)\n")
        report = self.report()
        out = io.StringIO()
        Terminal(out, colors=False).report(report, 0, 1, verbose=False)
        self.assertIn("intermediate steps", out.getvalue())
        self.assertIn("Sources: stdin", out.getvalue())
        out = io.StringIO()
        Terminal(out, colors=False).report(report, 0, 1, verbose=True)
        self.assertIn("assignment: y", out.getvalue())
        self.assertNotIn("intermediate steps", out.getvalue())

    def test_profile(self):
        self.write("x=1\n")
        result = profile_project(self.root, repeat=1)
        self.assertTrue(result["complete"])
        self.assertEqual(result["python_files"], 1)
        self.assertGreater(result["python_peak_bytes"], 0)
