import ast
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from contextlib import redirect_stdout, redirect_stderr
from io import StringIO

from deadcode_suite import Analyzer
from deadcode_suite.cli import main
from deadcode_suite.discovery import Source
from deadcode_suite.object_analysis import ObjectAnalysis


def analyze(text, **options):
    source = Source("example.py", ast.parse(text), text)
    report = ObjectAnalysis([source], include_flow=True, **options).report()
    return report, next(row for row in report["functions"] if row["function"] == "example:probe")


class HeapFlowTests(unittest.TestCase):
    def test_decides_disjoint_may_identity_without_havoc(self):
        src = ("def probe(flag):\n a=[1]\n b=['b']\n c=[None]\n x=a if flag else b\n"
               " if x is c:\n  return None\n return x[0]\n")
        report, row = analyze(src)
        self.assertEqual(row["return_types"], ["int", "str"])
        branches = [x["kind"] for x in report["flow_evidence"] if x["from_line"] == 6]
        self.assertEqual(branches, ["false"])

    def test_positive_and_negative_identity_refinements(self):
        for op, branch, expected in (("is", "a", ["int"]), ("is not", "a", ["str"])):
            with self.subTest(op=op):
                src = ("def probe(flag):\n a=[1]\n b=['z']\n x=a if flag else b\n"
                       f" if x {op} {branch}:\n  return x[0]\n"
                       f" return {'1' if op=='is' else repr('z')}\n")
                self.assertEqual(analyze(src)[1]["return_types"], expected)

    def test_immutable_identity_does_not_prune_distinct_sites(self):
        src = "def probe():\n a=(1,)\n b=(1,)\n if a is b:\n  return 3\n return 'separate'\n"
        self.assertEqual(analyze(src)[1]["return_types"], ["int", "str"])

    def test_two_alias_sets_do_not_make_false_negative_exclusion(self):
        src = ("def probe(f,g):\n a=[1]\n b=['s']\n x=a if f else b\n y=a if g else b\n"
               " if x is not y:\n  return x[0]\n return x[0]\n")
        self.assertEqual(analyze(src)[1]["return_types"], ["int", "str"])

    def test_loop_uses_mutated_heap_across_continue_and_break(self):
        src = ("def probe():\n x=[]\n n=0\n while n<4:\n  n=n+1\n  if n==1:\n"
               "   continue\n  x.append('s')\n  break\n else:\n  return 0\n return x[0]\n")
        report, row = analyze(src)
        self.assertEqual(row["return_types"], ["str"])
        edges = {x["kind"] for x in report["flow_evidence"]}
        self.assertTrue({"continue", "break", "return", "true", "false"} <= edges)
        self.assertFalse(report["limited"])

    def test_identical_paths_converge_without_erasing_distinct_fields(self):
        branches = " if flag:\n  a=1\n else:\n  a=1\n" * 12
        text = ("def probe(flag):\n box=[0]\n if flag:\n  box[0]='yes'\n"
                + branches + " return box[0]\n")
        report, row = analyze(text)
        self.assertFalse(report["limited"])
        self.assertEqual(row["return_types"], ["int", "str"])

    def test_unknown_loop_keeps_zero_and_mutated_exits(self):
        src = "def probe(flag):\n box=[1]\n while flag:\n  box[0]='x'\n return box[0]\n"
        report, row = analyze(src)
        self.assertFalse(report["limited"])
        self.assertEqual(row["return_types"], ["int", "str"])

    def test_while_exhaustion_takes_else(self):
        src = "def probe():\n x=[0]\n while False:\n  x[0]=1\n else:\n  x[0]='ok'\n return x[0]\n"
        self.assertEqual(analyze(src)[1]["return_types"], ["str"])

    def test_uncertain_or_unbounded_loop_never_proves_completion(self):
        report, row = analyze("def probe():\n while True:\n  pass\n return 1\n")
        self.assertTrue(report["limited"])
        self.assertIn("loop-iterations", row["limit_reasons"])
        self.assertIsNone(row["return_types"])

    def test_loop_iteration_boundary_is_exact(self):
        for count in (32, 33):
            with self.subTest(count=count):
                report, row = analyze(f"def probe():\n n=0\n while n<{count}:\n  n=n+1\n return n\n")
                self.assertEqual(report["limited"], count > 32)
                self.assertEqual(row["return_types"], None if count > 32 else ["int"])

    def test_opaque_try_does_not_fall_through(self):
        src = "def probe():\n x=[1]\n try:\n  x[0]='s'\n finally:\n  pass\n return x[0]\n"
        self.assertIsNone(analyze(src)[1]["return_types"])

    def test_interprocedural_cfg_evidence_has_scope_and_coordinates(self):
        src = "def change(a):\n a[0]='new'\ndef probe():\n x=[1]\n change(x)\n return x[0]\n"
        report, row = analyze(src)
        self.assertEqual(row["return_types"], ["str"])
        self.assertEqual({e["function"] for e in report["flow_evidence"]}, {"example:change", "example:probe"})
        self.assertEqual(report["observed_calls"], [{"caller":"example:probe","callee":"example:change","line":5}])
        self.assertNotIn("new", json.dumps(report))

    def test_cfg_cache_eviction_does_not_change_interprocedural_evidence(self):
        src = ("def leaf():\n return 'ok'\ndef update(xs):\n xs[0]=leaf()\n"
               "def probe(flag):\n xs=[0]\n if flag:\n  update(xs)\n else:\n  xs[0]=b'no'\n"
               " return xs[0]\n")
        expected, _ = analyze(src)
        with patch("deadcode_suite.object_analysis.MAX_CACHED_CFGS", 1):
            actual, row = analyze(src)
        self.assertEqual(row["return_types"], ["bytes", "str"])
        self.assertEqual(actual, expected)

    def test_sdk_cli_schema_and_static_input_only(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp)
            marker = path / "not-created.txt"
            (path / "sample.py").write_text(f"open({str(marker)!r},'w')\ndef probe():\n return [1]\n", encoding="utf-8")
            self.assertNotIn("flow_evidence", Analyzer(path).objects()[0])
            api, errors = Analyzer(path).objects(include_flow=True)
            out = StringIO()
            with redirect_stdout(out):
                self.assertEqual(main(["objects", temp, "--object-flow", "--format", "json"]), 0)
            self.assertFalse(errors)
            self.assertEqual(json.loads(out.getvalue())["flow_evidence"], api["flow_evidence"])
            self.assertFalse(marker.exists())
            with self.assertRaises(SystemExit), redirect_stderr(StringIO()):
                main(["flow", temp, "--object-flow"])

    def test_compare_engines_without_overwriting_unknowns(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp)
            (path / "sample.py").write_text("def probe():\n x=[]\n x.append(1)\n return x[0]\n", encoding="utf-8")
            report, errors = Analyzer(path).semantic(include_objects=True)
            self.assertFalse(errors)
            row = report["heap_evidence"]["functions"][0]
            self.assertEqual(row["heap_types"], ["int"])
            self.assertIsNone(report["functions"][0]["return_types"])
            self.assertEqual(row["relation"], "heap-only")
            with redirect_stdout(StringIO()):
                self.assertEqual(main(["semantic", temp, "--semantic-objects", "--format", "json"]), 0)
                self.assertEqual(main(["semantic", temp, "--semantic-objects", "--semantic-budget", "1"]), 2)
