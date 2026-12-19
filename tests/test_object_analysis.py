import ast
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from deadcode_suite import Analyzer
from deadcode_suite.discovery import Source
from deadcode_suite.object_analysis import ObjectAnalysis


def analyze(source, **options):
    return ObjectAnalysis([Source("example.py", ast.parse(source), source)], **options).report()


def result(source):
    return next(row for row in analyze(source)["functions"] if row["function"] == "example:probe")


class ObjectAnalysisTests(unittest.TestCase):
    def test_integer_remainder_exhaustion_and_controls(self):
        code = """def probe(x):
    i = int(x) % 3
    if i == 2:
        return 'two'
    if i == 0:
        return 'zero'
    if i == 1:
        return 'one'
"""
        self.assertEqual(result(code)["return_types"], ["str"])
        for variant in (code.replace("% 3", "% 4"), code.replace("int(x)", "x"),
                        code.replace("i == 1", "i == 0"), "from other import int\n" + code):
            self.assertEqual(result(variant)["return_types"], ["NoneType", "str"])

    def test_integer_conversion_hook_invalidates_heap(self):
        self.assertIsNone(result("def probe(x):\n box=[1]\n int(x)\n return box[0]")["return_types"])

    def test_unknown_call_havoc(self):
        self.assertIsNone(result("def probe(callback):\n x=[1]\n callback(x)\n return x[0]\n")["return_types"])

    def test_branch_distinct_alias_mutation(self):
        self.assertEqual(result("def probe(flag):\n a=[1]\n b=[2]\n x=a if flag else b\n x[0]='x'\n return a[0]\n")["return_types"], ["int", "str"])

    def test_may_alias_method(self):
        src = "class Box:\n def __init__(self,v):\n  self.v=v\n def set(self,v):\n  self.v=v\ndef probe(flag):\n a=Box(1)\n b=Box(2)\n x=a if flag else b\n x.set('x')\n return a.v\n"
        self.assertEqual(result(src)["return_types"], ["int", "str"])

    def test_may_alias_read(self):
        src = "def probe(flag):\n a=[1]\n b=['x']\n x=a if flag else b\n return x[0]\n"
        self.assertEqual(result(src)["return_types"], ["int", "str"])

    def test_may_alias_return_sites(self):
        row = result("def probe(flag):\n a=[1]\n b=['x']\n return a if flag else b\n")
        self.assertEqual(row["return_types"], ["list"])
        self.assertEqual([s["line"] for s in row["return_sites"]], [2, 3])

    def test_definite_alias_across_branch(self):
        self.assertEqual(result("def probe(flag):\n a=[1]\n x=a if flag else a\n x[0]='x'\n return a[0]\n")["return_types"], ["str"])

    def test_unknown_method(self):
        self.assertIsNone(result("def probe():\n x=[1]\n x.sort()\n return x[0]\n")["return_types"])

    def test_branch_heap_join_interprocedural(self):
        source = "def mutate(x,flag):\n if flag:\n  x[0]='x'\ndef probe(flag):\n a=[1]\n mutate(a,flag)\n return a[0]\n"
        self.assertEqual(result(source)["return_types"], ["int", "str"])

    def test_dictionary_shape_join_does_not_invent_length(self):
        src = "def fill(d,flag):\n if flag:\n  d['k']=1\ndef probe(flag):\n d={}\n fill(d,flag)\n if len(d)==1:\n  return 3\n return 'empty'\n"
        self.assertEqual(result(src)["return_types"], ["int", "str"])

    def test_unknown_dictionary_key_can_have_effects(self):
        src = "def probe(key):\n d={'k':1}\n x=[1]\n d[key]\n return x[0]\n"
        self.assertIsNone(result(src)["return_types"])

    def test_budget_status(self):
        report = analyze("def a():\n return 1\ndef b():\n return 2\n", budget=1)
        self.assertTrue(report["limited"])
        self.assertEqual(report["functions"][1]["limit_reasons"], ["step-budget"])

    def test_allocation_limit(self):
        report = analyze("def probe():\n a=[]\n b=[]\n return a\n", allocations=1)
        self.assertIn("allocations", report["limit_reasons"])

    def test_depth_limit(self):
        report = analyze("def probe():\n return 1 + probe()\n", depth=3)
        self.assertIn("call-depth", report["limit_reasons"])

    def test_generator_call_shape_even_for_unreachable_yield(self):
        self.assertEqual(result("def probe():\n return 1\n yield 2\n")["return_types"], ["generator"])

    def test_cross_module(self):
        a = "def mutate(xs):\n xs[0]='s'\n"
        b = "from a import mutate\ndef probe():\n x=[1]\n mutate(x)\n return x[0]\n"
        report = ObjectAnalysis([Source("a.py", ast.parse(a), a), Source("b.py", ast.parse(b), b)]).report()
        self.assertEqual(next(r for r in report["functions"] if r["function"]=="b:probe")["return_types"], ["str"])

    def test_sdk_cli(self):
        with tempfile.TemporaryDirectory() as temp:
            Path(temp, "sample.py").write_text("def probe():\n return [1]\n", encoding="utf-8")
            report, errors = Analyzer(temp).objects()
            self.assertFalse(errors)
            self.assertEqual(report["functions"][0]["return_types"], ["list"])
            proc = subprocess.run([sys.executable, "-m", "deadcode_suite", "objects", temp, "--format", "json"], capture_output=True, text=True)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(json.loads(proc.stdout)["functions"], report["functions"])

    def test_builtin_getter(self):
        src = "class Box:\n @property\n def value(self):\n  return 1\ndef probe():\n return Box().value\n"
        self.assertEqual(result(src)["return_types"], ["int"])
        for prefix in ("from custom import property\n", "property = custom\n"):
            self.assertIsNone(result(prefix + src)["return_types"])
        self.assertIsNone(result(src.replace("@property", "@custom"))["return_types"])

    def test_inherited_property_preserves_heap_identity(self):
        src = """class Base:
    @property
    def value(self):
        return self._value
class Child(Base):
    pass
def probe():
    box = Child()
    box._value = [1]
    alias = box.value
    alias[0] = 'ok'
    return box._value[0]
"""
        self.assertEqual(result(src)["return_types"], ["str"])
        self.assertIsNone(result(src.replace("alias = box.value", "box.value = [2]"))["return_types"])

    def test_fresh_generator_yields_preserve_aliases(self):
        src = """def emit(value):
    yield 1
    yield value
def probe():
    box = [0]
    for item in emit(box):
        last = item
    last[0] = 'ok'
    return box[0]
"""
        self.assertEqual(result(src)["return_types"], ["str"])
        self.assertIsNone(result(src.replace("yield 1", "yield external()"))["return_types"])

    def test_previously_consumed_generator_is_not_replayed(self):
        src = """def emit():
    yield 'value'
def probe():
    gen = emit()
    for item in gen:
        pass
    result = 1
    for item in gen:
        result = item
    return result
"""
        self.assertNotEqual(result(src)["return_types"], ["str"])
