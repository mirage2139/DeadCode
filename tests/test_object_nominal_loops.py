"""Normal-return evidence across unknown iterable exhaustion; no target execution."""
import ast
import unittest

from deadcode_suite.discovery import Source
from deadcode_suite.object_analysis import ObjectAnalysis


def analyze(text, **limits):
    source = Source("sample.py", ast.parse(text), text)
    report = ObjectAnalysis([source], include_flow=True, **limits).report()
    return report, {r["function"].split(":", 1)[1]: r for r in report["functions"]}


class NominalLoopTests(unittest.TestCase):
    def test_outer_list_survives_unknown_iterations_but_not_its_slots(self):
        src = ("def collect(xs):\n a=[1]\n for x in xs:\n  a.append(x)\n return a\n"
               "def first(xs):\n a=collect(xs)\n return a[0]\n")
        report, rows = analyze(src)
        self.assertEqual(rows["collect"]["return_types"], ["list"])
        self.assertIsNone(rows["first"]["return_types"])
        self.assertIn("may-exhaust", {edge["kind"] for edge in report["flow_evidence"]})

    def test_zero_and_many_iterations_do_not_keep_written_values(self):
        for body in ("a='bad'", "a, z = (x, 1)", "(a := x)", "del a",
                     "try:\n   pass\n  except Exception as a:\n   pass"):
            with self.subTest(body=body):
                _, rows = analyze(f"def f(xs):\n a=[]\n for x in xs:\n  {body}\n return a\n")
                self.assertIsNone(rows["f"]["return_types"])
        _, rows = analyze("def f(xs):\n a=[]\n for a in xs:\n  pass\n return a\n")
        self.assertIsNone(rows["f"]["return_types"])

    def test_early_return_break_and_callback_effects_are_not_skipped(self):
        for body in ("return 'other'", "if x:\n   break", "match x:\n   case a:\n    pass"):
            with self.subTest(body=body):
                _, rows = analyze(f"def f(xs):\n a=[]\n for x in xs:\n  {body}\n return a\n")
                self.assertIsNone(rows["f"]["return_types"])
        _, rows = analyze("def f(xs,cb):\n a=[42]\n for x in xs:\n  cb(a)\n return a[0]\n")
        self.assertIsNone(rows["f"]["return_types"])

    def test_nonlocal_and_mutable_class_guards(self):
        src = ("def f(xs):\n a=[]\n def edit():\n  nonlocal a\n  a=3\n"
               " for x in xs:\n  edit()\n return a\n")
        self.assertIsNone(analyze(src)[1]["f"]["return_types"])
        src = ("class Box: pass\nclass Other: pass\ndef f(xs):\n a=Box()\n"
               " for _ in xs:\n  a.__class__=Other\n return a\n")
        self.assertIsNone(analyze(src)[1]["f"]["return_types"])

    def test_tuple_constructor_is_lexically_resolved(self):
        src = "def f(xs):\n return tuple(x for x in xs)\n"
        self.assertEqual(analyze(src)[1]["f"]["return_types"], ["tuple"])
        for src in (
            "def f(xs,tuple):\n return tuple(x for x in xs)\n",
            "from elsewhere import tuple\ndef f(xs):\n return tuple(x for x in xs)\n",
            "def replace():\n global tuple\n tuple=replacement\n" + src,
            "def f(xs):\n [(tuple := v) for v in xs]\n return tuple(x for x in xs)\n",
        ):
            self.assertIsNone(analyze(src)[1]["f"]["return_types"])

    def test_generators_do_not_execute_at_call_or_leak_yields_from_child_scopes(self):
        src = ("def later(slot):\n slot[0]='later'\n yield 3\n"
               "def caller():\n slot=[1]\n later(slot)\n return slot[0]\n"
               "def factory():\n def inner():\n  yield 0\n return []\n"
               "def hidden():\n return [(x for x in (yield 1))]\n"
               "def defaults():\n x=lambda arg=(yield 1): None\n return []\n"
               "async def stream():\n yield 2\n")
        _, rows = analyze(src)
        self.assertEqual(rows["later"]["return_types"], ["generator"])
        self.assertEqual(rows["caller"]["return_types"], ["int"])
        self.assertEqual(rows["factory"]["return_types"], ["list"])
        self.assertEqual(rows["hidden"]["return_types"], ["generator"])
        self.assertEqual(rows["defaults"]["return_types"], ["generator"])
        self.assertNotIn("stream", rows)

    def test_widening_cannot_escape_global_step_limit(self):
        src = "def f(xs):\n a=[]\n for x in xs:\n" + "  a.append(x)\n"*50 + " return a\n"
        report, rows = analyze(src, budget=20)
        self.assertTrue(report["limited"])
        self.assertIsNone(rows["f"]["return_types"])
        self.assertEqual(rows["f"]["limit_reasons"], ["step-budget"])


if __name__ == "__main__":
    unittest.main()
