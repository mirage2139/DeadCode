import ast
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from deadcode_suite.discovery import Source
from deadcode_suite.semantic import Semantic, constant, known, UNKNOWN
from deadcode_suite.engine import Analyzer


def analyze(code, *other, **kwargs):
    return Semantic([Source("sample.py", ast.parse(code), code),
                     *(Source(p, ast.parse(s), s) for p, s in other)], **kwargs)


class SemanticTests(unittest.TestCase):
    def types(self, code, name="f", *others):
        result = analyze(code, *others).report()
        return next(r["return_types"] for r in result["functions"] if r["function"] == "sample:"+name)

    def test_literal_types(self):
        for value, expected in [("1", "int"), ("True", "bool"), ("None", "NoneType"),
                                ("'x'", "str"), ("[]", "list"), ("{}", "dict"),
                                ("(1,)", "tuple"), ("{1}", "set"), ("2.0", "float"),
                                ("b'x'", "bytes")]:
            with self.subTest(value=value):
                self.assertEqual(self.types("def f(): return "+value), [expected])

    def test_join_unknown(self):
        self.assertEqual(known("int").join(UNKNOWN), UNKNOWN)

    def test_join_constants(self):
        self.assertEqual(constant(1).join(constant(2)), known("int"))

    def test_join_bool_not_int(self):
        self.assertEqual(constant(True).join(constant(1)).types, frozenset({"bool","int"}))

    def test_branch_union(self):
        self.assertEqual(self.types("def f(x):\n if x: return 1\n return 'x'"), ["int","str"])

    def test_constant_branch(self):
        self.assertEqual(self.types("def f():\n if False: return 'x'\n return 1"), ["int"])

    def test_implicit_none(self):
        self.assertEqual(self.types("def f(x):\n if x: return 1"), ["NoneType","int"])

    def test_join_branch_assignment(self):
        self.assertEqual(self.types("def f(x):\n if x: a=1\n else: a='x'\n return a"), ["int","str"])

    def test_partial_assignment(self):
        self.assertIsNone(self.types("def f(x):\n if x: a=1\n return a"))

    def test_early_return(self):
        self.assertEqual(self.types("def f(x):\n if x: return 1\n a='x'\n return a"), ["int","str"])

    def test_raise(self):
        self.assertEqual(self.types("def f(x):\n if x: raise ValueError\n return 1"), ["int"])

    def test_unsupported_loop(self):
        self.assertIsNone(self.types("def f():\n for i in []: pass\n return 1"))

    def test_unsupported_try(self):
        self.assertIsNone(self.types("def f():\n try: return 1\n except: return 'x'"))

    def test_constant_arithmetic_branch(self):
        self.assertEqual(self.types("def f():\n if 1+1==2: return 3\n return 'x'"), ["int"])

    def test_unknown_overload(self):
        self.assertIsNone(self.types("def f(x): return x+1"))

    def test_if_expression(self):
        self.assertEqual(self.types("def f(x): return 1 if x else 'x'"), ["int","str"])

    def test_interprocedural_context(self):
        code="def identity(x): return x\ndef f(): return identity('x')\ndef g(): return identity(1)"
        model=analyze(code)
        rows={r["function"]:r["return_types"] for r in model.report()["functions"]}
        self.assertEqual(rows["sample:f"], ["str"])
        self.assertEqual(rows["sample:g"], ["int"])
        self.assertIsNone(rows["sample:identity"])

    def test_import_alias(self):
        self.assertEqual(self.types("from other import identity as i\ndef f(): return i(2)", "f",
                                    ("other.py","def identity(x): return x")), ["int"])

    def test_module_alias(self):
        self.assertEqual(self.types("import other as o\ndef f(): return o.identity('x')", "f",
                                    ("other.py","def identity(x): return x")), ["str"])

    def test_shadow(self):
        self.assertIsNone(self.types("def g(x): return x\ndef f(g): return g(1)"))

    def test_rebinding(self):
        self.assertIsNone(self.types("def g(x): return x\ng=external\ndef f(): return g(1)"))

    def test_decorated_target(self):
        self.assertIsNone(self.types("@decorator\ndef g(x): return x\ndef f(): return g(1)"))

    def test_recursive_limit(self):
        model=analyze("def f(x): return f(x)")
        self.assertIsNone(model.report()["functions"][0]["return_types"])
        self.assertTrue(model.limited)

    def test_global_budget(self):
        model=analyze("def f():\n a=1\n b=2\n return b", budget=1)
        self.assertIsNone(model.report()["functions"][0]["return_types"])
        self.assertTrue(model.limited)

    def test_constant_bound(self):
        self.assertIsNone(constant("x"*257).literal)
        self.assertIsNone(constant(2**300).literal)

    def test_no_literal_leak(self):
        data=analyze("def f(): return 'private token value'").report()
        self.assertNotIn("private token value", json.dumps(data))

    def test_sdk_and_cli(self):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "sample.py").write_text("def f(): return 42", encoding="utf-8")
            report, errors=Analyzer(tmp).semantic()
            self.assertFalse(errors)
            self.assertEqual(report["functions"][0]["return_types"], ["int"])
            result=subprocess.run([sys.executable,"-m","deadcode_suite","semantic",tmp,"--format","json"],
                                  capture_output=True,text=True,check=True)
            self.assertEqual(json.loads(result.stdout)["functions"][0]["return_types"], ["int"])

    def test_parse_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "sample.py").write_text("def broken(", encoding="utf-8")
            _, errors=Analyzer(tmp).semantic()
            self.assertEqual(len(errors),1)

    def test_constant_default(self):
        self.assertEqual(self.types("def g(x=1): return x\ndef f(): return g()"), ["int"])

    def test_keyword_only(self):
        self.assertEqual(self.types("def g(*, x): return x\ndef f(): return g(x='ok')"), ["str"])

    def test_keyword_default(self):
        self.assertEqual(self.types("def g(*, x=False): return x\ndef f(): return g()"), ["bool"])

    def test_invalid_keyword(self):
        self.assertIsNone(self.types("def g(x, /): return x\ndef f(): return g(x=1)"))

    def test_duplicate_keyword_binding(self):
        self.assertIsNone(self.types("def g(x): return x\ndef f(): return g(1,x=2)"))

    def test_unknown_default(self):
        self.assertIsNone(self.types("def g(x=external()): return x\ndef f(): return g()"))

    def test_default_not_assumed_for_public_function(self):
        self.assertIsNone(self.types("def f(x=1): return x"))

    def test_short_circuit_or(self):
        self.assertEqual(self.types("def f(): return 'x' or external()"), ["str"])

    def test_short_circuit_and(self):
        self.assertEqual(self.types("def f(): return False and external()"), ["bool"])

    def test_unknown_short_circuit(self):
        self.assertIsNone(self.types("def f(x): return x or 'x'"))

    def test_identity_true_refinement(self):
        self.assertEqual(self.types("def f(x):\n if x is None: return x\n return 1"), ["NoneType","int"])

    def test_identity_false_refinement(self):
        self.assertEqual(self.types("def f(x):\n if x is not None: return 1\n return x"), ["NoneType","int"])

    def test_identity_reversed(self):
        self.assertEqual(self.types("def f(x):\n if None is x: return x\n return 'x'"), ["NoneType","str"])

    def test_identity_literal_prunes(self):
        self.assertEqual(self.types("def f():\n x=None\n if x is None: return 1\n return 'x'"), ["int"])

    def test_identity_bool(self):
        self.assertEqual(self.types("def f(x):\n if x is True: return x\n return 'x'"), ["bool","str"])

    def test_path_correlation(self):
        code = ("def f(x):\n if x:\n  a=1\n  b='text'\n else:\n  a=2\n  b=3\n"
                " if a==1: return b\n return b+2")
        self.assertEqual(self.types(code), ["int","str"])

    def test_path_repeated_condition(self):
        code = ("def f(x):\n if x:\n  a=1\n else:\n  a=2\n"
                " if a==1: return 7\n return 8")
        self.assertEqual(self.types(code), ["int"])

    def test_path_explosion_bounded(self):
        code = "def f(x):\n" + " if x: a=1\n else: a=2\n"*12 + " return a"
        model = analyze(code, budget=150)
        self.assertIsNone(model.report()["functions"][0]["return_types"])
        self.assertTrue(model.limited)
