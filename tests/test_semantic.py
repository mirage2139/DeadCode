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
        self.assertIsNone(self.types("def f(items):\n for i in items: pass\n return 1"))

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

    def test_tuple_index(self):
        self.assertEqual(self.types("def f(): return (1, 'a')[1]"), ["str"])

    def test_tuple_negative_index(self):
        self.assertEqual(self.types("def f(): return (1, 'a')[-2]"), ["int"])

    def test_tuple_oob(self):
        self.assertIsNone(self.types("def f(): return (1,)[4]"))

    def test_tuple_unpack(self):
        self.assertEqual(self.types("def f():\n a,b=(1,'x')\n return b"), ["str"])

    def test_tuple_nested_unpack(self):
        self.assertEqual(self.types("def f():\n a,(b,c)=(1,('x',False))\n return c"), ["bool"])

    def test_tuple_mismatch(self):
        self.assertIsNone(self.types("def f():\n a,b=(1,)\n return a"))

    def test_tuple_concat(self):
        self.assertEqual(self.types("def f(): return ((1,)+('x',))[1]"), ["str"])

    def test_bytes_index(self):
        self.assertEqual(self.types("def f(): return b'hi'[0]"), ["int"])

    def test_str_index(self):
        self.assertEqual(self.types("def f(): return 'hi'[-1]"), ["str"])

    def test_len(self):
        self.assertEqual(self.types("def f(): return 1 if len((1,2))==2 else 'x'"), ["int"])

    def test_len_shadow(self):
        self.assertIsNone(self.types("len=external\ndef f(): return len((1,))"))

    def test_len_parameter_shadow(self):
        self.assertIsNone(self.types("def f(len): return len((1,))"))

    def test_for_range(self):
        self.assertEqual(self.types("def f():\n total=0\n for i in range(3): total+=i\n return total"), ["int"])

    def test_for_empty(self):
        self.assertEqual(self.types("def f():\n for i in []: pass\n return 1"), ["int"])

    def test_for_tuple(self):
        self.assertEqual(self.types("def f():\n for i in (1, 'x'): pass\n return i"), ["str"])

    def test_for_large(self):
        self.assertIsNone(self.types("def f():\n for i in range(1000): pass\n return i"))

    def test_for_range_shadow(self):
        self.assertIsNone(self.types("range=external\ndef f():\n for i in range(3): pass\n return i"))

    def test_for_break(self):
        self.assertIsNone(self.types("def f():\n for i in (1,2): break\n return i"))

    def test_while_bounded(self):
        self.assertEqual(self.types("def f():\n i=0\n while i<3: i+=1\n return i"), ["int"])

    def test_while_unknown(self):
        self.assertIsNone(self.types("def f(x):\n while x: pass\n return 1"))

    def test_while_limit(self):
        m=analyze("def f():\n while True: pass")
        self.assertIsNone(m.report()["functions"][0]["return_types"])
        self.assertTrue(m.limited)

    def test_async_call(self):
        self.assertEqual(self.types("async def g(): return 1\ndef f(): return g()"), ["coroutine"])

    def test_async_await(self):
        m=analyze("async def g(): return 1\nasync def f(): return await g()")
        row=next(r for r in m.report()["functions"] if r["function"]=="sample:f")
        self.assertEqual(row["awaited_return_types"], ["int"])

    def test_generator(self):
        self.assertEqual(self.types("def f():\n yield 1\n return 'x'"), ["generator"])

    def test_async_generator(self):
        self.assertEqual(self.types("async def f():\n yield 1"), ["async_generator"])

    def test_unreachable_yield(self):
        self.assertEqual(self.types("def f():\n return 1\n yield 2"), ["generator"])

    def test_numeric_division(self):
        self.assertEqual(self.types("def f(): return 1/2"), ["float"])

    def test_divide_zero_unknown(self):
        self.assertIsNone(self.types("def f(): return 1/0"))

    def test_bitwise_bool(self):
        self.assertEqual(self.types("def f(): return True & False"), ["bool"])

    def test_float_add(self):
        self.assertEqual(self.types("def f(): return 1.5+2"), ["float"])

    def test_complex_add(self):
        self.assertEqual(self.types("def f(): return 1j+2"), ["complex"])

    def test_identity_disjoint(self):
        self.assertEqual(self.types("def f():\n if () is None: return 'x'\n return 1"), ["int"])

    def test_isinstance_known(self):
        self.assertEqual(self.types("def f():\n if isinstance(1,int): return 1\n return 'x'"), ["int"])

    def test_isinstance_bool_is_int(self):
        self.assertEqual(self.types("def f():\n if isinstance(True,int): return 1\n return 'x'"), ["int"])

    def test_isinstance_disjoint(self):
        self.assertEqual(self.types("def f():\n if isinstance('x',int): return 'x'\n return 1"), ["int"])

    def test_isinstance_tuple(self):
        self.assertEqual(self.types("def f():\n if isinstance('x',(int,str)): return 1\n return 'x'"), ["int"])

    def test_isinstance_shadow(self):
        self.assertEqual(self.types("isinstance=external\ndef f():\n if isinstance(1,int): return 1\n return 'x'"), ["int","str"])

    def test_builtin_class_shadow(self):
        self.assertEqual(self.types("int=external\ndef f():\n if isinstance(1,int): return 1\n return 'x'"), ["int","str"])

    def test_shape_bounded(self):
        code="def f():\n a=(1,)\n" + " a=(a,a)\n"*12 + " return a"
        self.assertEqual(self.types(code), ["tuple"])

    def test_limit_reason_step(self):
        report=analyze("def f():\n a=1\n return a",budget=1).report()
        self.assertEqual(report["limit_reasons"], ["step-budget"])
        self.assertEqual(report["steps"], 1)

    def test_limit_reason_recursive(self):
        report=analyze("def f(): return f()").report()
        self.assertEqual(report["limit_reasons"], ["recursive-context"])

    def test_limit_reason_depth(self):
        report=analyze("def g(): return 1\ndef f(): return g()",depth=1).report()
        self.assertIn("call-depth",report["limit_reasons"])

    def test_cli_semantic_limits(self):
        from deadcode_suite.cli import parse_args
        args=parse_args(["semantic",".","--semantic-budget","20","--semantic-depth","3"])
        self.assertEqual(args.semantic_budget,20)
        self.assertEqual(args.semantic_depth,3)

    def test_cli_semantic_limits_wrong_command(self):
        from deadcode_suite.cli import parse_args
        import contextlib,io
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            parse_args(["audit",".","--semantic-budget","20"])
