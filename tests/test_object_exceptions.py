"""Path-sensitive exception evidence for a bounded, AST-only builtin subset."""
import ast
import textwrap
import unittest

from deadcode_suite.discovery import Source
from deadcode_suite.object_analysis import ObjectAnalysis


def analyze(body, **options):
    source = textwrap.dedent(body)
    obj = ObjectAnalysis([Source("example.py", ast.parse(source), source)],
                         include_flow=True, **options).report()
    return obj, next(row for row in obj["functions"] if row["function"] == "example:probe")


class ObjectExceptionTests(unittest.TestCase):
    def test_handler_selection_is_ordered_and_keeps_prior_heap_effects(self):
        report, row = analyze("""
            def probe():
                a = [0]
                try:
                    a[0] = 'recovered'
                    raise IndexError('details')
                    a[0] = b'unreachable'
                except KeyError:
                    return 9
                except (LookupError, ValueError):
                    return a[0]
                except Exception:
                    return b'also unreachable'
                else:
                    return None
        """)
        self.assertEqual(row["return_types"], ["str"])
        handlers = [edge for edge in report["flow_evidence"] if edge["kind"] == "handler"]
        self.assertEqual(len(handlers), 1)
        self.assertEqual(handlers[0]["to_line"], 10)
        self.assertNotIn("details", str(report))

    def test_implicit_exceptions_from_proven_builtin_operations(self):
        for expression, error in (
                ("a[2]", "IndexError"), ("t[-2]", "IndexError"),
                ("d['missing']", "KeyError"), ("3 // 0", "ZeroDivisionError"),
                ("3 / 0j", "ArithmeticError"), ("3 % 0", "ZeroDivisionError")):
            with self.subTest(expression=expression):
                report, row = analyze(f"""
                    def probe():
                        a = ['ok']
                        t = (1,)
                        d = {{}}
                        try:
                            return {expression}
                        except {error}:
                            return a[0]
                """)
                self.assertEqual(row["return_types"], ["str"])
                self.assertIn("exception", {edge["kind"] for edge in report["flow_evidence"]})

    def test_exception_before_assignment_and_no_writes_from_failed_store(self):
        for stmt in ("a[1] = 'absent'", "last = 1 / 0"):
            with self.subTest(stmt=stmt):
                _, row = analyze(f"""
                    def probe():
                        a = ['ok']
                        last = 0
                        try:
                            {stmt}
                        except (IndexError, ArithmeticError):
                            if a[0] == 'ok':
                                return last
                            return 'changed'
                """)
                self.assertEqual(row["return_types"], ["int"])

    def test_distinct_normal_exception_and_else_continuations(self):
        report, row = analyze("""
            def probe(flag):
                try:
                    if flag is None:
                        raise ValueError
                    value = []
                except ValueError:
                    value = 'recovered'
                else:
                    value = (value,)
                return value
        """)
        self.assertEqual(row["return_types"], ["str", "tuple"])
        self.assertFalse(report["limited"])

    def test_nested_exception_from_try_else_or_handler_reaches_outer_only(self):
        for inner in (
                "try:\n    raise KeyError\nexcept IndexError:\n    return 3",
                "try:\n    pass\nexcept KeyError:\n    return 3\nelse:\n    raise KeyError",
                "try:\n    raise ValueError\nexcept ValueError:\n    raise KeyError\nexcept KeyError:\n    return 3"):
            with self.subTest(inner=inner):
                text = "def probe():\n    try:\n" + textwrap.indent(inner, " "*8)
                text += "\n    except LookupError:\n        return 'outer'\n"
                self.assertEqual(analyze(text)[1]["return_types"], ["str"])

    def test_unhandled_proven_exception_is_not_an_implicit_none(self):
        report, row = analyze("""
            def probe(flag):
                try:
                    if flag is None:
                        raise BaseException
                    return 'ordinary'
                except Exception:
                    return 1
        """)
        self.assertEqual(row["return_types"], ["str"])
        self.assertIn("unhandled", {edge["kind"] for edge in report["flow_evidence"]})
        self.assertIsNone(analyze("""
            def probe():
                try:
                    raise BaseException
                except Exception:
                    return 1
        """)[1]["return_types"])

    def test_opaque_effects_shadowed_builtins_and_unsupported_cleanup(self):
        for text in (
                "def probe(cb):\n try:\n  cb()\n except ValueError:\n  return 3\n return 4\n",
                "def probe(flag):\n try:\n  if flag: pass\n except ValueError:\n  return 3\n return 4\n",
                "def probe(ValueError):\n try:\n  raise ValueError\n except Exception:\n  return 4\n",
                "from unrelated import IndexError\ndef probe():\n try:\n  a=[]\n  return a[0]\n except IndexError:\n  return 4\n",
                "def patch():\n global KeyError\n KeyError=replacement\ndef probe():\n try:\n  raise KeyError\n except Exception:\n  return 4\n",
                "def probe():\n try:\n  raise ValueError\n except ValueError as alias:\n  return 1\n",
                "def probe():\n try:\n  raise ValueError\n except ValueError:\n  raise\n return 1\n",
                "def probe():\n try:\n  return 1\n finally:\n  return 'override'\n",
                "def probe():\n try:\n  return 1\n except* ValueError:\n  pass\n"):
            with self.subTest(text=text):
                self.assertIsNone(analyze(text)[1]["return_types"])

    def test_uncaught_type_does_not_skip_opaque_earlier_handler(self):
        _, row = analyze("""
            def probe(cls):
                try:
                    raise KeyError
                except cls:
                    return 'dynamic'
                except LookupError:
                    return 1
        """)
        self.assertIsNone(row["return_types"])

    def test_handler_break_and_nested_continue_keep_loop_edges(self):
        report, row = analyze("""
            def probe():
                for x in (0, 1):
                    try:
                        if x == 0:
                            continue
                        raise ValueError
                    except ValueError:
                        break
                else:
                    return 1
                return 'done'
        """)
        self.assertEqual(row["return_types"], ["str"])
        labels = {edge["kind"] for edge in report["flow_evidence"]}
        self.assertTrue({"continue", "break", "handler"} <= labels)

    def test_exception_proofs_share_analysis_budget(self):
        text = """
            def probe():
                try:
                    raise ValueError
                except (TypeError, LookupError, ArithmeticError, ValueError):
                    return 1
        """
        report, row = analyze(text, budget=8)
        self.assertTrue(report["limited"])
        self.assertIn("step-budget", row["limit_reasons"])
        self.assertIsNone(row["return_types"])


if __name__ == "__main__":
    unittest.main()
