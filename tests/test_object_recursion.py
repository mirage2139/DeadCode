"""Finite object return analysis for effect-free repeated tail contexts."""
import ast
import textwrap
import unittest

from deadcode_suite.discovery import Source
from deadcode_suite.object_analysis import ObjectAnalysis


def analyze(text, **limits):
    text = textwrap.dedent(text)
    report = ObjectAnalysis([Source("example.py", ast.parse(text), text)],
                            include_flow=True, **limits).report()
    return report, {row["function"].split(":", 1)[1]: row for row in report["functions"]}


class ObjectRecursionTests(unittest.TestCase):
    def test_self_tail_cycle_keeps_normal_result_without_claiming_termination(self):
        report, rows = analyze("""
            def probe(stop):
                if stop is None:
                    return 'ordinary'
                return probe(stop)
        """)
        self.assertEqual(rows["probe"]["return_types"], ["str"])
        self.assertFalse(report["limited"])
        self.assertEqual(report["observed_calls"], [
            {"caller": "example:probe", "callee": "example:probe", "line": 5},
        ])
        self.assertEqual({e["from_line"] for e in report["flow_evidence"] if e["kind"] == "return"}, {4})

    def test_mutual_tail_calls_retain_distinct_base_types(self):
        report, rows = analyze("""
            def left(x, y):
                if x is None:
                    return 'left'
                return right(y, x)
            def right(y, x):
                if y is None:
                    return 2
                return left(x, y)
        """)
        self.assertEqual(rows["left"]["return_types"], ["int", "str"])
        self.assertEqual(rows["right"]["return_types"], ["int", "str"])
        self.assertFalse(report["limited"])
        self.assertEqual(len(report["observed_calls"]), 2)

    def test_recursive_alias_return_keeps_identity_and_heap_fields(self):
        report, rows = analyze("""
            def relay(stop, state):
                if stop is None:
                    return state
                return relay(stop=stop, state=state)
            def probe(stop):
                state = ['state']
                result = relay(stop, state)
                if state is result:
                    return result[0]
                return 1
        """)
        self.assertEqual(rows["probe"]["return_types"], ["str"])
        self.assertFalse(report["limited"])

    def test_abstract_args_that_change_must_reach_a_distinct_context(self):
        report, rows = analyze("""
            def probe(stop):
                if stop is None:
                    return 'ordinary'
                return probe(None)
        """)
        self.assertEqual(rows["probe"]["return_types"], ["str"])
        self.assertFalse(report["limited"])
        self.assertEqual({e["from_line"] for e in report["flow_evidence"] if e["kind"] == "return"}, {4, 5})

    def test_no_normal_evidence_is_an_incomplete_result_not_none_type(self):
        report, rows = analyze("""
            def inner(x):
                return outer(x)
            def outer(x):
                return inner(x)
            def probe():
                return outer(0)
        """)
        for row in rows.values():
            self.assertIsNone(row["return_types"])
            self.assertEqual(row["limit_reasons"], ["recursive-context"])
        self.assertNotIn("return", {e["kind"] for e in report["flow_evidence"]})

    def test_non_tail_wrappers_mutating_cycles_dynamic_dispatch_stay_incomplete(self):
        for text in (
                "def probe(stop):\n if stop is None: return 1\n return 1 + probe(stop)\n",
                "def probe(stop, state):\n if stop is None: return state\n state[0] = 4\n return probe(stop, state)\n",
                "def probe(stop):\n if stop: return 'unsafe truthiness'\n return probe(stop)\n",
                "def probe(stop):\n if stop == 1: return 1\n return probe(stop)\n",
                "def probe(stop):\n if stop is None: return []\n return probe(stop)\n",
                "def relay(stop, fn):\n if stop is None: return 1\n return fn(stop, fn)\n"
                "def probe(stop):\n return relay(stop, relay)\n",
                "def probe(stop):\n if stop is None: return 1\n return probe(*(stop,))\n"):
            with self.subTest(text=text):
                _, rows = analyze(text)
                self.assertIsNone(rows["probe"]["return_types"])

    def test_opaque_terminal_call_is_not_replaced_by_known_base(self):
        report, rows = analyze("""
            def probe(x, y):
                if x is None:
                    return 'ordinary'
                if y is None:
                    return external()
                return probe(x, y)
        """)
        self.assertIsNone(rows["probe"]["return_types"])
        self.assertFalse(report["limited"])

    def test_global_rebinding_disables_tail_cycle_proof(self):
        report, rows = analyze("""
            def probe(stop):
                if stop is None:
                    return 'ordinary'
                return probe(stop)
            def install(replacement):
                global probe
                probe = replacement
        """)
        self.assertIsNone(rows["probe"]["return_types"])
        self.assertEqual(report["observed_calls"], [])

    def test_implicit_local_overrides_known_callable(self):
        report, rows = analyze("""
            def helper():
                return 'module function'
            def probe():
                if False:
                    [(helper := f) for f in ()]
                return helper()
        """)
        self.assertIsNone(rows["probe"]["return_types"])
        self.assertEqual(report["observed_calls"], [])

    def test_cycle_proof_respects_call_and_step_limits(self):
        text = """
            def probe(x):
                if x is None:
                    return 1
                return probe(x)
        """
        _, rows = analyze(text, depth=1)
        self.assertEqual(rows["probe"]["limit_reasons"], ["call-depth"])
        _, rows = analyze(text, budget=8)
        self.assertEqual(rows["probe"]["limit_reasons"], ["step-budget"])


if __name__ == "__main__":
    unittest.main()
