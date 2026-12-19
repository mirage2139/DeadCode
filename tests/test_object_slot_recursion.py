"""Finite object recursion with proven idempotent singleton stores."""
import ast
import textwrap
import unittest

from deadcode_suite.discovery import Source
from deadcode_suite.object_analysis import ObjectAnalysis


def analyze(text, **limits):
    text = textwrap.dedent(text)
    result = ObjectAnalysis([Source("example.py", ast.parse(text), text)],
                            include_flow=True, **limits).report()
    return {row["function"].split(":", 1)[1]: row for row in result["functions"]}


class ObjectSlotRecursionTests(unittest.TestCase):
    def test_definite_first_list_write_preserves_alias_and_exact_slot(self):
        rows = analyze("""
            def settle(stop, slot):
                slot[0] = True
                if stop is None:
                    return slot
                return settle(stop, slot)
            def probe(stop):
                slot = [1]
                returned = settle(stop, slot)
                if slot is returned:
                    return slot[0]
                return 'wrong identity'
        """)
        self.assertEqual(rows["probe"]["return_types"], ["bool"])
        self.assertEqual(rows["probe"]["limit_reasons"], [])

    def test_dict_store_recursion_keeps_normal_effect_alternatives(self):
        rows = analyze("""
            def settle(stop, state):
                if stop is None:
                    return state
                state['status'] = None
                return settle(stop, state)
            def probe(stop):
                state = {'status': 'old', 'unrelated': 7}
                result = settle(stop, state)
                return result['status']
        """)
        self.assertEqual(rows["probe"]["return_types"], ["NoneType", "str"])
        self.assertEqual(rows["probe"]["limit_reasons"], [])

    def test_mutual_recursion_across_two_stable_slots(self):
        rows = analyze("""
            def left(x, y, state):
                state[0] = True
                if x is None:
                    return state
                return right(y, x, state)
            def right(y, x, state):
                state[1] = None
                if y is None:
                    return state
                return left(x, y, state)
            def probe(x, y):
                state = [1, 'old']
                return left(x, y, state)[0]
        """)
        self.assertEqual(rows["probe"]["return_types"], ["bool"])
        self.assertEqual(rows["probe"]["limit_reasons"], [])

    def test_alternating_writes_are_not_treated_as_idempotent(self):
        rows = analyze("""
            def left(x, state):
                state[0] = True
                if x is None:
                    return state
                return right(x, state)
            def right(x, state):
                state[0] = False
                return left(x, state)
            def probe(x):
                return left(x, [0])[0]
        """)
        self.assertIsNone(rows["probe"]["return_types"])
        self.assertEqual(rows["probe"]["limit_reasons"], ["call-depth"])

    def test_new_and_ambiguous_slots_remain_outside_the_certificate(self):
        for body in (
                "state[1] = None",
                "state[0] = 100",
                "state.append(None)",
                "state[key] = None"):
            with self.subTest(body=body):
                rows = analyze(f"""
                    def repeat(stop, state, key):
                        {body}
                        if stop is None:
                            return state
                        return repeat(stop, state, key)
                    def probe(stop, flag, key):
                        a, b = [0], [1]
                        chosen = a if flag else b
                        return repeat(stop, chosen, key)[0]
                """)
                self.assertIsNone(rows["probe"]["return_types"])

    def test_dedicated_unaliased_guard_rejects_same_ref_in_two_parameters(self):
        rows = analyze("""
            def repeat(stop, state, alias):
                state[0] = None
                if stop is None:
                    return alias
                return repeat(stop, state, alias)
            def probe(stop):
                state = [0]
                return repeat(stop, state, state)[0]
        """)
        self.assertIsNone(rows["probe"]["return_types"])
        self.assertEqual(rows["probe"]["limit_reasons"], ["call-depth"])
