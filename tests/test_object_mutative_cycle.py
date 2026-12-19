"""Finite exact slot projections for effectful tail recursion."""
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


class ObjectMutativeCycleTests(unittest.TestCase):
    def test_alternating_literals_keep_both_reachable_mutated_slot_types(self):
        for initial, write, read in (
                ("[0.0]", "state[0]", "state[0]"),
                ("{'k': 0.0}", "state['k']", "state['k']")):
            with self.subTest(initial=initial):
                rows = analyze(f"""
                    def left(x, y, state):
                        {write} = 'left'
                        if x is None:
                            return state
                        return right(y, x, state)
                    def right(y, x, state):
                        {write} = 18
                        if y is None:
                            return state
                        return left(x, y, state)
                    def probe(x, y):
                        state = {initial}
                        returned = left(x, y, state)
                        if state is returned:
                            return {read}
                        return b'identity lost'
                """)
                self.assertEqual(rows["probe"]["return_types"], ["int", "str"])
                self.assertEqual(rows["probe"]["limit_reasons"], [])

    def test_same_exact_receiver_and_normalized_slot_canonicalize(self):
        rows = analyze("""
            def repeat(stop, state, alias):
                state[-1] = 'first'
                alias[0] = None
                if stop is None:
                    return alias
                return repeat(stop, state, alias)
            def probe(stop):
                original = ['old']
                returned = repeat(stop, original, original)
                if returned is original:
                    return original[0]
                return 1
        """)
        self.assertEqual(rows["probe"]["return_types"], ["NoneType"])
        self.assertEqual(rows["probe"]["limit_reasons"], [])

    def test_value_equal_non_singletons_do_not_become_aliases_at_an_exit(self):
        for lhs, rhs, scalar in (
                ("'phrase with '", "'spaces'", "'phrase with spaces'"),
                ("b'phrase with '", "b'spaces'", "b'phrase with spaces'"),
                ("500", "500", "1000")):
            with self.subTest(scalar=scalar):
                rows = analyze(f"""
                    def finish(state, marker):
                        value = state[0]
                        if value is marker:
                            return 'possibly identical'
                        return 18
                    def repeat(stop, state, marker):
                        state[0] = {scalar}
                        if stop is None:
                            return finish(state, marker)
                        return repeat(stop, state, marker)
                    def probe(stop):
                        prefix = {lhs}
                        marker = prefix + {rhs}
                        return repeat(stop, [0], marker)
                """)
                self.assertEqual(rows["probe"]["return_types"], ["int", "str"])
                self.assertEqual(rows["probe"]["limit_reasons"], [])

    def test_builtin_dict_equal_keys_share_address_without_losing_value_type(self):
        rows = analyze("""
            def repeat(stop, state, alias):
                state[True] = 1
                alias[1] = False
                if stop is None:
                    return alias
                return repeat(stop, state, alias)
            def probe(stop):
                state = {True: 'old', 'unrelated': 'string'}
                result = repeat(stop, state, state)
                if result[1] is False:
                    return result['unrelated']
                return 0
        """)
        self.assertEqual(rows["probe"]["return_types"], ["str"])
        self.assertEqual(rows["probe"]["limit_reasons"], [])

    def test_opaque_escape_can_still_destroy_slot_precision(self):
        rows = analyze("""
            def repeat(stop, phase, state):
                state[0] = 'set'
                if stop is None:
                    return state
                if phase is None:
                    return outside(state)
                return repeat(stop, phase, state)
            def probe(stop, phase):
                state = [1]
                repeat(stop, phase, state)
                return state[0]
        """)
        self.assertIsNone(rows["probe"]["return_types"])

    def test_bound_charges_distinct_projected_slots(self):
        writes = "".join(f"    left[{key}] = None\n" for key in range(16))
        writes += "".join(f"    right[{key}] = None\n" for key in range(17))
        text = ("def repeat(stop, left, right):\n" + writes
                + "    if stop is None: return left\n"
                + "    return repeat(stop, left, right)\n"
                + "def probe(stop):\n"
                + f"    return repeat(stop, {[0]*16!r}, {[0]*17!r})\n")
        rows = analyze(text)
        self.assertIsNone(rows["probe"]["return_types"])
        self.assertEqual(rows["probe"]["limit_reasons"], ["recursive-heap-slots"])

    def test_mayref_receivers_and_unbounded_mutation_do_not_settle(self):
        for stmt in ("state[0] = 'mark'", "state[0] = state[0] + 1", "state.append(1)"):
            with self.subTest(stmt=stmt):
                rows = analyze(f"""
                    def repeat(stop, state):
                        {stmt}
                        if stop is None:
                            return state
                        return repeat(stop, state)
                    def probe(stop, flag):
                        a, b = [0], [1]
                        state = a if flag else b
                        return repeat(stop, state)[0]
                """)
                self.assertIsNone(rows["probe"]["return_types"])

    def test_growing_exact_state_is_not_cut_as_a_cycle(self):
        rows = analyze("""
            def repeat(stop, state):
                state[0] = state[0] + 1
                if stop is None:
                    return state
                return repeat(stop, state)
            def probe(stop):
                return repeat(stop, [0])[0]
        """)
        self.assertIsNone(rows["probe"]["return_types"])
        self.assertEqual(rows["probe"]["limit_reasons"], ["call-depth"])
