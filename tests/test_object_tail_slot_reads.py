"""Finite exact builtin reads in read-only recursive corridors."""
import ast
import textwrap
import unittest

from deadcode_suite.discovery import Source
from deadcode_suite.object_analysis import ObjectAnalysis


def analyze(text, **limits):
    text = textwrap.dedent(text)
    result = ObjectAnalysis([Source("example.py", ast.parse(text), text)],
                            include_explain=True, **limits).report()
    return {row["function"].split(":", 1)[1]: row for row in result["functions"]}


class ObjectTailSlotReadTests(unittest.TestCase):
    def test_exact_slot_can_supply_base_return(self):
        for state, read in (("['list']", "[-1]"), ("('tuple',)", "[0]"), ("{'key': 'dict'}", "['key']")):
            with self.subTest(state=state):
                rows = analyze(f"""
                    def relay(stop, state):
                        if stop is None:
                            return state{read}
                        return relay(stop, state)
                    def probe(stop):
                        return relay(stop, {state})
                """)
                self.assertEqual(rows["probe"]["return_types"], ["str"])
                self.assertEqual(rows["probe"]["limit_reasons"], [])

    def test_identity_guard_and_read_return_preserve_exact_alias(self):
        rows = analyze("""
            def relay(stop, state, marker):
                if state[0] is marker:
                    if stop is None:
                        return state[0]
                    return relay(stop, state, marker)
                return None
            def probe(stop):
                marker = ['kept']
                result = relay(stop, (marker,), marker)
                if result is marker:
                    return result[0]
                return 1
        """)
        self.assertEqual(rows["probe"]["return_types"], ["str"])
        self.assertEqual(rows["probe"]["limit_reasons"], [])

    def test_read_slot_can_supply_tail_argument_across_mutual_call(self):
        rows = analyze("""
            def first(x, y, phase, state):
                if x is None:
                    return phase
                return second(y, x, state[0], state=state)
            def second(y, x, phase, *, state):
                if y is None:
                    return state[1]
                return first(x, y, phase, state)
            def probe(x, y):
                return first(x, y, 'base', ('steady', 3))
        """)
        self.assertEqual(rows["probe"]["return_types"], ["int", "str"])
        self.assertEqual(rows["probe"]["limit_reasons"], [])

    def test_missing_dynamic_and_ambiguous_reads_do_not_support_a_cut(self):
        for state, subscript in (("[]", "[0]"), ("{'other': 'x'}", "['missing']"),
                                 ("[1]", "[unknown]"), ("([1] if unknown else ['x'])", "[0]")):
            with self.subTest(state=state, subscript=subscript):
                rows = analyze(f"""
                    def relay(stop, state, unknown):
                        if stop is None:
                            return state{subscript}
                        return relay(stop, state, unknown)
                    def probe(stop, unknown):
                        return relay(stop, {state}, unknown)
                """)
                self.assertIsNone(rows["probe"]["return_types"])
                self.assertEqual(rows["probe"]["limit_reasons"], ["call-depth"])

    def test_read_and_write_corridors_stay_outside_this_proof(self):
        rows = analyze("""
            def relay(stop, state):
                state[0] = 4
                if stop is None:
                    return state[0]
                return relay(stop, state)
            def probe(stop):
                return relay(stop, [0])
        """)
        self.assertIsNone(rows["probe"]["return_types"])
        self.assertEqual(rows["probe"]["limit_reasons"], ["call-depth"])

    def test_forwarding_must_prove_its_own_slot_read(self):
        for state, expected, limits in (("(None,)", ["str"], []),
                                         ("unknown", None, ["recursive-context"])):
            with self.subTest(state=state):
                rows = analyze(f"""
                    def endless():
                        return endless()
                    def forward(state):
                        if state[0] is None:
                            return endless()
                        return endless()
                    def choose(stop, state):
                        if stop is None:
                            return 'ordinary'
                        return forward(state)
                    def probe(stop, unknown):
                        return choose(stop, {state})
                """)
                self.assertEqual(rows["probe"]["return_types"], expected)
                self.assertEqual(rows["probe"]["limit_reasons"], limits)

    def test_exact_address_does_not_make_an_unknown_slot_value_known(self):
        rows = analyze("""
            def relay(stop, state):
                if stop is None:
                    return state[0]
                return relay(stop, state)
            def probe(stop, payload):
                return relay(stop, [payload])
        """)
        self.assertIsNone(rows["probe"]["return_types"])
        self.assertEqual(rows["probe"]["limit_reasons"], [])

    def test_reads_charge_the_shared_slot_budget(self):
        checks = "".join(f"    if left[{i}] is None: pass\n" for i in range(16))
        checks += "".join(f"    if right[{i}] is None: pass\n" for i in range(17))
        text = ("def repeat(stop, left, right):\n" + checks
                + "    if stop is None: return left[0]\n"
                + "    return repeat(stop, left, right)\n"
                + f"def probe(stop):\n    return repeat(stop, {[0]*16!r}, {[0]*17!r})\n")
        rows = analyze(text)
        self.assertIsNone(rows["probe"]["return_types"])
        self.assertEqual(rows["probe"]["limit_reasons"], ["recursive-heap-slots"])
