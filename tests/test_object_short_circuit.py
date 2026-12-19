"""Conservative, operand-returning boolean expressions in the object engine."""
import ast
import textwrap
import unittest

from deadcode_suite.discovery import Source
from deadcode_suite.object_analysis import ObjectAnalysis


def analyze(text, **limits):
    text = textwrap.dedent(text)
    result = ObjectAnalysis([Source("example.py", ast.parse(text), text)],
                            include_explain=True, **limits).report()
    return result, next(row for row in result["functions"] if row["function"] == "example:probe")


class ObjectShortCircuitTests(unittest.TestCase):
    def test_calendar_style_numeric_boolean_is_proven(self):
        for year, expected in ((1900, False), (2000, True), (2023, False), (-4, True)):
            with self.subTest(year=year):
                _, row = analyze(f"""
                    def leap(year):
                        return year % 4 == 0 and (year % 100 != 0 or year % 400 == 0)
                    def probe():
                        if leap({year}) is {expected!r}:
                            return 1
                        return b'wrong'
                """)
                self.assertEqual(row["return_types"], ["int"])

    def test_skipped_callback_cannot_erase_existing_heap_precision(self):
        report, row = analyze("""
            def probe(callback):
                state = [1]
                False and callback(state)
                True or callback(state)
                return state[0]
        """)
        self.assertEqual(row["return_types"], ["int"])
        reasons = {e["reason"] for e in report["heap_explanation"]["events"]}
        self.assertNotIn("unresolved-call", reasons)

    def test_falsey_exact_builtin_container_returns_same_operand(self):
        for empty in ("[]", "()", "{}"):
            with self.subTest(empty=empty):
                _, row = analyze(f"""
                    def probe(callback):
                        empty = {empty}
                        selected = empty and callback(empty)
                        if selected is empty:
                            return 1
                        return 'not the container'
                """)
                self.assertEqual(row["return_types"], ["int"])

    def test_last_operand_need_not_have_modeled_truth(self):
        _, row = analyze("""
            class Packet:
                pass
            def probe():
                packet = Packet()
                selected = False or packet
                if selected is packet:
                    return 1
                return 'not the packet'
        """)
        self.assertEqual(row["return_types"], ["int"])

    def test_safe_unknown_truth_joins_real_mutation_and_short_exit(self):
        for logic in ("size and mutate(state)", "size or mutate(state)"):
            with self.subTest(logic=logic):
                _, row = analyze(f"""
                    def mutate(state):
                        state[0] = 'changed'
                    def probe(external):
                        size = len(external)
                        state = [1]
                        {logic}
                        return state[0]
                """)
                self.assertEqual(row["return_types"], ["int", "str"])
                self.assertEqual(row["limit_reasons"], [])

    def test_open_or_user_defined_truthiness_invalidates_affected_heap(self):
        report, row = analyze("""
            def probe(flag):
                state = [1]
                flag and state
                return state[0]
        """)
        self.assertIsNone(row["return_types"])
        self.assertIn("opaque-truthiness", {e["reason"] for e in report["heap_explanation"]["events"]})

    def test_an_exact_reference_does_not_make_user_class_truth_a_builtin(self):
        report, row = analyze("""
            class Packet:
                pass
            def probe():
                state = [1]
                flag = Packet()
                flag and state
                return state[0]
        """)
        self.assertIsNone(row["return_types"])
        self.assertIn("opaque-truthiness", {e["reason"] for e in report["heap_explanation"]["events"]})

    def test_reached_opaque_operand_keeps_its_effects(self):
        _, row = analyze("""
            def probe(callback):
                state = [1]
                True and callback(state)
                return state[0]
        """)
        self.assertIsNone(row["return_types"])

    def test_safe_uncertain_operands_charge_existing_branch_budget(self):
        _, row = analyze("""
            def probe(external):
                size = len(external)
                return size and size and size
        """, branches=1)
        self.assertIsNone(row["return_types"])
        self.assertEqual(row["limit_reasons"], ["branch-budget"])

    def test_protected_expression_stays_opaque_without_exception_proof(self):
        _, row = analyze("""
            def probe(flag):
                try:
                    return flag and 'word'
                except ValueError:
                    return 1
        """)
        self.assertIsNone(row["return_types"])
