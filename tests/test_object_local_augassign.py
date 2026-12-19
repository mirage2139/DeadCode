"""Exact immutable local augmented assignment in the object CFG."""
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


class ObjectLocalAugAssignTests(unittest.TestCase):
    def test_calendar_inclusive_exclusive_boundary_arithmetic(self):
        for first, last, expected in ((1896, 1905, 2), (1996, 2005, 3), (2000, 2000, 0), (-4, 1, 2)):
            with self.subTest(first=first, last=last):
                _, row = analyze(f"""
                    def leap_days(first, last):
                        first -= 1
                        last -= 1
                        return (last // 4 - first // 4) - (last // 100 - first // 100) + (last // 400 - first // 400)
                    def probe():
                        if leap_days({first}, {last}) == {expected}:
                            return 1
                        return b'wrong result'
                """)
                self.assertEqual(row["return_types"], ["int"])

    def test_rebinding_immutable_local_does_not_change_old_reference(self):
        _, row = analyze("""
            def probe():
                n = 4
                old = n
                n -= 1
                n *= 2
                if n == 6:
                    if old == 4:
                        return 1
                return b'wrong result'
        """)
        self.assertEqual(row["return_types"], ["int"])

    def test_builtin_bool_inplace_bit_operation_keeps_bool_value(self):
        _, row = analyze("""
            def probe():
                flag = True
                flag &= False
                if flag is False:
                    return flag
                return b'wrong result'
        """)
        self.assertEqual(row["return_types"], ["bool"])

    def test_rhs_effect_runs_once_and_remains_visible(self):
        _, row = analyze("""
            def rhs(state):
                state[0] = state[0] + 1
                return 1
            def probe():
                state = [1]
                n = 4
                n -= rhs(state)
                if n == 3:
                    if state[0] == 2:
                        return 1
                return b'wrong result'
        """)
        self.assertEqual(row["return_types"], ["int"])

    def test_unbound_target_is_not_treated_as_an_assignment(self):
        report, row = analyze("""
            n = 4
            def rhs():
                return 1
            def probe():
                n -= rhs()
                return n
        """)
        self.assertIsNone(row["return_types"])
        self.assertEqual(report["observed_calls"], [])

    def test_mutable_targets_and_open_operands_remain_unknown(self):
        for text in (
                "def probe():\n    a = [1]\n    old = a\n    a += ['mutate']\n    return old[1]\n",
                "def probe():\n    a = [1]\n    a[0] -= 1\n    return a[0]\n",
                "def probe(n):\n    n -= 1\n    return n\n",
                "def probe(callback):\n    n = 4\n    n -= callback()\n    return n\n",
                "def probe():\n    n = 4\n    n <<= 1\n    return n\n"):
            with self.subTest(text=text):
                _, row = analyze(text)
                self.assertIsNone(row["return_types"])

    def test_invalid_operation_cannot_claim_a_normal_result(self):
        _, row = analyze("""
            def probe():
                n = 4
                n //= 0
                return n
        """)
        self.assertIsNone(row["return_types"])

    def test_protected_augassign_remains_outside_exception_proof(self):
        _, row = analyze("""
            def probe():
                n = 4
                try:
                    n //= 0
                except ZeroDivisionError:
                    return 'caught'
                return n
        """)
        self.assertIsNone(row["return_types"])
