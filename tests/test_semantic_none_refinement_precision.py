"""Singleton exclusion must not discard facts the test cannot change."""
import ast
import textwrap
import unittest

from deadcode_suite.discovery import Source
from deadcode_suite.semantic import Semantic


def infer(text):
    text = textwrap.dedent(text)
    result = Semantic([Source("example.py", ast.parse(text), text)]).report()
    return next(row["return_types"] for row in result["functions"] if row["function"] == "example:probe")


class NoneRefinementPrecision(unittest.TestCase):
    def test_exact_explicit_bound_survives_a_none_fallback(self):
        for condition, fallback in (("hi is None", "hi = 99"),
                                    ("None is hi", "hi = 99"),
                                    ("hi is not None", "pass")):
            with self.subTest(condition=condition):
                self.assertEqual(infer(f"""
                    def search(hi):
                        if {condition}:
                            {fallback}
                        lo = 0
                        while lo < hi:
                            lo += 1
                        return lo
                    def probe():
                        if search(3) == 3:
                            return 1
                        return b'wrong bound'
                """), ["int"])

    def test_tuple_shape_survives_none_exclusion(self):
        self.assertEqual(infer("""
            def probe():
                data = (1, 7)
                if data is None:
                    return b'missing'
                if data[1] == 7:
                    return 1
                return b'wrong element'
        """), ["int"])

    def test_false_singleton_is_not_confused_with_none(self):
        self.assertEqual(infer("""
            def probe():
                option = False
                if option is None:
                    return b'missing'
                if option is False:
                    return 1
                return b'wrong option'
        """), ["int"])

    def test_real_optional_union_still_excludes_none_in_the_other_arm(self):
        self.assertEqual(infer("""
            def probe(flag):
                size = 4 if flag else None
                if size is None:
                    return b'no bound'
                return size + 1
        """), ["bytes", "int"])

    def test_unknown_non_none_input_is_not_invented(self):
        self.assertIsNone(infer("""
            def probe(hi):
                if hi is None:
                    return 0
                return hi + 1
        """))
