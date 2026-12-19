"""Return and exception flow across inert scalar finally blocks."""
import ast
import textwrap
import unittest

from deadcode_suite.discovery import Source
from deadcode_suite.semantic import Semantic


def infer(text):
    text = textwrap.dedent(text)
    model = Semantic([Source("cleanup.py", ast.parse(text), text)])
    return model.report()["functions"][0]["return_types"]


class TrivialCleanupTests(unittest.TestCase):
    def test_return_and_normal_continuation_remain_distinct(self):
        self.assertEqual(infer("""
            def probe(x):
                try:
                    if x is None:
                        return 'early'
                    marker = 1
                finally:
                    pass
                return marker
        """), ["int", "str"])

    def test_continuation_does_not_merge_correlated_branch_locals(self):
        self.assertEqual(infer("""
            def probe(x):
                try:
                    if x is None:
                        check, left = True, 'left'
                    else:
                        check, right = False, 'right'
                finally:
                    pass
                if check:
                    return left
                return right
        """), ["str"])

    def test_bare_raise_does_not_invent_a_normal_return(self):
        self.assertEqual(infer("""
            def probe(x):
                try:
                    if x is None:
                        raise ValueError
                finally:
                    'inert cleanup marker'
                return 1
        """), ["int"])

    def test_nested_trivial_cleanup(self):
        self.assertEqual(infer("""
            def probe():
                try:
                    try:
                        return True
                    finally:
                        pass
                finally:
                    "inert"
        """), ["bool"])

    def test_effectful_cleanup_and_handlers_stay_unknown(self):
        for text in ("""
            def probe():
                try:
                    return 1
                finally:
                    external()
        """, """
            def probe():
                try:
                    return 1
                finally:
                    return 'overrides'
        """, """
            def probe(x):
                try:
                    return x
                except Exception:
                    return 1
                finally:
                    pass
        """):
            with self.subTest(text=text):
                self.assertIsNone(infer(text))
