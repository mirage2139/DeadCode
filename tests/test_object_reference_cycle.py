"""Tail-cycle slot projections preserve only proven, live references."""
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


class ObjectReferenceCycleTests(unittest.TestCase):
    def test_exact_ref_store_preserves_nested_identity_and_field(self):
        for initial, selector in (("[None]", "[0]"), ("{'item': None}", "['item']")):
            with self.subTest(initial=initial):
                rows = analyze(f"""
                    def relay(stop, links, packet):
                        links{selector} = packet
                        if stop is None:
                            return links
                        return relay(stop, links, packet)
                    def probe(stop):
                        packet = ['expected']
                        links = {initial}
                        returned = relay(stop, links, packet)
                        item = returned{selector}
                        if item is packet:
                            return item[0]
                        return 18
                """)
                self.assertEqual(rows["probe"]["return_types"], ["str"])
                self.assertEqual(rows["probe"]["limit_reasons"], [])

    def test_mutual_tail_writes_exact_aliases_and_keeps_distinct_effects(self):
        rows = analyze("""
            def left(x, y, state, a, b):
                state[0] = a
                if x is None:
                    return state
                return right(y, x, state, a, b)
            def right(y, x, state, a, b):
                state[0] = b
                if y is None:
                    return state
                return left(x, y, state, a, b)
            def probe(x, y):
                a, b = [1], ['other']
                state = [None]
                result = left(x, y, state, a, b)
                item = result[0]
                if item is a:
                    return a[0]
                if item is b:
                    return b[0]
                return b'neither object'
        """)
        self.assertEqual(rows["probe"]["return_types"], ["int", "str"])
        self.assertEqual(rows["probe"]["limit_reasons"], [])

    def test_overwritten_ref_must_be_live_through_the_first_activation(self):
        rows = analyze("""
            def relay(stop, links, packet, old):
                links[0] = packet
                if stop is None:
                    return links
                return relay(stop, links, packet, old)
            def probe(stop):
                packet, old = [1], ['old']
                item = relay(stop, [old], packet, old)[0]
                if item is packet:
                    return item[0]
                return 'not a packet'
        """)
        self.assertEqual(rows["probe"]["return_types"], ["int"])

    def test_old_unrooted_ref_and_old_unknown_value_remain_incomplete(self):
        for old in ("[[0]]", "[external]"):
            with self.subTest(old=old):
                rows = analyze(f"""
                    def repeat(stop, links, packet):
                        links[0] = packet
                        if stop is None:
                            return links
                        return repeat(stop, links, packet)
                    def probe(stop, external):
                        packet = [1]
                        return repeat(stop, {old}, packet)[0]
                """)
                self.assertIsNone(rows["probe"]["return_types"])
                self.assertEqual(rows["probe"]["limit_reasons"], ["call-depth"])

    def test_mayref_rhs_and_dynamic_rhs_cannot_be_projected(self):
        for rhs in ("a if flag else b", "a[0]", "callback(a)", "123 if flag else 456"):
            with self.subTest(rhs=rhs):
                rows = analyze(f"""
                    def repeat(stop, links, packet):
                        links[0] = packet
                        if stop is None:
                            return links
                        return repeat(stop, links, packet)
                    def probe(stop, flag, callback):
                        a, b = [0], [1]
                        return repeat(stop, [None], {rhs})[0]
                """)
                self.assertIsNone(rows["probe"]["return_types"])

    def test_uncertified_ref_writes_cannot_forward_an_unrelated_recursive_cut(self):
        for old, expected in (("None", ["str"]), ("unknown", None)):
            with self.subTest(old=old):
                rows = analyze(f"""
                    def endless():
                        return endless()
                    def forward(links, packet):
                        links[0] = packet
                        return endless()
                    def choose(stop, links, packet):
                        if stop is None:
                            return 'ordinary'
                        return forward(links, packet)
                    def probe(stop, unknown):
                        return choose(stop, [{old}], [7])
                """)
                self.assertEqual(rows["probe"]["return_types"], expected)
                self.assertEqual(rows["probe"]["limit_reasons"],
                                 [] if expected else ["recursive-context"])

    def test_depth_limit_is_not_replaced_by_a_reference_certificate(self):
        rows = analyze("""
            def repeat(stop, state, packet):
                state[0] = packet
                if stop is None:
                    return state
                return repeat(stop, state, packet)
            def probe(stop):
                return repeat(stop, [None], [0])[0]
        """, depth=2)
        self.assertIsNone(rows["probe"]["return_types"])
        self.assertEqual(rows["probe"]["limit_reasons"], ["call-depth"])
