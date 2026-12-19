"""Independent normal-return and conservative mutation controls for recursive heap analysis."""
import ast
import textwrap
import unittest

from deadcode_suite.discovery import Source
from deadcode_suite.object_analysis import ObjectAnalysis


def analyze(text, **limits):
    code = textwrap.dedent(text).lstrip()
    path = "benign_heap.py"
    source = Source(path, ast.parse(code, filename=path), code)
    report = ObjectAnalysis([source], include_flow=True, **limits).report()
    rows = {r["function"].split(":", 1)[1]: r for r in report["functions"]}
    return rows, report


def assert_opaque(case, row):
    case.assertIsNone(row["return_types"], row)
    case.assertEqual(row["return_sites"], [], row)
    case.assertEqual(row["returned_fields"], {}, row)


class RecursiveHeapMetamorphicTests(unittest.TestCase):
    def test_equal_call_arguments_do_not_hide_a_heap_change_before_normal_return(self):
        template = """
            def normalize(box):
                if box['flag'] is None:
                    return box
                box['flag'] = None
                box['payload'] = PAYLOAD
                return normalize(box)

            def probe():
                state = {'flag': 1, 'payload': False}
                same = normalize(state)
                if state is same:
                    return same['payload']
                return []
        """
        for expression, expected in (("b'updated'", ["bytes"]), ("'updated'", ["str"])):
            with self.subTest(expression=expression):
                rows, report = analyze(template.replace("PAYLOAD", expression))
                self.assertEqual(rows["probe"]["return_types"], expected)
                self.assertEqual(rows["probe"]["limit_reasons"], [])
                self.assertIn(("benign_heap:normalize", "benign_heap:normalize"),
                              {(e["caller"], e["callee"]) for e in report["observed_calls"]})

    def test_swapping_one_recursive_argument_changes_returned_allocation_identity(self):
        template = """
            def relay(state, stop):
                if stop is None:
                    return state
                state[0] = b'changed'
                return relay(NEXT, None)

            def probe():
                original = ['old']
                return relay(original, 1)

            def observe_identity():
                original = ['old']
                final = relay(original, 1)
                if original is final:
                    return final[0]
                return False
        """
        rows, _ = analyze(template.replace("NEXT", "state"))
        self.assertEqual(rows["probe"]["return_types"], ["list"])
        self.assertEqual({s["line"] for s in rows["probe"]["return_sites"]}, {8})
        self.assertEqual(rows["observe_identity"]["return_types"], ["bytes"])

        rows, _ = analyze(template.replace("NEXT", "['new']"))
        self.assertEqual(rows["probe"]["return_types"], ["list"])
        self.assertEqual({s["line"] for s in rows["probe"]["return_sites"]}, {5})
        self.assertEqual(rows["observe_identity"]["return_types"], ["bool"])

    def test_branch_selected_alias_does_not_mutate_unselected_allocation(self):
        rows, _ = analyze("""
            def write(state, step):
                if step is None:
                    return state
                state[0] = b'updated'
                return write(state, None)

            def probe(flag):
                left = ['unchanged']
                right = [False]
                if flag is None:
                    both = left
                else:
                    both = right
                write(both, 1)
                return left[0]
        """)
        self.assertEqual(rows["probe"]["return_types"], ["bytes", "str"])
        self.assertEqual(rows["probe"]["limit_reasons"], [])

    def test_unknown_callback_after_write_cannot_preserve_stale_slot_type(self):
        template = """
            def visit(state, stop, callback):
                if stop is None:
                    return state
                state[0] = b'known'
                EFFECT
                return visit(state, None, callback)

            def probe(callback):
                state = [42]
                result = visit(state, 1, callback)
                return result[0]
        """
        rows, _ = analyze(template.replace("EFFECT", "pass"))
        self.assertEqual(rows["probe"]["return_types"], ["bytes"])
        rows, _ = analyze(template.replace("EFFECT", "callback(state)"))
        assert_opaque(self, rows["probe"])

    def test_callback_substitution_cannot_collapse_unknown_identity_to_original(self):
        rows, _ = analyze("""
            def relay(state, stop, callback):
                if stop is None:
                    return state
                state[0] = b'changed'
                return relay(callback(state), None, callback)

            def probe(callback):
                return relay(['old'], 1, callback)

            def observe_identity(callback):
                state = ['old']
                final = relay(state, 1, callback)
                if final is state:
                    return True
                return 'replacement'
        """)
        assert_opaque(self, rows["probe"])
        self.assertEqual(rows["observe_identity"]["return_types"], ["bool", "str"])

    def test_opaque_module_rebinding_invalidates_post_call_heap_precision(self):
        template = """
            def relay(state, stop):
                if stop is None:
                    return state
                state[0] = b'known'
                return relay(state, None)

            def probe():
                state = [42]
                return relay(state, 1)[0]
        """
        rows, _ = analyze(template)
        self.assertEqual(rows["probe"]["return_types"], ["bytes"])
        rows, _ = analyze(template + """
            def install(replacement):
                global relay
                relay = replacement
        """)
        assert_opaque(self, rows["probe"])

    def test_exhausted_depth_never_publishes_allocation_or_field_proof(self):
        text = """
            def walk(state, n):
                if n is None:
                    return state
                state[0] = b'proof'
                return walk(state, None)

            def probe():
                return walk([False], 1)
        """
        rows, _ = analyze(text)
        self.assertEqual(rows["probe"]["return_types"], ["list"])
        self.assertEqual({s["line"] for s in rows["probe"]["return_sites"]}, {8})
        rows, _ = analyze(text, depth=2)
        assert_opaque(self, rows["probe"])
        self.assertIn("call-depth", rows["probe"]["limit_reasons"])

    def test_stabilized_local_slot_preserves_field_shape_and_allocation(self):
        template = """
            def relay(stop, packet):
                SLOT = NEW
                if stop is None:
                    return packet
                return relay(stop, packet)

            def probe(stop):
                original = BEGIN
                return relay(stop, original)

            def observe(stop):
                original = BEGIN
                result = relay(stop, original)
                if result is original:
                    return READ
                return ()
        """
        for kind, slot, before, value, read, after in (
            ("list", "packet[0]", "[b'old']", "True", "result[0]", ["bool"]),
            ("dict", "packet['value']", "{'value': 'old'}", "None", "result['value']", ["NoneType"]),
        ):
            with self.subTest(container=kind):
                rows, _ = analyze(template.replace("SLOT", slot).replace("BEGIN", before)
                                  .replace("NEW", value).replace("READ", read))
                self.assertEqual(rows["probe"]["return_types"], [kind], rows["probe"])
                self.assertEqual({s["line"] for s in rows["probe"]["return_sites"]}, {8})
                self.assertEqual(rows["observe"]["return_types"], after)
                self.assertEqual(rows["observe"]["limit_reasons"], [])

    def test_mutual_corridor_with_recurring_values_keeps_allocation(self):
        rows, _ = analyze("""
            def first(stop, packet):
                packet[0] = True
                if stop is None:
                    return packet
                return second(stop, packet)

            def second(stop, packet):
                packet[0] = False
                if stop is None:
                    return packet
                return first(stop, packet)

            def probe(stop):
                return first(stop, ['old'])
        """)
        self.assertEqual(rows["probe"]["return_types"], ["list"])
        self.assertEqual(len(rows["probe"]["return_sites"]), 1)
        self.assertEqual(rows["probe"]["limit_reasons"], [])

    def test_same_object_in_two_recursive_slots_preserves_allocation(self):
        rows, _ = analyze("""
            def relay(stop, left, right):
                left[0] = True
                if stop is None:
                    return right
                return relay(stop, left, right)

            def probe(stop):
                packet = ['old']
                return relay(stop, packet, packet)
        """)
        self.assertEqual(rows["probe"]["return_types"], ["list"])
        self.assertEqual(len(rows["probe"]["return_sites"]), 1)
        self.assertEqual(rows["probe"]["limit_reasons"], [])

    def test_unknown_slot_and_unmodeled_mutator_stay_opaque(self):
        template = """
            def relay(stop, packet, index):
                EFFECT
                if stop is None:
                    return packet
                return relay(stop, packet, index)

            def probe(stop, index):
                return relay(stop, ['old'], index)
        """
        for effect in ("packet[index] = True", "packet.extend([True])"):
            with self.subTest(effect=effect):
                rows, _ = analyze(template.replace("EFFECT", effect))
                assert_opaque(self, rows["probe"])
