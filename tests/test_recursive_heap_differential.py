"""Differential checks against tiny trusted and fixed first-party Python examples.

The only interpreter import is the explicitly owned fixture below. No target
path, command, package or input supplied by the scanner can reach that import.
The deliberately divergent probe is analyzed only; it is never called.
"""
import ast
import importlib.util
from pathlib import Path
import unittest

from deadcode_suite.discovery import Source
from deadcode_suite.object_analysis import ObjectAnalysis


FIXTURE = Path(__file__).with_name("fixtures") / "benign_recursive_heap_examples.py"


def static_rows(*, depth=10):
    text = FIXTURE.read_text(encoding="utf-8")
    source = Source(FIXTURE.name, ast.parse(text, filename=FIXTURE.name), text)
    report = ObjectAnalysis([source], depth=depth).report()
    return {row["function"].split(":", 1)[1]: row for row in report["functions"]}


class RecursiveHeapDifferentialTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location("fixed_recursive_heap_oracles", FIXTURE)
        cls.runtime = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.runtime)
        cls.rows = static_rows()
        cls.lines = FIXTURE.read_text(encoding="utf-8").splitlines()

    def compare_contents_and_identity(self, name, actual, witness, expected, alias_marker):
        # Contents are compared as values in the real interpreter. The static
        # report has no public slot-value section for list/dict, so a separate
        # typed witness checks every slot, cardinality, and the expected alias.
        self.assertEqual(actual, expected)
        entry = self.rows[name]
        self.assertEqual(entry["return_types"], [type(actual).__name__], entry)
        self.assertEqual(entry["limit_reasons"], [])
        self.assertEqual(len(entry["return_sites"]), 1, entry)
        allocated_at = entry["return_sites"][0]["line"]
        self.assertTrue(self.lines[allocated_at - 1].endswith(alias_marker), entry)
        self.assertIs(type(witness), str, witness)
        check = self.rows[name.replace("_entry", "_postcondition")]
        self.assertEqual(check["return_types"], [type(witness).__name__], check)
        self.assertEqual(check["limit_reasons"], [])

    def assert_unknown_without_identity(self, row):
        self.assertIsNone(row["return_types"], row)
        self.assertEqual(row["returned_fields"], {}, row)
        self.assertEqual(row["return_sites"], [], row)

    def test_list_payload_and_unmodified_slot_match_runtime(self):
        self.compare_contents_and_identity("list_entry", self.runtime.list_entry(),
                                           self.runtime.list_postcondition(),
                                           [True, "preserve", None], "# list-allocation")

    def test_dict_cardinality_values_and_exact_identity_match_runtime(self):
        self.compare_contents_and_identity("dict_entry", self.runtime.dict_entry(),
                                           self.runtime.dict_postcondition(),
                                           {"done": True, "pending": None, "label": "preserve"},
                                           "# dict-allocation")

    def test_terminal_replacement_really_is_a_new_allocation_after_shared_writes(self):
        self.compare_contents_and_identity("replacement_entry", self.runtime.replacement_entry(),
                                           self.runtime.replacement_postcondition(),
                                           ["fresh"], "# replacement-allocation")

    def test_same_unknown_callback_can_produce_two_incompatible_runtime_shapes(self):
        # Each callback is fixed, owned and finite. The analyzed fixture sees
        # neither definition; guessing a singleton from one implementation is wrong.
        def write_list(packet):
            packet[0] = []

        def write_text(packet):
            packet[0] = "changed"

        outcomes = [self.runtime.unknown_slot(update) for update in (write_list, write_text)]
        self.assertEqual({type(value).__name__ for value in outcomes}, {"list", "str"})
        self.assert_unknown_without_identity(self.rows["unknown_slot"])

    def test_limit_cannot_report_normal_return_evidence_or_hide_real_finite_result(self):
        actual = self.runtime.dict_entry()
        self.assertIs(type(actual), dict)
        row = static_rows(depth=2)["dict_entry"]
        self.assert_unknown_without_identity(row)
        self.assertIn("call-depth", row["limit_reasons"])

    def test_a_proven_normal_base_case_is_different_from_a_divergent_probe(self):
        actual = self.runtime.stop_example()
        self.assertEqual(actual, {"done": True})
        self.assertEqual(self.rows["stop_example"]["return_types"], [type(actual).__name__])
        # Do not execute no_finite_exit() even to wait for RecursionError.
        row = self.rows["no_finite_exit"]
        self.assert_unknown_without_identity(row)
        self.assertIn("recursive-context", row["limit_reasons"])

    def compare_two_finite_alternatives(self, container, expected_values, allocation_marker):
        # The omitted (True, True) context has no normal return. Only the two
        # explicit normal-exit oracles run in Python.
        contexts = ((None, True), (True, None))
        entry = getattr(self.runtime, f"alternating_{container}_entry")
        witness = getattr(self.runtime, f"alternating_{container}_postcondition")
        actual = [entry(*args) for args in contexts]
        observed_values = [witness(*args) for args in contexts]
        self.assertEqual(actual, expected_values)
        self.assertEqual(observed_values, ["left", 2])
        row = self.rows[f"alternating_{container}_entry"]
        self.assertEqual(row["return_types"], [container], row)
        self.assertEqual(row["limit_reasons"], [])
        self.assertEqual(len(row["return_sites"]), 1, row)
        at = row["return_sites"][0]["line"]
        self.assertTrue(self.lines[at - 1].endswith(allocation_marker), row)
        check = self.rows[f"alternating_{container}_postcondition"]
        self.assertEqual(check["return_types"], sorted({type(value).__name__ for value in observed_values}), check)
        self.assertEqual(check["limit_reasons"], [])

    def test_alternating_list_mutations_match_two_real_normal_exits(self):
        self.compare_two_finite_alternatives("list", [["left", "preserve"], [2, "preserve"]],
                                             "# alternating-list-allocation")

    def test_two_parameter_names_for_one_dict_match_two_real_normal_exits(self):
        self.compare_two_finite_alternatives("dict",
                                             [{"value": "left", "label": "preserve"},
                                              {"value": 2, "label": "preserve"}],
                                             "# alternating-dict-allocation")

    def test_possible_alias_is_not_certified_as_one_allocation(self):
        actual = [self.runtime.possibly_aliased_slot(flag, None, True) for flag in (None, True)]
        self.assertEqual(actual, [["left", "first"], ["left", "second"]])
        row = self.rows["possibly_aliased_slot"]
        self.assert_unknown_without_identity(row)
        self.assertTrue(row["limit_reasons"], row)
