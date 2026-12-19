"""Finite object-oracle, stored replay and optional shrink regression tests."""
import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch


path = Path(__file__).resolve().parents[1] / "benchmarks/heap_properties.py"
spec = importlib.util.spec_from_file_location("heap_properties", path)
gate = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = gate
spec.loader.exec_module(gate)


FEW = gate.Case("list", 3, (False, True), (1, "x"), None, "done", 0, 1, False, True, False)
ALIASED = gate.Case("dict", 1, (False, "x"), (2, ""), True, 1, 0, 0, True, False, True)


def pin_available():
    try:
        gate.require_pin()
    except ValueError:
        return False
    return True


class HeapProperties(unittest.TestCase):
    def test_equal_contents_do_not_make_separate_allocations_identical(self):
        expected = {"identity": "second", "first": [None, "done"], "second": [None, "done"],
                    "return_kind": "list"}
        result = gate.check(FEW, "finite")
        self.assertEqual(result["oracle"], expected)
        self.assertEqual(result["failures"], [])
        self.assertEqual(result["observed"]["probe_return"]["return_types"], ["list"])

    def test_shared_alias_final_int_is_not_bool(self):
        result = gate.check(ALIASED, "finite")
        self.assertEqual(result["oracle"]["identity"], "first")
        self.assertEqual(result["oracle"]["first"], [1, "x"])
        self.assertIs(type(result["oracle"]["first"][0]), int)
        self.assertEqual(result["observed"]["probe_second_0"]["return_types"], ["int"])
        self.assertEqual(result["failures"], [])

    def test_opaque_and_divergent_controls_preserve_no_fake_identity(self):
        for mode, probe in (("opaque", "probe_open"), ("divergent", "probe_loop")):
            with self.subTest(mode=mode):
                result = gate.check(FEW, mode)
                self.assertEqual(result["failures"], [])
                self.assertIsNone(result["observed"][probe]["return_types"])
                self.assertEqual(result["observed"][probe]["return_sites"], [])
                if mode == "divergent":
                    self.assertTrue(result["observed"][probe]["limit_reasons"])

    def test_replay_ignores_saved_code_and_does_not_overwrite_artifact(self):
        result = gate.check(ALIASED, "finite")
        with tempfile.TemporaryDirectory() as work:
            path = Path(work) / "case.json"
            gate.save(path, {**result, "source": "raise AssertionError('not an executable input')"})
            with self.assertRaises(FileExistsError):
                gate.save(path, result)
            replayed = gate.replay(path)
            self.assertEqual(replayed, result)
            self.assertNotIn("not an executable input", replayed["source"])

    def test_declared_replay_must_obey_the_small_owned_grammar(self):
        result = gate.check(FEW, "finite")
        with tempfile.TemporaryDirectory() as work:
            path = Path(work) / "bad.json"
            for name, value in (("steps", True), ("steps", 10 ** 6), ("first_slot", -1),
                                ("first_value", {"type": "snippet"}), ("second_value", "\npass"),
                                ("left", [1]), ("alias", 0)):
                with self.subTest(field=name):
                    path.write_text(json.dumps({**result, "case": {**result["case"], name: value}}),
                                    encoding="utf-8")
                    with self.assertRaises(ValueError):
                        gate.replay(path)

    @unittest.skipUnless(pin_available(), f"optional runner requires hypothesis=={gate.HYPOTHESIS}")
    def test_hypothesis_shrinks_an_injected_mismatch_and_preserves_a_replay(self):
        def controlled_mismatch(case, mode):
            observed = gate.check_original(case, mode)
            if case.kind == "dict" and case.steps >= 2 and case.alias:
                observed["failures"] = ["injected on this predicate to verify shrinking"]
            return observed

        with patch.object(gate, "check_original", gate.check, create=True), \
                patch.object(gate, "check", side_effect=controlled_mismatch):
            attempts, smallest = gate.find_failure("finite", 128)
        self.assertGreater(attempts, 0)
        self.assertIsNotNone(smallest)
        case = smallest["case"]
        self.assertEqual((case["kind"], case["steps"], case["alias"]), ("dict", 2, True))
        self.assertEqual(case["left"], (None, None))
        self.assertEqual(case["right"], (None, None))
        with tempfile.TemporaryDirectory() as work:
            path = Path(work) / "shrunk-owned.json"
            gate.save(path, smallest)
            replayed = gate.replay(path)
        # Reproduce the *same* owned input, not a stored assertion. There is
        # deliberately no production bug in this test's injected predicate.
        self.assertEqual(replayed["case"], case)
        self.assertEqual(replayed["failures"], [])
