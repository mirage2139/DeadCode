"""Verification of the Toolz wheel pin and the separation between outcomes."""
import ast
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch


path = Path(__file__).resolve().parents[1] / "benchmarks/toolz_behavior.py"
spec = importlib.util.spec_from_file_location("toolz_behavior", path)
gate = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gate)


class ToolzBehaviorBenchmark(unittest.TestCase):
    def test_exact_oracle_coverage_and_disjoint_groups(self):
        baseline = json.loads(gate.REFERENCE.read_text(encoding="utf-8"))
        self.assertEqual((baseline["wheel"], baseline["sha256"]), (gate.WHEEL, gate.SHA256))
        self.assertEqual(set(baseline["module_pins"]), set(gate.MEMBERS))
        adapters, cases = gate.make_adapters()
        self.assertEqual(baseline["adapter_sha256"], hashlib.sha256(adapters.encode("utf-8")).hexdigest())
        probe_functions = {n.name for n in ast.parse(adapters).body
                           if isinstance(n, ast.FunctionDef) and n.name.startswith("probe_")}
        self.assertEqual({fn for _, _, fn, _ in cases}, probe_functions)
        self.assertEqual(len(probe_functions), len(cases))
        expected = {(g, n): t for g, n, _, t in cases}
        actual = {(r["group"], r["case"]): r["expected"] for r in baseline["rows"]}
        self.assertEqual(actual, expected)
        self.assertEqual(len(baseline["rows"]), len(cases))
        self.assertEqual(set(gate.DICT_PUBLIC), {name for group, name in actual if group == "mapping"})
        self.assertEqual(baseline["summary"], gate.aggregate(baseline["rows"]))
        for group, info in baseline["summary"].items():
            for engine in ("scalar", "heap"):
                self.assertEqual(sum(info[engine].values()), info["total"])
                if group == "open":
                    self.assertEqual(info[engine]["exact"], 0)

    def test_open_negative_is_not_credited_and_wrong_claims_are_distinct(self):
        self.assertEqual(gate.classify(None, None, False, []), "unlisted")
        self.assertEqual(gate.classify(None, None, True, []), "abstained")
        self.assertEqual(gate.classify(None, ["dict"], True, []), "unsupported_claim")
        self.assertEqual(gate.classify("dict", ["str"], True, []), "disagreement")
        self.assertEqual(gate.classify("dict", ["dict"], True, ["call-depth"]), "limited")
        self.assertEqual(gate.classify("dict", ["builtins.dict"], True, []), "exact")
        self.assertEqual(gate.classify("islice", ["itertools.islice"], True, []), "exact")
        self.assertEqual(gate.classify("islice", ["other.islice"], True, []), "disagreement")

    def test_missing_modified_or_oversized_input_never_reaches_zip_or_ast(self):
        with tempfile.TemporaryDirectory() as work:
            wheel = Path(work) / gate.WHEEL
            with patch.object(gate.zipfile, "ZipFile", side_effect=AssertionError("unverified archive opened")), \
                    patch.object(gate.ast, "parse", side_effect=AssertionError("unverified source parsed")):
                with self.assertRaisesRegex(ValueError, "regular local wheel"):
                    gate.run(wheel)
                for data in (b"not a wheel", b"a" * (gate.ARCHIVE_CAP + 1)):
                    wheel.write_bytes(data)
                    with self.assertRaisesRegex(ValueError, "incorrect archive size or SHA-256"):
                        gate.run(wheel)

    def test_exact_real_package_measurement_if_wheel_supplied(self):
        wheel = os.environ.get("FLOWTRELLIS_TOOLZ_WHEEL")
        if not wheel:
            self.skipTest("set FLOWTRELLIS_TOOLZ_WHEEL to the pinned wheel (no network needed)")
        self.assertEqual(gate.run(Path(wheel)), json.loads(gate.REFERENCE.read_text(encoding="utf-8")))
