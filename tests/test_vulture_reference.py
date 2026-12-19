"""Location-only comparisons never change or suppress native findings."""
import tempfile
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from deadcode_suite.engine import Analyzer
from flowtrellis import vulture_reference as ref


class Reference:
    exit_code = 0

    def __init__(self):
        self.input = []

    def scan(self, code, filename):
        self.input.append((filename, code))

    def get_unused_code(self, min_confidence):
        self.confidence = min_confidence
        return [
            SimpleNamespace(filename=Path("example.py"), first_lineno=1, typ="import", confidence=90),
            SimpleNamespace(filename=Path("example.py"), first_lineno=1, typ="import", confidence=100),
            SimpleNamespace(filename=Path("example.py"), first_lineno=2, typ="variable", confidence=60),
            SimpleNamespace(filename=Path("unscanned.py"), first_lineno=1, typ="import", confidence=100),
        ]


class VultureReferenceTests(unittest.TestCase):
    def test_same_source_and_location_only_merge_without_changing_audit(self):
        with tempfile.TemporaryDirectory() as directory:
            p = Path(directory)
            raw = "import os\n_unused = 1\nraise RuntimeError('must never execute')\n"
            (p / "example.py").write_text(raw, encoding="utf-8")
            before = Analyzer(p, checks=("code",)).run().to_dict()
            peer = Reference()
            with patch.object(ref, "vulture_engine", return_value=peer):
                report = ref.compare_unused(p)
            after = Analyzer(p, checks=("code",)).run().to_dict()
            self.assertEqual(before, after)
            self.assertTrue(report["complete"])
            self.assertEqual(peer.input, [("example.py", raw)])
            self.assertEqual(peer.confidence, 60)
            self.assertEqual(report["counts"], {"both": 1, "native_only": 0, "vulture_only": 1})
            self.assertEqual(report["locations"][0]["vulture_confidence"], 100)
            self.assertNotIn("unscanned.py", [r["path"] for r in report["locations"]])

    def test_incomplete_native_input_is_visible(self):
        with tempfile.TemporaryDirectory() as directory:
            p = Path(directory)
            (p / "bad.py").write_text("def unfinished(:\n", encoding="utf-8")
            with patch.object(ref, "vulture_engine", return_value=Reference()):
                report = ref.compare_unused(p)
            self.assertFalse(report["complete"])
            self.assertEqual(report["issue_paths"], ["bad.py"])

    def test_bad_optional_version_does_not_fall_back_silently(self):
        with patch.object(ref, "version", return_value="0"):
            with self.assertRaisesRegex(ValueError, "Vulture 2.16 required"):
                ref.vulture_engine()

    def test_limits_fail_without_partial_proof(self):
        with tempfile.TemporaryDirectory() as directory:
            p = Path(directory)
            (p / "example.py").write_text("foo = 1\n", encoding="utf-8")
            with patch.object(ref, "vulture_engine", return_value=Reference()), patch.object(ref, "MAX_BYTES", 1):
                with self.assertRaisesRegex(ValueError, "input exceeds"):
                    ref.compare_unused(p)


if __name__ == "__main__":
    unittest.main()
