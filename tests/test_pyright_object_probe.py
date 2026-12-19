"""Static Pyright reuse must not alter or silently invent native evidence."""
import ast
import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch


BENCHMARKS = Path(__file__).resolve().parents[1] / "benchmarks"
_spec = importlib.util.spec_from_file_location("pyright_object_probe", BENCHMARKS / "pyright_object_probe.py")
probe = importlib.util.module_from_spec(_spec)
with patch.object(sys, "path", [str(BENCHMARKS), *sys.path]):
    _spec.loader.exec_module(probe)


def diagnostic(path, location, label):
    return {"file": str(path), "severity": "information", "message": f'Type of "sample()" is "{label}"',
            "range": {"start": {"line": location, "character": 0}}}


class PyrightObjectProbeTests(unittest.TestCase):
    def test_select_top_level_bindings_and_probe_exact_signature(self):
        text = """
def valid(x, /, y, *, z):
    return [x, y, z]

def dynamic(*args):
    return args

async def pending():
    return 7

def repeated():
    return 1

def repeated():
    return 2
"""
        source, probes, skipped, _ = probe.instrument(text)
        ast.parse(source)
        self.assertEqual(skipped, 4)
        [(location, row)] = probes.items()
        self.assertEqual(row["native_types"], ["list"])
        self.assertIn("valid(_arg0, _arg1, z=_arg2)", source.split("\n")[location])

    def test_keep_unknown_and_isolate_reference_differences(self):
        text = "def indeterminate() -> str:\n    return opaque()\n\ndef plain():\n    return 1\n"
        _, probes, _, _ = probe.instrument(text)
        target = Path("target.py").resolve()
        one, two = probes
        raw = {"version": probe.PIN, "generalDiagnostics": [
            diagnostic(target, one, "str"), diagnostic(target, two, "Literal[1]"),
            diagnostic(target.with_name("elsewhere.py"), one, "bytes"), diagnostic(target, 0, "bytes"),
        ]}
        got = probe.observations(raw, target, probes)
        self.assertIsNone(got[0]["native_types"])
        self.assertEqual(got[0]["pyright_types"], ["str"])
        self.assertEqual(got[0]["relation"], "pyright-only")
        self.assertEqual(got[1]["relation"], "agree")

    def test_no_guess_for_duplicate_missing_or_unknown_diagnostics(self):
        _, probes, _, _ = probe.instrument("def f():\n    return 1\ndef g():\n    return 2\ndef h():\n    return 3")
        target = Path("target.py").resolve()
        one, _, three = probes
        raw = {"version": probe.PIN, "generalDiagnostics": [
            diagnostic(target, one, "bytes"), diagnostic(target, one, "int"),
            diagnostic(target, three, "int | Unknown"),
        ]}
        got = probe.observations(raw, target, probes)
        self.assertEqual([row["pyright_status"] for row in got], ["ambiguous", "missing", "unknown"])
        self.assertTrue(all(row["pyright_types"] is None for row in got))
        with self.assertRaisesRegex(ValueError, "expected output"):
            probe.observations({**raw, "version": "0.0.0"}, target, probes)

    def test_reject_wrong_installation_before_executing_a_tool(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            module = root / "subject" / "sample.py"
            module.parent.mkdir()
            module.touch()
            package = root / "pyright"
            package.mkdir()
            (package / "index.js").touch()
            (package / "package.json").write_text(json.dumps({"name": "pyright", "version": "0.0.0"}), encoding="utf-8")
            node = root / "node"
            node.touch()
            with patch.object(probe.subprocess, "run") as run:
                with self.assertRaisesRegex(ValueError, "installed npm package"):
                    probe.compare(module, package, node)
                run.assert_not_called()

    def test_cap_source_and_reference_inputs(self):
        with tempfile.TemporaryDirectory() as tmp:
            file = Path(tmp) / "large"
            file.write_bytes(b"0123456789")
            with self.assertRaisesRegex(ValueError, "exceeds"):
                probe.read_bounded(file, 8)
            self.assertEqual(probe.read_bounded(file, 10), b"0123456789")
