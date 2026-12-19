"""One safe deterministic command for agent-written Python changes."""
import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from deadcode_suite.engine import Analyzer
from deadcode_suite.reporting import write_baseline
from flowtrellis.cli import main
from flowtrellis.verify_cli import _changed_review


def invoke(*args):
    with contextlib.redirect_stdout(io.StringIO()) as out:
        code = main(["verify", *map(str, args)])
    return code, json.loads(out.getvalue())


class VerifyCliTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.workspace = Path(temporary.name)
        self.root = self.workspace / "project"
        self.root.mkdir()

    def write(self, name, text):
        (self.root / name).write_text(text, encoding="utf-8")

    def test_candidate_threshold_does_not_remove_lower_severities(self):
        self.write("probe.py", "import os\n")
        code, result = invoke(self.root, "--scope", "code", "--fail-on", "low")
        self.assertEqual(code, 1)
        self.assertEqual(result["gate"]["status"], "findings_at_threshold")
        self.assertTrue(result["offline"])
        self.assertFalse(result["executed_target"])
        self.assertTrue(any(f["rule"] == "DC101" for f in result["findings"]))
        code, result = invoke(self.root, "--scope", "code")
        self.assertEqual(code, 0)
        self.assertEqual(result["gate"]["status"], "clear_at_threshold")
        self.assertTrue(result["findings"])

    def test_incomplete_outranks_a_real_finding(self):
        self.write("bad.py", "def unfinished(:\n")
        self.write("probe.py", "import os\n")
        code, result = invoke(self.root, "--scope", "code", "--fail-on", "low")
        self.assertEqual(code, 2)
        self.assertFalse(result["complete"])
        self.assertEqual(result["gate"]["status"], "incomplete")
        self.assertTrue(any(f["rule"] == "DC101" for f in result["findings"]))

    def test_changed_hint_filters_output_but_does_not_claim_novelty(self):
        self.write("first.py", "import os\n")
        self.write("second.py", "import sys\n")
        with patch("flowtrellis.verify_cli.changed_paths", return_value={"second.py"}):
            code, result = invoke(self.root, "--scope", "code", "--changed", "HEAD", "--fail-on", "low")
        self.assertEqual(code, 1)
        self.assertEqual(result["changed_base"], "HEAD")
        self.assertFalse(result["baseline_used"])
        self.assertEqual({f["path"] for f in result["findings"]}, {"second.py"})

    def test_changed_existing_excluded_python_marks_gate_incomplete(self):
        self.write("excluded.py", "import os\n")
        self.write("pyproject.toml", '[tool.deadcode-suite]\nexclude = ["excluded.py"]\n')
        with patch("flowtrellis.verify_cli.changed_paths", return_value={"excluded.py", "removed.py", "README.md"}):
            code, result = invoke(self.root, "--scope", "code", "--changed", "HEAD")
        self.assertEqual(code, 2)
        self.assertEqual(result["gate"]["unreviewed_paths"], ["excluded.py"])
        self.assertEqual(result["changed_coverage"], {
            "parsed_python": [], "removed_python": ["removed.py"],
            "non_python": ["README.md"], "unreviewed_python": ["excluded.py"],
        })

    def test_changed_inaccessible_python_is_not_counted_as_deleted(self):
        changed = {"private.py", "gone.py", "checked.py", "README.md"}
        def stat_path(path):
            if path.name == "gone.py":
                raise FileNotFoundError
            if path.name == "private.py":
                raise PermissionError
            self.fail(f"unexpected call for {path.name}")
        with patch("flowtrellis.verify_cli.os.lstat", side_effect=stat_path):
            coverage = _changed_review(self.root, changed, {"checked.py"})
        self.assertEqual(coverage, {
            "parsed_python": ["checked.py"], "removed_python": ["gone.py"],
            "non_python": ["README.md"], "unreviewed_python": ["private.py"],
        })

    def test_baseline_selects_only_additional_findings(self):
        self.write("old.py", "import os\n")
        baseline = self.workspace / "baseline.json"
        write_baseline(Analyzer(self.root, checks=("code", "architecture")).run(), baseline)
        self.write("new.py", "import sys\n")
        code, result = invoke(self.root, "--scope", "code", "--baseline", baseline, "--fail-on", "low")
        self.assertEqual(code, 1)
        self.assertTrue(result["baseline_used"])
        self.assertEqual({f["path"] for f in result["findings"]}, {"new.py"})

    def test_target_is_neither_run_nor_changed(self):
        self.write("probe.py", "from pathlib import Path\nPath('ran').write_text('must not run')\n")
        with patch("deadcode_suite.advisory_cache.refresh_if_needed",
                   side_effect=AssertionError("network refresh is forbidden")):
            code, result = invoke(self.root, "--environment", "active")
        self.assertIn(code, (0, 1))
        self.assertTrue(result["complete"])
        self.assertEqual({p.name for p in self.root.iterdir()}, {"probe.py"})

    def test_explicit_null_baseline_is_not_equivalent_to_no_baseline(self):
        baseline = self.workspace / "baseline.json"
        baseline.write_text("null", encoding="utf-8")
        code, result = invoke(self.root, "--scope", "code", "--baseline", baseline)
        self.assertEqual(code, 2)
        self.assertEqual(result["gate"]["status"], "incomplete")

    def test_opt_in_heap_report_does_not_change_default_payload(self):
        self.write("probe.py", "def f():\n    box = [1]\n    same = box\n    same[0] = 2\n    return box[0]\n")
        _, default = invoke(self.root, "--scope", "code")
        self.assertNotIn("heap", default)
        code, result = invoke(self.root, "--scope", "code", "--heap", "probe:f")
        self.assertEqual(code, 0)
        self.assertEqual(result["heap"]["status"], "explained_within_model")
        self.assertEqual(result["heap"]["result"]["return_types"], ["int"])
        self.assertTrue(any(event["path"] == "probe.py" and event["line"] == 4
                            for event in result["heap"]["events"]))

    def test_opt_in_unknown_heap_cannot_be_a_clear_gate(self):
        self.write("probe.py", "def f(callback):\n    return callback()\n")
        code, result = invoke(self.root, "--scope", "code", "--heap", "probe:f")
        self.assertEqual(code, 2)
        self.assertEqual(result["heap"]["status"], "unknown")
        self.assertEqual(result["gate"]["status"], "incomplete")
        self.assertFalse(result["complete"])

    def test_bad_path_gives_json_with_exit_two(self):
        code, result = invoke(self.workspace / "missing")
        self.assertEqual(code, 2)
        self.assertEqual(result["status"], "incomplete")
        self.assertTrue(result["errors"])
