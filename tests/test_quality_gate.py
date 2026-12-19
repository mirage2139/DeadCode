"""Public contract for the deterministic check/fix reporting helper."""
from dataclasses import replace
import tempfile
import unittest
from pathlib import Path

from deadcode_suite import Analyzer, Finding, Report, TraceStep, baseline_data
from flowtrellis.quality_gate import quality_gate


class QualityGateTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)

    def put(self, rel, source):
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(source, encoding="utf-8")
        return path

    def scan(self):
        return Analyzer(self.root, checks=("code", "architecture")).run()

    def test_line_shift_and_current_new_fingerprint_preserve_exact_location(self):
        self.put("app.py", "import os\n")
        baseline = baseline_data(self.scan())
        self.put("app.py", "\n\nimport os\nimport sys\n")
        status, result = quality_gate(self.scan(), baseline=baseline, fail_on="low")
        self.assertEqual(status, 1)
        self.assertEqual(result["gate"]["new_occurrences"], 1)
        self.assertEqual(result["gate"]["scoped_findings"], 2)
        finding, = result["findings"]
        self.assertEqual((finding["line"], finding["path"]), (4, "app.py"))
        self.assertIn("sys", finding["message"])
        self.assertEqual(result["candidate_groups"][0]["location_identity"], "new-fingerprint")

    def test_identical_repeat_has_known_delta_but_not_which_line_is_new(self):
        self.put("app.py", "import os\n")
        baseline = baseline_data(self.scan())
        self.put("app.py", "import os\nimport os\n")
        status, result = quality_gate(self.scan(), baseline=baseline, fail_on="low")
        self.assertEqual(status, 1)
        self.assertEqual([f["line"] for f in result["findings"]], [1, 2])
        self.assertEqual(result["gate"]["new_occurrences"], 1)
        self.assertEqual(result["gate"]["candidate_locations"], 2)
        group, = result["candidate_groups"]
        self.assertEqual(group["finding_indexes"], [0, 1])
        self.assertEqual(group["location_identity"], "ambiguous-occurrence")

    def test_threshold_clear_preserves_reported_candidates(self):
        self.put("app.py", "import os\n")
        status, result = quality_gate(self.scan(), fail_on="medium")
        self.assertEqual(status, 0)
        self.assertEqual(result["gate"]["status"], "clear_at_threshold")
        self.assertEqual(result["gate"]["candidate_locations"], 1)
        self.assertIsNone(result["gate"]["new_occurrences"])
        self.assertEqual(result["summary"]["low"], 1)

    def test_global_incompleteness_takes_priority_even_when_path_filtered(self):
        self.put("app.py", "import os\n")
        self.put("broken.py", "!bad")
        status, result = quality_gate(self.scan(), paths=["app.py"], fail_on="low")
        self.assertEqual(status, 2)
        self.assertEqual(result["gate"]["status"], "incomplete")
        self.assertFalse(result["complete"])
        self.assertEqual(result["errors"][0]["path"], "broken.py")
        self.assertEqual(result["gate"]["at_threshold_occurrences"], 1)

    def test_exact_path_and_trace_filter_keeps_native_evidence(self):
        traced = Finding("Q1", "code", "medium", "pkg/consumer.py", 4, "review", "inspect",
                         "low", (TraceStep("pkg/provider.py", 9, "provider"),))
        similar = Finding("Q2", "code", "medium", "different/provider.py", 9, "review", "inspect")
        report = Report(("code",), 3, (similar, traced), ())
        status, result = quality_gate(report, paths=["pkg/provider.py"], analyzed_paths=[
            "pkg/provider.py", "pkg/consumer.py", "different/provider.py"])
        self.assertEqual(status, 1)
        finding, = result["findings"]
        self.assertEqual(finding["rule"], "Q1")
        self.assertEqual(finding["trace"], [{"path": "pkg/provider.py", "line": 9, "label": "provider"}])
        self.assertEqual(finding["confidence"], "low")
        self.assertEqual(result["gate"]["paths"], ["pkg/provider.py"])

    def test_missing_requested_path_is_not_claimed_reviewed_or_fixed(self):
        self.put("app.py", "import os\n")
        baseline = baseline_data(self.scan())
        self.put("app.py", "value = 1\n")
        report = self.scan()
        status, result = quality_gate(report, baseline=baseline, paths=["gone.py"], analyzed_paths=["app.py"])
        self.assertEqual(status, 2)
        self.assertFalse(result["complete"])
        self.assertEqual(result["gate"]["unreviewed_paths"], ["gone.py"])
        self.assertNotIn("resolved", result)
        status, result = quality_gate(report, baseline=baseline)
        self.assertEqual(status, 0)
        self.assertEqual(result["gate"]["new_occurrences"], 0)
        self.assertNotIn("resolved", result)

    def test_input_order_and_equivalent_scopes_make_stable_json(self):
        self.put("module_a.py", "import os\n")
        self.put("module_b.py", "import sys\n")
        report = self.scan()
        a = quality_gate(report, paths=["module_a.py", "module_b.py"])
        b = quality_gate(replace(report, findings=tuple(reversed(report.findings))),
                         paths=["module_b.py", "module_a.py", "module_b.py"])
        self.assertEqual(a, b)

    def test_malformed_scope_threshold_and_baseline_do_not_pass(self):
        self.put("app.py", "import os\n")
        report = self.scan()
        for opts in ({"paths": "../other.py"}, {"paths": ["/tmp/app.py"]},
                     {"paths": ["pkg/../app.py"]}, {"paths": ["./app.py"]},
                     {"fail_on": "unrecognized"}, {"baseline": {"schema": 1}}):
            with self.subTest(opts=opts), self.assertRaises(ValueError):
                quality_gate(report, **opts)
