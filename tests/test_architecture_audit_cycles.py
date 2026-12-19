"""Location-level native DC601 evidence and unchanged baseline identity."""
from contextlib import redirect_stdout, redirect_stderr
from dataclasses import replace
import hashlib
import io
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

from deadcode_suite import Analyzer, Report, TraceStep, apply_baseline, baseline_data
from deadcode_suite.reporting import filter_paths, fingerprint, to_sarif
from flowtrellis.architecture import architecture_report
from flowtrellis.cli import main


class ArchitectureAuditCycles(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)

    def put(self, rel, code):
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(code, encoding="utf-8")

    def report(self):
        return Analyzer(self.root, checks=("architecture",)).run()

    def simple_cycle(self):
        self.put("a.py", "# first package\n\nimport b\n")
        self.put("b.py", "# second package\n\n# commentary\nimport a\n")

    def test_shortest_anchored_cycle_is_located_in_audit_and_preview(self):
        self.put("a.py", "# a\nimport b\nimport z\n")
        self.put("b.py", "import c\n")
        self.put("c.py", "import d\n")
        self.put("d.py", "import a\n")
        self.put("z.py", "\n\nimport a\n")
        finding, = self.report().findings
        self.assertEqual((finding.path, finding.line, finding.severity), ("a.py", 3, "medium"))
        self.assertEqual(finding.trace, (
            TraceStep("a.py", 3, "Module-scope import: a -> z"),
            TraceStep("z.py", 3, "Module-scope import: z -> a"),
        ))
        preview = architecture_report(self.root)
        self.assertEqual(preview["cycles"][0]["modules"], ["a", "b", "c", "d", "z"])
        self.assertEqual([(edge["path"], edge["line"]) for edge in preview["cycle_witnesses"][0]["edges"]],
                         [(step.path, step.line) for step in finding.trace])

    def test_eager_subcycle_need_not_visit_primary_component_member(self):
        self.put("a.py", "# anchor\ndef attach():\n    import z\n")
        self.put("y.py", "import z\nimport a\n")
        self.put("z.py", "\nimport y\n")
        finding, = self.report().findings
        self.assertEqual((finding.path, finding.line, finding.severity), ("a.py", 3, "medium"))
        self.assertEqual(finding.message, "Potential import cycle among: a, y, z")
        self.assertEqual(finding.trace, (
            TraceStep("y.py", 1, "Module-scope import: y -> z"),
            TraceStep("z.py", 2, "Module-scope import: z -> y"),
        ))

    def test_deferred_cycle_keeps_low_severity_and_distinguishes_edge_phase(self):
        self.put("a.py", "\nimport b\n")
        self.put("b.py", "def runner():\n    import a\n")
        finding, = self.report().findings
        self.assertEqual((finding.severity, finding.line), ("low", 2))
        self.assertEqual(finding.trace, (
            TraceStep("a.py", 2, "Module-scope import: a -> b"),
            TraceStep("b.py", 2, "Function-local import: b -> a"),
        ))

    def test_exact_legacy_fingerprint_and_schema_one_baseline_survive(self):
        self.simple_cycle()
        report = self.report()
        finding, = report.findings
        # The schema-1 fingerprint input from the old native DC601 result.
        fields = ["DC601", "a.py", "Potential import cycle among: a, b", "medium", "medium", [], []]
        expected = hashlib.sha256(json.dumps(fields, ensure_ascii=True, separators=(",", ":")).encode())
        self.assertEqual(fingerprint(finding), expected.hexdigest())
        old = Report(report.checks, report.files_analyzed, (replace(finding, line=1, trace=()),), ())
        self.assertEqual(apply_baseline(report, baseline_data(old)).findings, ())
        other = replace(finding, rule="DC999")
        self.assertNotEqual(fingerprint(other), fingerprint(replace(other, trace=())))

    def test_exact_trace_paths_feed_changed_views_and_sarif(self):
        self.simple_cycle()
        report = self.report()
        finding, = report.findings
        self.assertEqual(filter_paths(report, {"b.py"}).findings, (finding,))
        self.assertEqual(filter_paths(report, {"nested/b.py"}).findings, ())
        results = to_sarif(report)["runs"][0]["results"]
        locations = results[0]["codeFlows"][0]["threadFlows"][0]["locations"]
        self.assertEqual([(x["location"]["physicalLocation"]["artifactLocation"]["uri"],
                           x["location"]["physicalLocation"]["region"]["startLine"]) for x in locations],
                         [("a.py", 3), ("b.py", 4)])

    @unittest.skipUnless(shutil.which("git"), "git is not installed")
    def test_unified_changed_gate_reports_nonprimary_witness_file(self):
        self.simple_cycle()

        def git(*args):
            subprocess.run(["git", "-C", str(self.root), *args], check=True, capture_output=True)

        git("init")
        git("add", "a.py", "b.py")
        git("-c", "user.name=FlowTrellis fixtures", "-c", "user.email=fixture@example.invalid",
            "-c", "commit.gpgsign=false", "-c", "core.hooksPath=.empty-hooks", "commit", "-m", "fixture")
        self.put("b.py", "# shifted trace location\n\n\n\nimport a\n")
        stdout = io.StringIO()
        with redirect_stdout(stdout), redirect_stderr(io.StringIO()):
            status = main(["verify", str(self.root), "--scope", "code", "--changed", "HEAD"])
        result = json.loads(stdout.getvalue())
        self.assertEqual(status, 1)
        self.assertEqual(result["gate"]["paths"], ["b.py"])
        finding, = [f for f in result["findings"] if f["rule"] == "DC601"]
        self.assertEqual(finding["path"], "a.py")
        self.assertEqual(finding["trace"][-1]["path"], "b.py")
        self.assertEqual(finding["trace"][-1]["line"], 5)

    def test_dag_or_legacy_self_import_does_not_add_native_findings(self):
        self.put("a.py", "import a\nimport b\n")
        self.put("b.py", "import c\n")
        self.put("c.py", "VALUE = 1\n")
        self.assertEqual(self.report().findings, ())
