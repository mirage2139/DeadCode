"""Contract for passive line-only LCOV and mixed-format evidence."""
import contextlib
import hashlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from deadcode_suite.model import Finding, Report
from flowtrellis import ghosttrace as gt


# Shape emitted by coverage.py 7.18.0, with fictional names and measurements.
_EXAMPLE = """SF:pkg/example.py
DA:1,1
DA:2,0
DA:4,1
DA:5,1
LF:4
LH:3
FN:5,5,private_name
FNDA:1,private_name
FNF:1
FNH:1
end_of_record
"""


class GhostTraceLCOVTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.coverage = self.root / "sample.lcov"
        self.coverage.write_text(_EXAMPLE, encoding="utf-8")
        self.findings = self.root / "findings.json"

    def json_coverage(self):
        path = self.root / "coverage.json"
        path.write_text(json.dumps({"meta": {"format": 3}, "files": {"pkg/example.py": {
            "executed_lines": [1, 2, 4], "missing_lines": [3, 5], "excluded_lines": [9],
        }}}), encoding="utf-8")
        return path

    def aligned_manifest(self, artifact):
        path = self.root / (artifact.name + ".manifest.json")
        path.write_text(json.dumps({
            "schema_version": 1, "kind": gt.MANIFEST_KIND, "artifact_role": "coverage",
            "artifact_sha256": hashlib.sha256(artifact.read_bytes()).hexdigest(),
            "source_files": {"pkg/example.py": "a" * 64},
        }), encoding="utf-8")
        return path

    def run_cli(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            status = gt.main([str(a) for a in args])
        return status, out.getvalue(), err.getvalue()

    def test_summary_separates_lcov_format_and_unreported_exclusions(self):
        status, out, err = self.run_cli("--coverage", self.coverage)
        self.assertEqual((status, err), (0, ""))
        result = json.loads(out)
        self.assertEqual(result["coverage"], {
            "format": "lcov", "sha256": hashlib.sha256(self.coverage.read_bytes()).hexdigest(),
            "files": [{"path": "pkg/example.py", "observed": 3, "not_observed_in_run": 1, "excluded": None}],
        })
        self.assertNotIn("private_name", out)
        self.assertNotIn(str(self.root), out)
        self.assertEqual(self.run_cli("--coverage-json", self.coverage)[:2], (2, ""))
        self.assertEqual(self.run_cli("--coverage-json", self.json_coverage())[0], 0)

    def test_annotation_reads_no_document_paths_and_preserves_static_report(self):
        findings = tuple(Finding("DC101", "code", "low", "pkg/example.py", line,
                                 "private explanation", "private advice") for line in (1, 2, 3))
        self.findings.write_text(json.dumps(Report(("code",), 1, findings, ()).to_dict()), encoding="utf-8")
        before = self.findings.read_bytes()
        with patch.object(gt.os, "open", wraps=gt.os.open) as opened:
            result = gt.summarize(self.coverage, self.findings, same_checkout=True)
        self.assertEqual([x.args[0] for x in opened.call_args_list], [self.coverage, self.findings])
        self.assertEqual([x["line_evidence"] for x in result["annotations"]],
                         ["observed", "not_observed_in_run", "unknown"])
        self.assertEqual(self.findings.read_bytes(), before)
        self.assertNotIn("private", json.dumps(result))

    def test_mixed_format_pair_and_matrix_keep_alignment_and_unknowns(self):
        baseline = self.json_coverage()
        left, right = self.aligned_manifest(self.coverage), self.aligned_manifest(baseline)
        result = gt.compare_runs(self.coverage, baseline, coverage_manifest=left, baseline_manifest=right)
        self.assertEqual((result["current"]["format"], result["baseline"]["format"]), ("lcov", 3))
        self.assertEqual(result["files"][0]["counts"],
                         dict(newly_observed=1, no_longer_observed=1,
                              observed_in_both=2, missing_in_both=0, unknown=2))
        self.assertEqual(result["changed_lines"], [
            {"path": "pkg/example.py", "line": 2, "change": "no_longer_observed"},
            {"path": "pkg/example.py", "line": 5, "change": "newly_observed"},
        ])
        result = gt.workload_matrix([(self.coverage, left), (baseline, right)])
        self.assertEqual(result["files"][0]["counts"],
                         dict(observed_in_all=2, observed_in_some=2, missing_in_all=0, unknown=2))
        self.assertFalse(result["source_revision_verified"])
        self.coverage.write_text(_EXAMPLE + "\n", encoding="utf-8")
        with self.assertRaisesRegex(gt.EvidenceError, "incompatible"):
            gt.compare_runs(self.coverage, baseline, coverage_manifest=left, baseline_manifest=right)

    def test_lcov_optional_fields_are_ignored_and_line_checksum_not_trusted(self):
        content = ("#private comment\r\nTN:private workload\r\nSF:pkg\\example.py\r\n"
                   "VER:private reference\r\nDA:1,2,+Pgg=\r\nBRDA:6,1,1,99\r\nBRF:1\r\n"
                   "BRH:1\r\nFNL:0,1,3\r\nFNA:0,2,private name\r\nLF:1\r\nLH:1\r\nend_of_record")
        self.coverage.write_bytes(content.encode("utf-8"))
        result = gt.summarize(self.coverage)
        self.assertEqual(result["coverage"]["files"], [
            {"path": "pkg/example.py", "observed": 1, "not_observed_in_run": 0, "excluded": None},
        ])
        for value in ("private", "+Pgg="):
            self.assertNotIn(value, json.dumps(result))

    def test_malformed_or_ambiguous_measurements_are_rejected_without_partial_output(self):
        records = (
            _EXAMPLE.removesuffix("end_of_record\n"), _EXAMPLE + _EXAMPLE,
            _EXAMPLE + _EXAMPLE.replace("pkg/example.py", r"pkg\example.py"),
            _EXAMPLE.replace("pkg/example.py", "../example.py"),
            _EXAMPLE.replace("pkg/example.py", "/actual/example.py"),
            _EXAMPLE.replace("pkg/example.py", r"C:\actual\example.py"),
            _EXAMPLE.replace("pkg/example.py", "example.c"),
            _EXAMPLE.replace("DA:1,1", "DA:1,1\nDA:1,0"),
            _EXAMPLE.replace("DA:1,1", "DA:1,1\nDA:1,1"),
            _EXAMPLE.replace("DA:1,1", "DA:1,-1"),
            _EXAMPLE.replace("DA:1,1", "DA:1,1,"),
            _EXAMPLE.replace("DA:1,1", "DA:0,1"),
            _EXAMPLE.replace("DA:1,1", "DA:10000001,1"),
            _EXAMPLE.replace("DA:1,1", "DA:1,100000000000000000000"),
            _EXAMPLE.replace("LF:4", "LF:5"),
            _EXAMPLE.replace("LH:3", "LH:3\nLH:3"),
            _EXAMPLE.replace("DA:1,1", "unknown-field:private data"),
            _EXAMPLE.replace("DA:1,1", "SF:other.py"),
            _EXAMPLE.replace("DA:1,1", "TN:private workload"),
            "TN:empty\n",
        )
        for i, record in enumerate(records):
            with self.subTest(case=i):
                self.coverage.write_text(record, encoding="utf-8")
                status, out, err = self.run_cli("--coverage", self.coverage)
                self.assertEqual((status, out), (2, ""))
                self.assertNotIn("private", err)
                self.assertNotIn(str(self.root), err)

    def test_input_limits(self):
        for limit, value in (("MAX_BYTES", 100), ("MAX_REFS", 3), ("MAX_FILES", 0)):
            with self.subTest(limit=limit), patch.object(gt, limit, value):
                status, out, _ = self.run_cli("--coverage", self.coverage)
                self.assertEqual((status, out), (2, ""))
        self.coverage.write_bytes(b"SF:app.py\nDA:1,1\n\xff")
        self.assertEqual(self.run_cli("--coverage", self.coverage)[:2], (2, ""))

    def test_workload_budget_covers_both_formats(self):
        baseline = self.json_coverage()
        with patch.object(gt, "MAX_REFS", 9):
            with self.assertRaisesRegex(gt.EvidenceError, "aggregate"):
                gt.workload_matrix([(self.coverage, self.aligned_manifest(self.coverage)),
                                    (baseline, self.aligned_manifest(baseline))])

    def test_snapshot_capture_binds_lcov_without_running_source(self):
        from flowtrellis import ghosttrace_snapshot as snapshot

        try:
            snapshot._directory_flags()
        except snapshot.SnapshotError:
            self.skipTest("directory-relative no-follow opens unavailable")
        root = self.root.resolve()
        (root / "pkg").mkdir()
        (root / "pkg/example.py").write_text("raise RuntimeError('must never execute')", encoding="utf-8")
        status, out, err = self.run_cli("--snapshot-coverage", self.coverage, "--source-root",
                                        root, "--source", "pkg/example.py")
        self.assertEqual((status, err), (0, ""))
        manifest = json.loads(out)
        self.assertEqual(manifest["artifact_sha256"], hashlib.sha256(self.coverage.read_bytes()).hexdigest())
        self.assertNotIn("must never execute", out)
