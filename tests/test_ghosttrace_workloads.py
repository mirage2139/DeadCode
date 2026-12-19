"""Cross-platform contract for passive multi-workload comparisons."""
import contextlib
import hashlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from flowtrellis import ghosttrace as gt
from flowtrellis.ghosttrace import workload_matrix


def lines(hits=(), misses=(), excluded=()):
    return {"executed_lines": list(hits), "missing_lines": list(misses),
            "excluded_lines": list(excluded)}


class WorkloadsTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def run_files(self, number, entries, sources=None):
        coverage = self.root / f'private-workload-{number}.json'
        coverage.write_text(json.dumps({"meta": {"format": 3, "private_label": str(number)},
                                        "files": entries}), encoding="utf-8")
        manifest = self.root / f'private-manifest-{number}.json'
        manifest.write_text(json.dumps({
            "schema_version": 1, "kind": gt.MANIFEST_KIND, "artifact_role": "coverage",
            "artifact_sha256": hashlib.sha256(coverage.read_bytes()).hexdigest(),
            "source_files": {p: "a"*64 for p in entries} if sources is None else sources,
        }), encoding="utf-8")
        return coverage, manifest

    def invoke(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            status = gt.main([str(a) for a in args])
        return status, out.getvalue(), err.getvalue()

    def test_distributions_three_runs_preserve_unknowns_and_witness_indices(self):
        runs = [self.run_files(1, {"never-import.py": lines([1, 2, 4], [3, 5, 6], [4])}),
                self.run_files(2, {"never-import.py": lines([1, 4, 6], [2, 3, 5])}),
                self.run_files(3, {"never-import.py": lines([1, 2, 4, 6], [3])})]
        result = workload_matrix(runs)
        self.assertEqual(result["files"], [{
            "path": "never-import.py", "status": "matching_source_bytes",
            "counts": {"observed_in_all": 1, "observed_in_some": 2, "missing_in_all": 1, "unknown": 2},
        }])
        self.assertEqual([(d["line"], d["state"], d["observed_in"]) for d in result["line_details"]],
                         [(2, "observed_in_some", [1, 3]), (3, "missing_in_all", []),
                          (6, "observed_in_some", [2, 3])])
        self.assertFalse(result["detail_truncated"])
        self.assertNotIn("private", json.dumps(result))
        self.assertNotIn(str(self.root), json.dumps(result))
        self.assertEqual(result, workload_matrix(iter(runs)))

    def test_alignment_failure_does_not_emit_line_counts(self):
        a = self.run_files(1, {p: lines([1]) for p in ('x.py', 'y.py', 'z.py', 'a.py')})
        b = self.run_files(2, {p: lines([1]) for p in ('x.py', 'y.py', 'a.py')},
                           {"x.py": "b"*64, "a.py": "a"*64})
        result = workload_matrix([a, b])
        self.assertEqual([(r["path"], r["status"]) for r in result["files"]],
                         [("a.py", "matching_source_bytes"), ("x.py", "source_bytes_differ"),
                          ("y.py", "source_not_snapshotted"), ("z.py", "file_not_in_all_runs")])
        self.assertIsNone(result["files"][1]["counts"])
        self.assertIsNone(result["files"][2]["counts"])
        self.assertIsNone(result["files"][3]["counts"])
        self.assertEqual(result["detail_count"], 0)

    def test_details_are_bounded_but_totals_are_exact(self):
        first = self.run_files(1, {"z.py": lines(misses=[2]), "a.py": lines(misses=[2, 1])})
        second = self.run_files(2, {"z.py": lines(misses=[2]), "a.py": lines([2], [1])})
        with patch.object(gt, "MAX_CHANGED_DETAILS", 1):
            result = workload_matrix([first, second])
        self.assertTrue(result["detail_truncated"])
        self.assertEqual(result["detail_count"], 3)
        self.assertEqual((result["line_details"][0]["path"], result["line_details"][0]["line"]), ("a.py", 1))

    def test_duplicate_coverage_rejected_even_with_different_manifest_name(self):
        a = self.run_files(1, {"x.py": lines([1])})
        b = self.run_files(2, {"x.py": lines([1])})
        b[0].write_bytes(a[0].read_bytes())
        b[1].write_bytes(a[1].read_bytes())
        with self.assertRaisesRegex(gt.EvidenceError, "duplicate coverage"):
            workload_matrix([a, b])

    def test_artifact_replacement_breaks_binding(self):
        a = self.run_files(1, {"x.py": lines([1])})
        b = self.run_files(2, {"x.py": lines([1])})
        b[0].write_bytes(b[0].read_bytes()+b'\n')
        with self.assertRaisesRegex(gt.EvidenceError, "incompatible"):
            workload_matrix([a, b])

    def test_aggregate_budgets_include_duplicated_line_references(self):
        runs = [self.run_files(n, {"x.py": lines([1, 1, 1])}) for n in (1, 2)]
        for field, cap in [("MAX_FILES", 1), ("MAX_REFS", 5)]:
            with self.subTest(field=field), patch.object(gt, field, cap):
                with self.assertRaisesRegex(gt.EvidenceError, "aggregate"):
                    workload_matrix(runs)

    def test_number_of_workloads_checked_before_files_opened(self):
        nonexistent = ("absent.json", "absent-snap.json")
        for runs in [[], [nonexistent], [nonexistent]*9, [None, None]]:
            with self.subTest(n=len(runs)), patch.object(gt, "_read") as read:
                with self.assertRaises(gt.EvidenceError):
                    workload_matrix(runs)
                read.assert_not_called()

    def test_cli_delegation_and_modes_do_not_mix(self):
        a = self.run_files(1, {"x.py": lines([2])})
        b = self.run_files(2, {"x.py": lines(misses=[2])})
        args = ["--workload", *a, "--workload", *b]
        status, out, err = self.invoke(*args)
        self.assertEqual((status, err), (0, ""))
        self.assertEqual(json.loads(out), workload_matrix([a, b]))
        for tail in [("--same-checkout",), ("--findings-json", "other.json"),
                     ("--source-root", "."), ("--source", "other.py"),
                     ("--baseline-coverage", "other.json"), ("--coverage-manifest", "other.json")]:
            with self.subTest(tail=tail):
                status, out, error = self.invoke(*args, *tail)
                self.assertEqual((status, out), (2, ""))
                self.assertIn("workload matrix", error)
