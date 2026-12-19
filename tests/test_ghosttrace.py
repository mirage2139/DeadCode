"""Contract for offline, bounded, location-only runtime evidence."""
import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from deadcode_suite.model import Finding, Report
from flowtrellis import ghosttrace as gt


def entry(executed=(1, 150), missing=(2,), excluded=(3,)):
    return {"executed_lines": list(executed), "missing_lines": list(missing),
            "excluded_lines": list(excluded)}


class GhostTraceTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.cover = self.root / "coverage.json"
        self.static = self.root / "static.json"

    def write(self, files=None, fmt=3):
        data = {"meta": {"format": fmt}, "files": {"app.py": entry()} if files is None else files}
        self.cover.write_text(json.dumps(data), encoding="utf-8")
        return data

    def findings(self, locations):
        vals = tuple(Finding("DC101", "code", "low", path, line, "private text", "private advice")
                     for path, line in locations)
        self.static.write_text(json.dumps(Report(("code",), 1, vals, ()).to_dict()), encoding="utf-8")

    def invoke(self, args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            status = gt.main(args)
        return status, out.getvalue(), err.getvalue()

    def join(self):
        return gt.summarize(self.cover, self.static, same_checkout=True)

    def test_artifact_only_summary_is_deterministic_and_deduplicated(self):
        self.write({"z.py": entry([]), "a.py": entry([4, 4, 1])}, fmt=2)
        args = ["--coverage-json", str(self.cover)]
        status, out, err = self.invoke(args)
        self.assertEqual((status, err), (0, ""))
        self.assertEqual(out, self.invoke(args)[1])
        obj = json.loads(out)
        self.assertEqual(obj["coverage"]["sha256"], hashlib.sha256(self.cover.read_bytes()).hexdigest())
        self.assertEqual([r["path"] for r in obj["coverage"]["files"]], ["a.py", "z.py"])
        self.assertEqual([r["observed"] for r in obj["coverage"]["files"]], [2, 0])
        self.assertIsNone(obj["static_report"])

    def test_join_retains_indices_unknowns_and_does_not_change_findings(self):
        self.write({"app.py": entry([1, 3])})
        self.findings([("app.py", n) for n in (1, 2, 3, 5, 1)] + [("other.py", 1), (".", 1)])
        old = self.static.read_bytes()
        doc = self.join()
        rows = doc["annotations"]
        self.assertEqual([r["finding_index"] for r in rows], list(range(7)))
        self.assertEqual([r["line_evidence"] for r in rows], [
            "observed", "not_observed_in_run", "unknown", "unknown", "observed", "unknown", "unknown"])
        self.assertEqual([r["reason"] for r in rows], ["executed_line", "reported_missing_line",
                         "excluded_from_measurement", "line_not_reported", "executed_line",
                         "file_not_reported", "file_not_reported"])
        self.assertEqual(doc["coverage"]["files"][0]["observed"], 1)
        self.assertFalse(doc["source_revision_verified"])
        self.assertEqual(doc["static_report"]["sha256"], hashlib.sha256(old).hexdigest())
        self.assertEqual(self.static.read_bytes(), old)

    def test_no_project_files_required_or_opened_no_reports_written(self):
        # The named source does not exist. Parsing an authorized report must
        # neither find nor import a file that happens to have the recorded name.
        self.write({"absent/not_importable.py": entry()})
        self.findings([("absent/not_importable.py", 1)])
        existing = sorted(self.root.iterdir())
        real = os.open
        with patch.object(gt.os, "open", side_effect=real) as opened:
            self.assertEqual(self.join()["annotations"][0]["line_evidence"], "observed")
            self.assertEqual([c.args[0] for c in opened.call_args_list], [self.cover, self.static])
        self.assertEqual(sorted(self.root.iterdir()), existing)

    def test_contexts_messages_and_ancillary_metadata_never_exported(self):
        extra = entry()
        extra["contexts"] = {"1": ["private test context"]}
        extra["functions"] = {"private_name": {"arguments": "private value"}}
        self.write({"app.py": extra})
        self.findings([("app.py", 1)])
        encoded = json.dumps(self.join())
        self.assertNotIn("private", encoded)
        self.assertNotIn(str(self.root), encoded)

    def test_incomplete_static_input_remains_incomplete(self):
        self.write()
        self.findings([("app.py", 1)])
        doc = json.loads(self.static.read_bytes())
        doc["complete"] = False
        self.static.write_text(json.dumps(doc), encoding="utf-8")
        self.assertIs(self.join()["static_report"]["complete"], False)

    def test_join_requires_explicit_same_checkout_assertion(self):
        self.write()
        self.findings([])
        for args in (["--findings-json", str(self.static)], ["--same-checkout"]):
            status, out, err = self.invoke(["--coverage-json", str(self.cover), *args])
            self.assertEqual((status, out), (2, ""))
            self.assertIn("same-checkout", err)

    def test_windows_relative_separators_canonicalized_but_collisions_refused(self):
        self.write({r"pkg\module.py": entry()})
        self.findings([("pkg/module.py", 1)])
        self.assertEqual(self.join()["annotations"][0]["line_evidence"], "observed")
        self.write({r"pkg\module.py": entry(), "pkg/module.py": entry()})
        with self.assertRaises(gt.EvidenceError):
            self.join()

    def test_invalid_filenames_and_unsupported_schema_rejected(self):
        for path in ("/tmp/a.py", "../a.py", "./a.py", "p//a.py", r"C:\a.py",
                     r"\\server\share\p.py", "secret\x1b.py", "pkg/x.txt"):
            with self.subTest(path=path):
                self.write({path: entry()})
                with self.assertRaises(gt.EvidenceError):
                    gt.summarize(self.cover)
        for version in (None, 1, 4, True, 2.0, "3"):
            with self.subTest(version=version):
                self.write(fmt=version)
                with self.assertRaises(gt.EvidenceError):
                    gt.summarize(self.cover)

    def test_invalid_line_states_and_schema_rejected_as_a_whole(self):
        bad = (entry([0]), entry([-1]), entry([True]), entry([1.5]), entry(["5"]),
               entry([gt.MAX_LINE + 1]), entry([2]), entry([], [3]),
               {}, {"executed_lines": 1, "missing_lines": [], "excluded_lines": []})
        for row in bad:
            with self.subTest(row=row):
                self.write({"good.py": entry(), "bad.py": row})
                status, out, _ = self.invoke(["--coverage-json", str(self.cover)])
                self.assertEqual((status, out), (2, ""))

    def test_report_and_collection_limits_apply_before_results(self):
        self.write()
        self.findings([("app.py", 1)])
        for cap in ("MAX_BYTES", "MAX_FILES", "MAX_REFS", "MAX_FINDINGS"):
            with self.subTest(cap=cap), patch.object(gt, cap, 0), self.assertRaises(gt.EvidenceError):
                self.join()

    def test_bounded_utf8_json_errors_do_not_echo_document(self):
        for raw in (b'{"private": 1, "private": 2}', b'{"num":NaN}', b"\xff", b"[]",
                    b"[" * 1500 + b"]" * 1500):
            self.cover.write_bytes(raw)
            status, out, err = self.invoke(["--coverage-json", str(self.cover)])
            self.assertEqual((status, out), (2, ""))
            self.assertNotIn("private", err)
            self.assertNotIn(str(self.cover), err)

    def test_invalid_static_metadata_rejected_instead_of_dropping_rows(self):
        self.write()
        self.findings([("app.py", 1)])
        original = json.loads(self.static.read_bytes())
        for fields in ({"line": True}, {"rule": "arbitrary private text"}, {"path": "../bad.py"}):
            self.static.write_text(json.dumps({**original, "findings": [{**original["findings"][0], **fields}]}),
                                   encoding="utf-8")
            with self.assertRaises(gt.EvidenceError):
                self.join()

    def test_nonregular_artifact_rejected(self):
        with self.assertRaises(gt.EvidenceError):
            gt.summarize(self.root)
        with self.assertRaises(gt.EvidenceError):
            gt.summarize(self.root / "not-here.json")
        if hasattr(os, "mkfifo"):
            fifo = self.root / "fifo"
            os.mkfifo(fifo)
            with self.assertRaises(gt.EvidenceError):
                gt.summarize(fifo)

    def test_symlink_artifact_rejected(self):
        self.write()
        link = self.root / "link.json"
        try:
            link.symlink_to(self.cover)
        except (OSError, NotImplementedError):
            self.skipTest("local filesystem does not support symlinks for this user")
        with self.assertRaises(gt.EvidenceError):
            gt.summarize(link)


def snapshot_supported():
    return os.open in os.supports_dir_fd and hasattr(os, "O_NOFOLLOW") and hasattr(os, "O_DIRECTORY")


@unittest.skipUnless(snapshot_supported(), "safe directory-relative opens unavailable")
class GhostTraceSnapshotTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.cover = self.root / "coverage.json"
        self.static = self.root / "static.json"
        self.left = self.root / "left.json"
        self.right = self.root / "right.json"
        self.paths = ("app.py", "pkg/worker.py", "unselected.py")
        (self.root / "pkg").mkdir()
        for path in self.paths:
            (self.root / path).write_text("raise RuntimeError('must never be run')\n", encoding="utf-8")
        self.save(self.cover, {"meta": {"format": 3}, "files": {p: entry([1]) for p in self.paths}})
        findings = tuple(Finding("DC101", "code", "low", p, 1, "private text", "private advice") for p in self.paths)
        self.save(self.static, Report(("code",), 3, findings, ()).to_dict())

    def save(self, path, value):
        path.write_text(json.dumps(value), encoding="utf-8")

    def snapshot(self, role, paths=("app.py", "pkg/worker.py")):
        artifact, manifest = (self.cover, self.left) if role == "coverage" else (self.static, self.right)
        result = gt.capture_snapshot(artifact, role, self.root, paths)
        self.save(manifest, result)
        return result

    def join(self):
        return gt.summarize(self.cover, self.static, coverage_manifest=self.left, findings_manifest=self.right)

    def test_selected_source_snapshot_is_deterministic_and_does_not_export_contents(self):
        result = self.snapshot("coverage")
        self.assertEqual(list(result["source_files"]), list(self.paths[:2]))
        self.assertEqual(result["artifact_sha256"], hashlib.sha256(self.cover.read_bytes()).hexdigest())
        self.assertEqual(result["source_files"]["app.py"], hashlib.sha256((self.root / "app.py").read_bytes()).hexdigest())
        self.assertEqual(result, self.snapshot("coverage", tuple(reversed(self.paths[:2]))))
        encoded = json.dumps(result)
        self.assertNotIn(str(self.root), encoded)
        self.assertNotIn("must never be run", encoded)

    def test_byte_alignment_checks_files_independently_and_retains_all_findings(self):
        self.snapshot("coverage")
        (self.root / "pkg/worker.py").write_text("# shifted source\n", encoding="utf-8")
        self.snapshot("findings")
        report = self.join()
        rows = report["annotations"]
        self.assertEqual([(r["finding_index"], r["line_evidence"], r["reason"]) for r in rows], [
            (0, "observed", "executed_line"), (1, "unknown", "source_bytes_differ"),
            (2, "unknown", "source_not_snapshotted")])
        self.assertEqual(report["static_report"]["alignment"], "paired_source_snapshots")
        self.assertEqual(report["source_alignment"]["trust"], "caller_captured_alongside_artifacts")
        self.assertFalse(report["source_revision_verified"])

    def test_join_never_reopens_source_even_if_checkout_is_gone(self):
        self.snapshot("coverage", self.paths)
        self.snapshot("findings", self.paths)
        for path in self.paths:
            (self.root / path).unlink()
        self.assertEqual([r["line_evidence"] for r in self.join()["annotations"]], ["observed"] * 3)

    def test_manifest_digest_binds_exact_artifact_bytes(self):
        self.snapshot("coverage")
        self.snapshot("findings")
        self.cover.write_bytes(self.cover.read_bytes() + b"\n")
        with self.assertRaisesRegex(gt.EvidenceError, "incompatible"):
            self.join()

    def test_bad_role_noncanonical_path_and_malformed_content_digest_are_rejected(self):
        source = self.snapshot("coverage")
        self.snapshot("findings")
        for changed in ({"artifact_role": "findings"}, {"schema_version": True},
                        {"source_files": {r"pkg\worker.py": "a" * 64}},
                        {"source_files": {"app.py": "0"*63}}, {"source_files": {"../worker.py": "a" * 64}}):
            with self.subTest(changed=changed):
                self.save(self.left, {**source, **changed})
                with self.assertRaises(gt.EvidenceError):
                    self.join()

    def test_join_modes_do_not_mix_or_fall_back(self):
        for kwargs in ({"coverage_manifest": self.left},
                       {"findings_manifest": self.right},
                       {"coverage_manifest": self.left, "findings_manifest": self.right, "same_checkout": True}):
            with self.subTest(kwargs=kwargs), self.assertRaises(gt.EvidenceError):
                gt.summarize(self.cover, self.static, **kwargs)

    def test_source_snapshot_rejects_traversal_absolute_paths_duplicates_and_hidden_files(self):
        for paths in ([], ["../secret.py"], ["pkg/../../other.py"], [str(self.root / "app.py")],
                      [".venv/pkg.py"], ["pkg/script.sh"], ["pkg/worker.py", r"pkg\worker.py"]):
            with self.subTest(paths=paths), self.assertRaises(gt.EvidenceError):
                self.snapshot("coverage", paths)
        with self.assertRaises(gt.EvidenceError):
            gt.capture_snapshot(self.cover, "coverage", self.root / "pkg" / "..", ["app.py"])

    def test_source_snapshots_reject_directory_symlinks_file_symlinks_and_root_aliases(self):
        # Even links staying within the root must be refused.
        (self.root / "pkg_link").symlink_to(self.root / "pkg", target_is_directory=True)
        (self.root / "linked.py").symlink_to(self.root / "app.py")
        for path in ("pkg_link/worker.py", "linked.py"):
            with self.subTest(path=path), self.assertRaises(gt.EvidenceError):
                self.snapshot("coverage", [path])
        with self.assertRaises(gt.EvidenceError):
            gt.capture_snapshot(self.cover, "coverage", self.root / "pkg_link", ["worker.py"])

    def test_source_snapshots_reject_fifo_hardlink_and_missing_source(self):
        candidates = ["missing.py"]
        if hasattr(os, "mkfifo"):
            os.mkfifo(self.root / "fifo.py")
            candidates.append("fifo.py")
        os.link(self.root / "app.py", self.root / "hardlink.py")
        for path in (*candidates, "hardlink.py", "app.py"):
            with self.subTest(path=path), self.assertRaises(gt.EvidenceError):
                self.snapshot("coverage", [path])

    def test_source_byte_budgets_are_enforced(self):
        from flowtrellis import ghosttrace_snapshot as snapshot
        for key in ("MAX_SOURCE_BYTES", "MAX_SNAPSHOT_BYTES"):
            with self.subTest(key=key), patch.object(snapshot, key, 0), self.assertRaises(gt.EvidenceError):
                self.snapshot("coverage")

    def test_product_dispatch_captures_manifest_on_stdout_only(self):
        from flowtrellis.cli import main
        before = sorted(self.root.iterdir())
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            status = main(["ghosttrace", "--snapshot-coverage", str(self.cover),
                           "--source-root", str(self.root), "--source", "app.py"])
        self.assertEqual(status, 0)
        self.assertEqual(set(json.loads(out.getvalue())["source_files"]), {"app.py"})
        self.assertEqual(sorted(self.root.iterdir()), before)

    def test_compare_runs_labels_measured_changes_without_treating_unknowns_as_losses(self):
        baseline = self.root / "baseline.json"
        baseline_manifest = self.root / "baseline-manifest.json"
        self.save(baseline, {"meta": {"format": 2}, "files": {
            "app.py": entry([1, 2, 4, 8], [5, 6, 7], [9]),
            "pkg/worker.py": entry([3], [], []),
            "baseline_only.py": entry([1]),
        }})
        self.save(baseline_manifest, gt.capture_snapshot(baseline, "coverage", self.root, self.paths[:2]))
        (self.root / "pkg/worker.py").write_text("# changed since baseline\n", encoding="utf-8")
        self.save(self.cover, {"meta": {"format": 3}, "files": {
            "app.py": entry([1, 5, 7, 9], [2, 6, 10], [4, 9]),
            "pkg/worker.py": entry([4], [3], []),
            "unselected.py": entry([1]),
        }})
        self.snapshot("coverage")

        def compare():
            return gt.compare_runs(self.cover, baseline, coverage_manifest=self.left,
                                   baseline_manifest=baseline_manifest)
        result = compare()
        self.assertEqual([(r["line"], r["change"]) for r in result["changed_lines"]], [
            (2, "no_longer_observed"), (5, "newly_observed"), (7, "newly_observed")])
        self.assertEqual(result["changed_line_count"], 3)
        self.assertFalse(result["detail_truncated"])
        self.assertEqual(result["files"], [
            {"path": "app.py", "status": "matching_source_bytes", "counts": {
                "newly_observed": 2, "no_longer_observed": 1, "observed_in_both": 1,
                "missing_in_both": 1, "unknown": 4}},
            {"path": "baseline_only.py", "status": "file_not_in_both_runs", "counts": None},
            {"path": "pkg/worker.py", "status": "source_bytes_differ", "counts": None},
            {"path": "unselected.py", "status": "file_not_in_both_runs", "counts": None}])
        with patch.object(gt, "MAX_CHANGED_DETAILS", 1):
            clipped = compare()
        self.assertEqual(clipped["changed_lines"], result["changed_lines"][:1])
        self.assertEqual(clipped["changed_line_count"], 3)
        self.assertEqual(clipped["files"], result["files"])
        self.assertTrue(clipped["detail_truncated"])
        with self.assertRaises(gt.EvidenceError):
            gt.compare_runs(self.cover, baseline, coverage_manifest=baseline_manifest,
                            baseline_manifest=self.left)

    def test_compare_cli_requires_both_bound_snapshots_and_has_no_static_join_fallback(self):
        self.snapshot("coverage")
        args = ["--coverage-json", str(self.cover), "--baseline-coverage", str(self.cover)]
        for opts in ([], ["--same-checkout"], ["--coverage-manifest", str(self.left)]):
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                self.assertEqual(gt.main([*args, *opts]), 2)
            self.assertEqual(out.getvalue(), "")
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(gt.main([*args, "--coverage-manifest", str(self.left),
                                      "--baseline-manifest", str(self.left)]), 0)
        self.assertEqual(json.loads(out.getvalue())["changed_line_count"], 0)
