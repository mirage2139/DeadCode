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
