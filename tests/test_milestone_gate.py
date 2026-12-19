"""Verify the preview/release boundary without rerunning nested test suites."""
import contextlib
import importlib.util
import io
import json
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import patch


path = Path(__file__).resolve().parents[1] / "benchmarks/milestone_gate.py"
spec = importlib.util.spec_from_file_location("milestone_gate", path)
gate = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = gate
spec.loader.exec_module(gate)


class MilestoneGateTest(unittest.TestCase):
    def invoke(self, *args, status="passed", astroid=True):
        with patch.object(gate, "execute", side_effect=lambda c: {"check": c.name, "status": status}) as execute, \
                patch.object(gate, "checkout", return_value={"revision": "local", "working_tree": "clean"}), \
                patch.object(gate, "pinned_astroid", return_value=astroid), \
                contextlib.redirect_stdout(io.StringIO()) as out:
            code = gate.main(args)
        return code, json.loads(out.getvalue()), [call.args[0].name for call in execute.call_args_list]

    def test_scoped_success_never_means_release_ready(self):
        for milestone in gate.MILESTONES:
            with self.subTest(milestone=milestone):
                code, report, _ = self.invoke("--milestone", milestone)
                self.assertEqual(code, 0)
                self.assertEqual(set(report["milestones"]), {milestone})
                row = report["milestones"][milestone]
                self.assertEqual(row["scoped_checks"], "passed-scoped")
                self.assertEqual(row["release"], "blocked")
                self.assertTrue(row["release_prerequisites"])
                self.assertEqual(self.invoke("--milestone", milestone, "--require", "release")[0], 1)

    def test_all_keeps_milestone_specific_prerequisites(self):
        _, report, _ = self.invoke()
        self.assertEqual(set(report["milestones"]), set(gate.MILESTONES))
        self.assertEqual({m: {x["id"] for x in r["release_prerequisites"]}
                          for m, r in report["milestones"].items()},
                         {m: {x[0] for x in entries} for m, entries in gate.OPEN.items()})

    def test_requested_missing_reference_is_not_a_pass(self):
        code, report, called = self.invoke("--milestone", "dev12", "--astroid", astroid=False)
        self.assertEqual(code, 2)
        row = report["milestones"]["dev12"]
        self.assertEqual(row["scoped_checks"], "not-run")
        self.assertFalse(any(c in called for c in ("astroid_parity", "third_party_shapes")))
        self.assertIn("astroid-prerequisite", [c["check"] for c in row["checks"] if c["status"] == "not-run"])

    def test_no_optional_fixtures_are_inferred(self):
        code, report, called = self.invoke("--milestone", "dev12", "--astroid")
        self.assertEqual(code, 0)
        self.assertIn("third_party_shapes", called)
        self.assertNotIn("astroid_cpython_sample", called)
        extras = [c["check"] for c in report["milestones"]["dev12"]["checks"] if c["status"] == "not-requested"]
        self.assertEqual(extras, ["astroid_cpython_sample"])

    def test_namespace_reference_requires_the_pins(self):
        for installed in (False, True):
            with self.subTest(installed=installed), patch.object(gate, "pinned_namespace", return_value=installed):
                code, report, called = self.invoke("--milestone", "dev13", "--namespace-reference")
            self.assertEqual(code, 0 if installed else 2)
            self.assertEqual("namespace-reference" in called, installed)
            self.assertEqual(report["milestones"]["dev13"]["release"], "blocked")

    def test_dirty_or_wrong_candidate_never_runs_checks(self):
        expected = "a" * 40
        for wrong in ({"revision": expected, "working_tree": "unverified"},
                      {"revision": "b" * 40, "working_tree": "clean"}):
            with self.subTest(state=wrong), patch.object(gate, "checkout", return_value=wrong), \
                    patch.object(gate, "execute") as run, contextlib.redirect_stdout(io.StringIO()) as out:
                code = gate.main(("--milestone", "dev13", "--candidate", expected))
                run.assert_not_called()
            self.assertEqual(code, 2)
            self.assertEqual(json.loads(out.getvalue())["candidate"]["status"], "not-verified")

    def test_candidate_pin_rejects_checkout_drift_without_approving_release(self):
        expected = "a" * 40
        clean = {"revision": expected, "working_tree": "clean"}
        for final_clean in (True, False):
            last = clean if final_clean else {**clean, "working_tree": "modified"}
            with self.subTest(final_clean=final_clean), patch.object(gate, "checkout", side_effect=[clean, clean, last]), \
                    patch.object(gate, "execute", side_effect=lambda c: {"check": c.name, "status": "passed"}), \
                    contextlib.redirect_stdout(io.StringIO()) as out:
                code = gate.main(("--milestone", "dev13", "--candidate", expected))
            data = json.loads(out.getvalue())
            self.assertEqual(code, 0 if final_clean else 2)
            self.assertEqual(data["candidate"]["status"], "verified" if final_clean else "not-verified")
            self.assertEqual(data["milestones"]["dev13"]["release"], "blocked")

    def test_failure_remains_failure(self):
        code, report, _ = self.invoke("--milestone", "dev14", status="failed")
        self.assertEqual(code, 1)
        self.assertEqual(report["milestones"]["dev14"]["scoped_checks"], "failed")

    def test_local_checks_are_opt_in_and_skip_no_review(self):
        _, preview, invoked = self.invoke("--milestone", "dev13")
        self.assertNotIn("full-local-suite", invoked)
        self.assertNotIn("local_checks", preview)
        code, report, invoked = self.invoke("--milestone", "dev13", "--local-ci")
        self.assertEqual(code, 0)
        self.assertFalse(report["hosted_workflows_started"])
        self.assertIn("full-local-suite", invoked)
        self.assertEqual({r["check"] for r in report["local_checks"]},
                         {c.name for c in gate.LOCAL})
        self.assertEqual(report["milestones"]["dev13"]["release"], "blocked")

    def test_local_only_failure_is_reported(self):
        def run(check):
            return {"check": check.name, "status": "failed" if check.name == "full-local-suite" else "passed"}
        with patch.object(gate, "execute", side_effect=run), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(gate.main(("--milestone", "dev13", "--local-ci")), 1)

    def test_all_skipped_is_not_a_green_test_report(self):
        proc = subprocess.CompletedProcess([], 0, stdout="", stderr=(
            "test_x ... skipped reason\nRan 1 test in 0.000s\n\nOK (skipped=1)\n"
        ))
        with patch.object(gate.subprocess, "run", return_value=proc) as run:
            observed = gate.execute(gate.NATIVE["dev14"][0])
        self.assertEqual(observed["status"], "not-run")
        self.assertEqual((observed["tests_run"], observed["tests_skipped"]), (0, 1))
        self.assertEqual(run.call_args.args[0][:4], [sys.executable, "-m", "unittest", "discover"])
        self.assertEqual(run.call_args.kwargs["cwd"], gate.ROOT)

    def test_timeout_and_fixture_path_redaction(self):
        safe_display = "<pinned-colorsys.py>"
        check = gate.Check("astroid_cpython_sample", ("benchmarks/astroid_cpython_sample.py",
                                                     "/private/sample.py", "--strict"))
        error = subprocess.TimeoutExpired(cmd=[], timeout=120)
        with patch.object(gate.subprocess, "run", side_effect=error):
            row = gate.execute(check)
        self.assertEqual(row["command"][-2], safe_display)
        self.assertEqual(row["error"], "TimeoutExpired")
        self.assertEqual(row["status"], "failed")
