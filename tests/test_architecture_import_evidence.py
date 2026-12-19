"""Public opt-in provenance for conservative from-import edges."""
import io
import json
from contextlib import redirect_stdout, redirect_stderr
from pathlib import Path
import tempfile
import unittest

from flowtrellis.architecture import architecture_report
from flowtrellis.cli import main


def records(report, field="edges"):
    return [(report[field][entry["edge_index"]], entry) for entry in report["import_evidence"][field]]


class ArchitectureImportEvidence(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)

    def put(self, rel, code=""):
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(code, encoding="utf-8")
        return path

    def audit(self, **kwargs):
        return architecture_report(self.root, include_import_evidence=True, **kwargs)

    def cli(self, *args, format="json"):
        stdout = io.StringIO()
        with redirect_stdout(stdout), redirect_stderr(io.StringIO()):
            status = main(["architecture-preview", str(self.root), "--format", format, *args])
        return status, json.loads(stdout.getvalue()) if format == "json" else stdout.getvalue()

    def test_namespace_qualified_from_base_and_possible_child_remain_distinct(self):
        self.put("apps/src/kit/plot/__init__.py")
        self.put("apps/src/kit/plot/axislines.py", "from kit.axes import mpl_axes as axes\n")
        # A same-named package attribute can be bound even though the child exists.
        self.put("libs/python/kit/axes/__init__.py", 'mpl_axes = "not a module"\n')
        self.put("libs/python/kit/axes/mpl_axes.py", "raise RuntimeError('must never execute')\n")
        roots = ("apps/src", "libs/python")
        report = self.audit(source_roots=roots)
        pairs = {edge["target"]: entry for edge, entry in records(report)}
        self.assertEqual(pairs["kit.axes"]["basis"], "direct-or-base")
        self.assertEqual(pairs["kit.axes"]["origins"], [
            {"column_byte": 1, "kind": "from-base", "relative_level": 0, "base_module": "kit.axes", "member": ""},
        ])
        self.assertEqual(pairs["kit.axes.mpl_axes"]["basis"], "child-candidate-only")
        self.assertEqual(pairs["kit.axes.mpl_axes"]["origins"], [
            {"column_byte": 1, "kind": "from-child-candidate", "relative_level": 0,
             "base_module": "kit.axes", "member": "mpl_axes"},
        ])
        # Opting in is presentation only, including unchanged completeness.
        self.assertEqual({k: v for k, v in report.items() if k != "import_evidence"},
                         architecture_report(self.root, source_roots=roots))

    def test_same_line_explicit_support_keeps_both_origins_and_uses_ast_byte_columns(self):
        self.put("pkg/__init__.py")
        self.put("pkg/child.py")
        code = 'assert "é"; from pkg import child; import pkg.child as direct\n'
        self.put("consumer.py", code)
        (edge, entry), = [(edge, entry) for edge, entry in records(self.audit()) if edge["target"] == "pkg.child"]
        self.assertEqual((edge["line"], entry["basis"]), (1, "direct-or-base"))
        locations = [(p["kind"], p["column_byte"]) for p in entry["origins"]]
        self.assertEqual(locations, [
            ("from-child-candidate", len(code.split("from pkg", 1)[0].encode("utf-8")) + 1),
            ("import-module", len(code.split("import pkg", 1)[0].encode("utf-8")) + 1),
        ])

    def test_relative_anchor_vs_explicit_relative_base_and_invalid_level(self):
        self.put("pkg/__init__.py", "exposed = 1\n")
        self.put("pkg/sibling.py")
        self.put("pkg/sub/consumer.py", "from .. import sibling, exposed\n"
                 "from ..sibling import hidden\nfrom ... import invalid\n")
        rows = {(e["target"], e["line"]): p["origins"][0] for e, p in records(self.audit())}
        self.assertEqual(set(rows), {("pkg", 1), ("pkg.sibling", 1), ("pkg.sibling", 2)})
        self.assertEqual(rows["pkg", 1]["kind"], "from-relative-anchor")
        self.assertEqual(rows["pkg.sibling", 1]["kind"], "from-child-candidate")
        self.assertEqual(rows["pkg.sibling", 2]["kind"], "from-base")
        self.assertEqual({r["relative_level"] for r in rows.values()}, {2})

    def test_type_checking_removed_edges_have_separate_index_aligned_provenance(self):
        self.put("pkg/__init__.py")
        self.put("pkg/child.py")
        self.put("consumer.py", "from typing import TYPE_CHECKING\nif TYPE_CHECKING:\n    from pkg import child\n"
                 "import pkg.child\n")
        report = self.audit(exclude_type_checking_imports=True)
        retained, = records(report)
        self.assertEqual(retained[0]["line"], 4)
        self.assertEqual(retained[1]["origins"][0]["kind"], "import-module")
        excluded = records(report, "excluded_type_checking_imports")
        self.assertEqual([(edge["target"], edge["guard_line"], entry["origins"][0]["kind"])
                          for edge, entry in excluded], [
                             ("pkg", 2, "from-base"), ("pkg.child", 2, "from-child-candidate"),
                         ])

    def test_candidate_edges_do_not_change_policy_verdict_and_text_explains_the_site(self):
        self.put("pkg/__init__.py", "child = 1\n")
        self.put("pkg/child.py")
        self.put("consumer.py", "from pkg import child\n")
        policy = self.put("policy.toml", 'version=1\n[[forbid]]\nid="gate"\nsource="consumer"\ntarget="pkg.child"\n')
        opts = ("--policy", str(policy))
        baseline_status, baseline = self.cli(*opts)
        status, report = self.cli(*opts, "--import-evidence")
        self.assertEqual(status, 1)
        self.assertEqual(baseline_status, status)
        self.assertEqual(baseline["boundary_rules"], report["boundary_rules"])
        status, text = self.cli(*opts, "--import-evidence", format="text")
        self.assertEqual(status, 1)
        self.assertIn('consumer -> pkg.child (from-child-candidate)', text)
        self.assertIn('"consumer.py":1 byte column 1', text)

    def test_evidence_keeps_edges_from_successfully_parsed_files_on_incomplete_scan(self):
        self.put("bad.py", "!bad")
        self.put("target.py")
        self.put("consumer.py", "import target\n")
        status, report = self.cli("--import-evidence")
        self.assertEqual(status, 2)
        self.assertFalse(report["complete"])
        edge, row = records(report)[0]
        self.assertEqual(edge["target"], "target")
        self.assertEqual(row["basis"], "direct-or-base")
        self.assertEqual(self.cli()[0], status)

    def test_non_booleans_are_invalid(self):
        with self.assertRaisesRegex(ValueError, "must be a boolean"):
            architecture_report(self.root, include_import_evidence="true")
