"""Public behavior of explicit repository import policy files."""
import io
import json
import os
import shutil
import sys
import sysconfig
import tempfile
import unittest
from contextlib import redirect_stdout, redirect_stderr
from pathlib import Path

from flowtrellis.architecture import architecture_report
from flowtrellis.architecture_policy import MAX_BYTES, MAX_RULES, read_boundaries
from flowtrellis.cli import main


def rule(name="domain-db", source="clinic.domain", target="clinic.db", **options):
    fields = {"id": name, "source": source, "target": target, **options}
    return "[[forbid]]\n" + "".join(f"{key} = {json.dumps(value)}\n" for key, value in fields.items())


class ArchitectureBoundaries(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.policy = self.root / "flowtrellis-boundaries.toml"

    def put(self, rel, src=""):
        file = self.root / rel
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_text(src, encoding="utf-8")

    def with_rules(self, *specs):
        self.policy.write_text("version = 1\n" + "".join(specs), encoding="utf-8")

    def cli(self, fmt="json"):
        stdout = io.StringIO()
        with redirect_stdout(stdout), redirect_stderr(io.StringIO()):
            status = main(["architecture-preview", str(self.root), "--policy", str(self.policy), "--format", fmt])
        return status, json.loads(stdout.getvalue()) if fmt == "json" else stdout.getvalue()

    def test_public_entry_does_not_authorize_siblings_or_descendants(self):
        self.put("clinic/domain.py", "import clinic.db.api\nimport clinic.adapter\n")
        self.put("clinic/db/api/__init__.py", "import clinic.db.private\n")
        self.put("clinic/db/private.py")
        self.put("clinic/db/api/internal.py")
        self.put("clinic/adapter.py", "import clinic.db.api.internal\n")
        entries = ["clinic.db.api"]
        self.with_rules(rule("direct", allow_entry=entries),
                        rule("indirect", mode="transitive", allow_entry=entries))
        status, report = self.cli()
        self.assertEqual(status, 1)
        direct, indirect = report["boundary_rules"]
        self.assertEqual(direct["status"], "no-observed-path")
        self.assertEqual(indirect["allow_entry"], entries)
        self.assertEqual([edge["target"] for edge in indirect["witness"]],
                         ["clinic.adapter", "clinic.db.api.internal"])
        self.assertIn("public entries: clinic.db.api", self.cli("text")[1])
        self.put("clinic/adapter.py", "import clinic.db.api\n")
        self.assertEqual(self.cli()[0], 0)
        self.put("clinic/domain.py", "import clinic.db.private\n")
        self.assertEqual(self.cli()[1]["boundary_rules"][0]["status"], "violation")

    def test_missing_public_entry_is_incomplete(self):
        self.put("clinic/domain.py")
        self.put("clinic/db.py")
        self.with_rules(rule(allow_entry=["clinic.db.missing"]))
        _, report = self.cli()
        self.assertFalse(report["complete"])
        self.assertEqual(report["boundary_rules"][0]["status"], "not-evaluated")

    def test_invalid_public_entries(self):
        for entries in ([], ["clinic.dba"], ["clinic.db", "clinic.db"], "clinic.db", [42]):
            with self.subTest(entries=entries), self.assertRaisesRegex(ValueError, "allow_entry"):
                self.with_rules(rule(allow_entry=entries))
                read_boundaries(self.policy)

    def test_src_service_finds_indirect_import_through_unclassified_adapter(self):
        self.put("src/clinic/domain/models.py", "from .. import adapter\n")
        self.put("src/clinic/adapter.py", "def connect():\n    from clinic.db import session\n")
        self.put("src/clinic/db/session.py")
        self.with_rules(rule(), rule("all-edges", mode="transitive"),
                        rule("eager", mode="transitive", phase="module-scope"))
        status, report = self.cli()
        self.assertEqual(status, 1)
        self.assertTrue(report["complete"])
        rows = {r["id"]: r for r in report["boundary_rules"]}
        self.assertEqual(rows["domain-db"]["status"], "no-observed-path")
        self.assertEqual(rows["eager"]["status"], "no-observed-path")
        self.assertEqual(rows["all-edges"]["witness"], [
            {"source": "clinic.domain.models", "target": "clinic.adapter",
             "path": "src/clinic/domain/models.py", "line": 1, "phase": "module-scope"},
            {"source": "clinic.adapter", "target": "clinic.db.session",
             "path": "src/clinic/adapter.py", "line": 2, "phase": "function-local"}])

    def test_flat_namespace_with_similarly_named_packages_is_not_matched(self):
        self.put("clinic/domain.py", "import clinic.dba\n")
        self.put("clinic/db.py")
        self.put("clinic/dba.py")
        self.put("clinic/domainish.py", "import clinic.db\n")
        self.with_rules(rule(mode="transitive"))
        status, report = self.cli()
        self.assertEqual(status, 0)
        boundary, = report["boundary_rules"]
        self.assertEqual((boundary["status"], boundary["source_modules"], boundary["target_modules"]),
                         ("no-observed-path", 1, 1))

    def test_flat_project_two_sources_one_shortest_deterministic_witness(self):
        self.put("commands/a.py", "import network.zzz\nimport network.aaa\n")
        self.put("commands/b.py", "import repository.db\n")
        self.put("commands/c.py", "import repository.db\n")
        self.put("network/aaa.py", "import repository.db\n")
        self.put("network/zzz.py", "import commands.a\nimport repository.db\n")
        self.put("repository/db.py")
        self.with_rules(rule(source="commands", target="repository", mode="transitive"))
        for _ in range(2):
            status, report = self.cli()
            self.assertEqual(status, 1)
            boundary, = report["boundary_rules"]
            self.assertEqual(boundary["source_modules"], 3)
            self.assertEqual([e["source"] for e in boundary["witness"]], ["commands.b"])

    def test_cycles_and_duplicate_sites_prefer_module_scope(self):
        self.put("clinic/domain.py", "def f():\n    import x\nimport x\n")
        self.put("x.py", "import clinic.domain\nimport clinic.db\n")
        self.put("clinic/db.py")
        self.with_rules(rule(mode="transitive"))
        status, report = self.cli()
        self.assertEqual(status, 1)
        self.assertEqual([edge["line"] for edge in report["boundary_rules"][0]["witness"]], [3, 2])
        status, output = self.cli(fmt="text")
        self.assertIn('x -> clinic.db at "x.py":2', output)

    def test_invalid_or_unmatched_rules_never_pass_ci(self):
        self.put("clinic/domain.py")
        self.with_rules(rule())
        status, report = self.cli()
        self.assertEqual(status, 2)
        self.assertFalse(report["complete"])
        self.assertEqual(report["boundary_rules"][0]["status"], "not-evaluated")
        self.assertIn("clinic.db", report["errors"][0]["message"])

    def test_parse_error_precedes_observed_violation(self):
        self.put("clinic/domain.py", "import clinic.db")
        self.put("clinic/db.py")
        self.put("oops.py", "!bad")
        self.with_rules(rule())
        status, report = self.cli()
        self.assertEqual(status, 2)
        self.assertEqual(report["boundary_rules"][0]["status"], "violation")

    def test_default_no_policy_file_is_implicitly_read(self):
        self.put("clinic/domain.py", "import clinic.db")
        self.put("clinic/db.py")
        self.with_rules(rule())
        self.assertEqual(architecture_report(self.root)["boundary_rules"], [])
        self.assertEqual(architecture_report(self.root, policy_file=self.policy)["boundary_rules"][0]["status"],
                         "violation")

    def test_malformed_version_schema_and_selectors_are_rejected(self):
        for text in ["", "version = true\n" + rule(), "version=2\n" + rule(), "version=1\nforbid=[]",
                     "version=1\nunknown=1\n" + rule(), "version=1\n" + rule() * 2,
                     "version=1\n" + rule(source="clinic.*"), "version=1\n" + rule(target="clinic"),
                     "version=1\n" + rule(name="bad id"), "version=1\n" + rule(unexpected=1),
                     "version=1\n" + rule(mode="possible"), "version=1\n" + rule(phase="eager"),
                     "version=1\n" + "".join(rule(name=f"r{x}") for x in range(MAX_RULES + 1))]:
            with self.subTest(sample=text[:100]):
                self.policy.write_text(text, encoding="utf-8")
                self.assertEqual(self.cli()[0], 2)

    @unittest.skipUnless(sys.implementation.name == "cpython" and sys.version_info[:2] == (3, 12),
                         "external reference: CPython 3.12 logging modules")
    def test_cpython_logging_real_package_boundary_both_directions(self):
        # Parse independently maintained modules in a clean tree; no target execution.
        package = Path(sysconfig.get_path("stdlib")) / "logging"
        files = [package / name for name in ("__init__.py", "config.py", "handlers.py")]
        if not all(path.is_file() for path in files):
            self.skipTest("CPython logging sources not installed")
        dest = self.root / "logging"
        dest.mkdir()
        for path in files:
            shutil.copyfile(path, dest / path.name)
        self.with_rules(rule("configuration-uses-handlers", "logging.config", "logging.handlers"),
                        rule("handlers-independent-of-config", "logging.handlers", "logging.config",
                             mode="transitive"))
        status, report = self.cli()
        self.assertEqual(status, 1)
        self.assertTrue(report["complete"])
        positive, negative = report["boundary_rules"]
        edge, = positive["witness"]
        self.assertEqual((edge["source"], edge["target"], edge["phase"]),
                         ("logging.config", "logging.handlers", "module-scope"))
        source_line = (dest / "config.py").read_text(encoding="utf-8").splitlines()[edge["line"] - 1]
        self.assertIn("logging.handlers", source_line)
        self.assertEqual(negative["status"], "no-observed-path")

    def test_explicit_gateway_allows_only_path_through_its_exact_module(self):
        self.put("clinic/domain.py", "import clinic.api\n")
        self.put("clinic/api/__init__.py", "import clinic.db\n")
        self.put("clinic/db.py")
        transparent = rule("without-gateway", mode="transitive")
        allow = rule("with-gateway", mode="transitive", allow_via=["clinic.api"])
        self.with_rules(transparent, allow)
        status, report = self.cli()
        self.assertEqual(status, 1)
        allowed, forbidden = report["boundary_rules"]
        self.assertEqual(allowed["status"], "no-observed-path")
        self.assertEqual(allowed["allow_via"], ["clinic.api"])
        self.assertEqual([(e["source"], e["target"]) for e in forbidden["witness"]],
                         [("clinic.domain", "clinic.api"), ("clinic.api", "clinic.db")])
        self.assertNotIn("allow_via", forbidden)
        self.with_rules(allow)
        self.assertEqual(self.cli()[0], 0)
        self.assertIn("allowed via: clinic.api", self.cli("text")[1])

    def test_bypass_longer_than_allowed_path_is_reported_with_locations(self):
        self.put("clinic/domain.py", "import clinic.api\nimport clinic.entry\n")
        self.put("clinic/api.py", "import clinic.db\n")
        self.put("clinic/entry.py", "def connect():\n    import clinic.helper\n")
        self.put("clinic/helper.py", "import clinic.entry\nimport clinic.db\n")
        self.put("clinic/db.py")
        self.with_rules(rule("eager", mode="transitive", phase="module-scope", allow_via=["clinic.api"]),
                        rule("lazy-too", mode="transitive", allow_via=["clinic.api"]))
        status, report = self.cli()
        self.assertEqual(status, 1)
        eager, lazy = report["boundary_rules"]
        self.assertEqual(eager["status"], "no-observed-path")
        self.assertEqual(lazy["status"], "violation")
        self.assertEqual([(e["source"], e["target"], e["line"], e["phase"]) for e in lazy["witness"]],
                         [("clinic.domain", "clinic.entry", 2, "module-scope"),
                          ("clinic.entry", "clinic.helper", 2, "function-local"),
                          ("clinic.helper", "clinic.db", 2, "module-scope")])

    def test_allowed_gateway_does_not_allow_its_submodule_or_direct_dependency(self):
        self.put("clinic/domain.py", "import clinic.api.private\nimport clinic.db\n")
        self.put("clinic/api/__init__.py")
        self.put("clinic/api/private.py", "import clinic.db\n")
        self.put("clinic/db.py")
        self.with_rules(rule(mode="transitive", allow_via=["clinic.api"]))
        status, data = self.cli()
        self.assertEqual(status, 1)
        self.assertEqual([edge["target"] for edge in data["boundary_rules"][0]["witness"]], ["clinic.db"])
        self.put("clinic/domain.py", "import clinic.api.private\n")
        status, data = self.cli()
        self.assertEqual(status, 1)
        self.assertEqual([edge["target"] for edge in data["boundary_rules"][0]["witness"]],
                         ["clinic.api.private", "clinic.db"])

    def test_any_one_listed_gateway_suffices_and_other_diagnostics_unchanged(self):
        self.put("clinic/domain.py", "import clinic.primary\nimport clinic.secondary\n")
        self.put("clinic/primary.py", "import clinic.db\n")
        self.put("clinic/secondary.py", "import clinic.db\n")
        self.put("clinic/db.py", "def local():\n    import clinic.domain\n")
        default = architecture_report(self.root)
        self.with_rules(rule(mode="transitive", allow_via=["clinic.secondary", "clinic.primary"]))
        status, report = self.cli()
        self.assertEqual(status, 0)
        self.assertEqual(report["boundary_rules"][0]["allow_via"], ["clinic.primary", "clinic.secondary"])
        self.assertEqual(report["boundary_rules"][0]["status"], "no-observed-path")
        for key in ("edges", "cycles", "coupling", "reachability"):
            self.assertEqual(report[key], default[key])

    def test_missing_or_ambiguous_gateway_is_not_silently_waived(self):
        self.put("clinic/domain.py", "import clinic.db\n")
        self.put("clinic/db.py")
        self.with_rules(rule(mode="transitive", allow_via=["clinic.api"]))
        for duplicate in (False, True):
            with self.subTest(duplicate=duplicate):
                if duplicate:
                    self.put("clinic/api.py")
                    self.put("src/clinic/api.py")
                status, report = self.cli()
                self.assertEqual(status, 2)
                self.assertFalse(report["complete"])
                self.assertEqual(report["boundary_rules"][0]["status"], "not-evaluated")
                self.assertTrue(any("allow_via gateway" in e["message"] for e in report["errors"]))

    def test_gateway_requires_transitive_and_disjoint_exact_names(self):
        for kwargs in ({"allow_via": ["clinic.api"]},
                       {"mode": "transitive", "allow_via": "clinic.api"},
                       {"mode": "transitive", "allow_via": []},
                       {"mode": "transitive", "allow_via": ["clinic.api", "clinic.api"]},
                       {"mode": "transitive", "allow_via": ["clinic.*"]},
                       {"mode": "transitive", "allow_via": ["clinic.db"]},
                       {"mode": "transitive", "allow_via": ["clinic.domain.child"]},
                       {"mode": "transitive", "allow_via": [f"clinic.g{i}" for i in range(17)]}):
            with self.subTest(kwargs=kwargs):
                self.with_rules(rule(**kwargs))
                self.assertEqual(self.cli()[0], 2)

    def test_regular_bounded_policy_only(self):
        self.policy.write_bytes(b"#" * (MAX_BYTES + 1))
        with self.assertRaisesRegex(ValueError, "exceeds"):
            read_boundaries(self.policy)
        with self.assertRaisesRegex(ValueError, "regular"):
            read_boundaries(self.root)
        self.policy.write_bytes(b"\xff")
        with self.assertRaisesRegex(ValueError, "UTF-8"):
            read_boundaries(self.policy)

    @unittest.skipUnless(os.name == "posix", "POSIX special files")
    def test_symlink_and_fifo_rejected_without_blocking(self):
        self.with_rules(rule())
        symlink = self.root / "linked"
        symlink.symlink_to(self.policy)
        fifo = self.root / "fifo"
        os.mkfifo(fifo)
        for file in (symlink, fifo):
            with self.subTest(file=file), self.assertRaisesRegex(ValueError, "regular"):
                read_boundaries(file)
