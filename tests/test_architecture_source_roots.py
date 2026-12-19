"""Static import-path selection across independent project source roots."""
import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stdout, redirect_stderr
from pathlib import Path

from flowtrellis.architecture import architecture_report
from flowtrellis.cli import main


class ArchitectureSourceRoots(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def put(self, rel, src=""):
        file = self.root / rel
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_text(src, encoding="utf-8")
        return file

    def cli(self, *roots, extra=()):
        out = io.StringIO()
        with redirect_stdout(out), redirect_stderr(io.StringIO()):
            status = main(["architecture-preview", str(self.root), "--format", "json",
                           *(arg for root in roots for arg in ("--source-root", root)), *extra])
        return status, json.loads(out.getvalue())

    def test_scoped_relative_and_absolute_imports_cross_roots_with_located_policy(self):
        self.put("apps/clinic-service/lib/python/clinic/domain/models.py", "from .. import adapter\n")
        self.put("apps/clinic-service/lib/python/clinic/adapter.py", "import clinic_db.session\n")
        self.put("libs/database/src/clinic_db/__init__.py")
        self.put("libs/database/src/clinic_db/session.py")
        self.put("docs/looks_like_python.py", "!bad")
        policy = self.put("policy.toml", '''
version = 1
[[forbid]]
id = "domain-storage"
source = "clinic.domain"
target = "clinic_db"
mode = "transitive"
''')
        opts = ("--policy", str(policy))
        roots = ("apps/clinic-service/lib/python", "libs/database/src")
        status, report = self.cli(*roots, extra=opts)
        self.assertEqual(status, 1)
        self.assertEqual(report["errors"], [])
        self.assertEqual(report["source_roots"], list(roots))
        boundary, = report["boundary_rules"]
        self.assertEqual(boundary["status"], "violation")
        self.assertEqual([(edge["source"], edge["target"], edge["path"], edge["line"])
                          for edge in boundary["witness"]],
                         [("clinic.domain.models", "clinic.adapter",
                           "apps/clinic-service/lib/python/clinic/domain/models.py", 1),
                          ("clinic.adapter", "clinic_db.session",
                           "apps/clinic-service/lib/python/clinic/adapter.py", 1)])
        self.assertEqual(report, self.cli(*reversed(roots), extra=opts)[1])
        self.assertEqual(self.cli(extra=opts)[0], 2)

    def test_same_basename_outside_roots_cannot_add_edge_or_make_module_ambiguous(self):
        self.put("app/src/weather.py", "import logger\n")
        self.put("app/src/logger.py")
        self.put("logger.py", "!bad")
        self.put("unrelated/src/weather.py", "import unwanted")
        self.put("app/untracked.py", "!bad")
        status, report = self.cli("app/src")
        self.assertEqual(status, 0)
        self.assertEqual(report["errors"], [])
        self.assertEqual([m["name"] for m in report["modules"]], ["logger", "weather"])
        self.assertEqual([(e["source"], e["target"]) for e in report["edges"]], [("weather", "logger")])

    def test_exclusion_uses_repository_paths_and_empty_root_is_incomplete(self):
        self.put("split/src/release.py")
        self.put("split/src/skip/broken.py", "!bad")
        self.put("vendor/src/draft.py")
        self.put("pyproject.toml", '[tool.deadcode-suite]\nexclude = ["split/src/skip", "vendor/src/*"]')
        status, report = self.cli("split/src", "vendor/src")
        self.assertEqual(status, 2)
        self.assertEqual(report["errors"], [{"path": "vendor/src", "message": "source root has no indexed Python modules"}])
        self.assertEqual([m["name"] for m in report["modules"]], ["release"])

    def test_scoped_parse_error_still_fails_with_observed_import(self):
        self.put("split/src/foo.py", "import bar\n")
        self.put("split/src/bar.py")
        self.put("split/src/syntax_error.py", "!bad")
        status, report = self.cli("split/src")
        self.assertEqual(status, 2)
        self.assertEqual(report["errors"][0]["path"], "split/src/syntax_error.py")
        self.assertEqual([e["target"] for e in report["edges"]], ["bar"])

    def test_distributed_namespace_package_resolves_relative_cross_root(self):
        self.put("apps/src/org/app.py", "from . import utility\n")
        self.put("libs/src/org/utility.py")
        status, report = self.cli("apps/src", "libs/src")
        self.assertEqual(status, 0)
        edge, = report["edges"]
        self.assertEqual((edge["source"], edge["target"]), ("org.app", "org.utility"))

    def test_regular_package_cannot_use_another_roots_namespace_portion(self):
        self.put("apps/src/org/__init__.py", "from . import utility\n")
        self.put("apps/src/org/present.py")
        self.put("libs/src/org/utility.py")
        self.put("libs/src/other.py")
        status, report = self.cli("apps/src", "libs/src")
        self.assertEqual(status, 2)
        self.assertEqual(report["errors"], [{"path": "libs/src/org/utility.py",
                                             "message": "module may be masked by non-namespace ancestor: org"}])
        self.assertNotIn("org.utility", [m["name"] for m in report["modules"]])
        self.assertFalse(any(edge["target"] == "org.utility" for edge in report["edges"]))

    def test_file_module_masks_dotted_name_even_in_same_root(self):
        self.put("src/org.py")
        self.put("src/org/utility.py")
        self.put("src/user.py", "import org.utility")
        status, report = self.cli("src")
        self.assertEqual(status, 2)
        self.assertEqual(report["errors"][0]["path"], "src/org/utility.py")
        self.assertEqual(report["edges"], [])

    def test_duplicate_modules_and_their_descendants_are_not_guessed(self):
        self.put("apps/src/org/__init__.py")
        self.put("libs/src/org/__init__.py")
        self.put("apps/src/org/app.py")
        self.put("libs/src/user.py", "import org.app\n")
        status, report = self.cli("apps/src", "libs/src")
        self.assertEqual(status, 2)
        self.assertEqual(len(report["errors"]), 3)
        self.assertEqual([m["name"] for m in report["modules"]], ["user"])
        self.assertEqual(report["edges"], [])

    def test_dot_picks_literal_import_root_without_legacy_src_heuristic(self):
        self.put("src/__init__.py")
        self.put("src/item.py")
        self.assertEqual(self.cli()[1]["modules"], [{"name": "item", "path": "src/item.py", "layer": None}])
        report = architecture_report(self.root, source_roots=(".",))
        self.assertEqual([m["name"] for m in report["modules"]], ["src", "src.item"])

    def test_invalid_missing_and_overlapping_source_roots_fail_closed(self):
        self.put("apps/src/foo.py")
        for roots in [("apps/src", "apps"), ("apps/src", "apps/src"), (".", "apps/src"), ("/tmp",),
                      ("apps/../apps",), ("apps/./src",), ("apps//src",), ("apps/src/",), ("apps\\src",),
                      ("C:/apps",), ("missing",), ("apps/src/foo.py",), ("",)]:
            with self.subTest(roots=roots):
                status, report = self.cli(*roots)
                self.assertEqual(status, 2)
                self.assertFalse(report["complete"])

    @unittest.skipUnless(os.name == "posix", "POSIX symlink creation")
    def test_symlink_source_root_and_symlink_ancestor_are_rejected(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        outside = Path(tmp.name)
        (outside / "src").mkdir()
        (self.root / "link").symlink_to(outside, target_is_directory=True)
        for target in ("link", "link/src"):
            with self.subTest(target=target):
                self.assertEqual(self.cli(target)[0], 2)
