import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout, redirect_stderr
from pathlib import Path

from flowtrellis.architecture import _components, architecture_report
from flowtrellis.cli import main


class ArchitecturePreview(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)

    def put(self, path, text=""):
        file = self.root / path
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_text(text)
        return file

    def cli(self, *args):
        out = io.StringIO()
        with redirect_stdout(out), redirect_stderr(io.StringIO()):
            status = main(["architecture-preview", str(self.root), "--format", "json", *args])
        return status, json.loads(out.getvalue())

    def test_import_kinds_evidence_and_unobserved(self):
        self.put("src/app/__init__.py", 'VERSION = "test"\nfrom . import ui\n')
        self.put("src/app/ui.py", "import external\nfrom . import core as c\nfrom . import VERSION\n"
                 "def run():\n    import app.core\n")
        self.put("src/app/core.py", 'import importlib\nimportlib.import_module("app.hidden")\n')
        self.put("src/app/hidden.py")
        status, data = self.cli()
        self.assertEqual(status, 0)
        edges = [(e["source"], e["target"], e["path"], e["line"], e["phase"]) for e in data["edges"]]
        self.assertEqual(edges, [
            ("app", "app.ui", "src/app/__init__.py", 2, "module-scope"),
            ("app.ui", "app", "src/app/ui.py", 3, "module-scope"),
            ("app.ui", "app.core", "src/app/ui.py", 2, "module-scope"),
            ("app.ui", "app.core", "src/app/ui.py", 5, "function-local")])
        self.assertEqual(data["cycles"], [{"modules": ["app", "app.ui"], "contains_module_scope_cycle": True}])

    def test_multilevel_relative_and_star_imports(self):
        self.put("pkg/__init__.py")
        self.put("pkg/utils.py")
        self.put("pkg/child/code.py", "from .. import utils\nfrom ..utils import *\nfrom ... import utils\n")
        edges = self.cli()[1]["edges"]
        self.assertEqual([(e["source"], e["target"], e["line"]) for e in edges],
                         [("pkg.child.code", "pkg.utils", 1), ("pkg.child.code", "pkg.utils", 2)])

    def test_nested_class_and_local_cycles(self):
        self.put("a.py", "class C:\n    import b\n")
        self.put("b.py", "async def f():\n    class Local:\n        import a\n")
        self.assertEqual(self.cli("--fail-on-cycle", "any")[0], 1)
        status, data = self.cli("--fail-on-cycle", "module-scope")
        self.assertEqual(status, 0)
        self.assertFalse(data["cycles"][0]["contains_module_scope_cycle"])
        self.assertEqual(data["edges"][1]["phase"], "function-local")

    def test_layer_boundaries_longest_prefix_and_unmapped(self):
        self.put("app/__init__.py")
        self.put("app/ui.py", "import app.core\n")
        self.put("app/core.py", "import app.ui as ui\nimport apples\n")
        self.put("apples.py", "import app.ui\n")
        status, data = self.cli("--layers", "app.ui,app")
        self.assertEqual(status, 1)
        self.assertEqual(data["violations"], [{"source": "app.core", "target": "app.ui",
                          "path": "app/core.py", "line": 1, "phase": "module-scope",
                          "source_layer": "app", "target_layer": "app.ui"}])
        by_name = {m["name"]: m["layer"] for m in data["modules"]}
        self.assertIsNone(by_name["apples"])
        self.assertEqual(by_name["app.ui"], "app.ui")

    def test_parse_errors_trump_violations_and_keep_good_edges(self):
        self.put("a.py")
        self.put("b.py", "import a")
        self.put("oops.py", "!bad")
        status, data = self.cli("--layers", "a,b")
        self.assertEqual(status, 2)
        self.assertEqual(len(data["violations"]), 1)
        self.assertEqual(data["errors"][0]["path"], "oops.py")

    def test_ambiguous_modules_not_selected_even_if_referenced(self):
        self.put("same.py")
        self.put("src/same.py")
        self.put("ok.py", "from same import something")
        status, data = self.cli()
        self.assertEqual(status, 2)
        self.assertEqual([x["name"] for x in data["modules"]], ["ok"])
        self.assertEqual(data["edges"], [])
        self.assertEqual([e["path"] for e in data["errors"]], ["same.py", "src/same.py"])

    def test_typo_and_malformed_layers_fail_closed(self):
        self.put("app.py")
        for spec in ("app,appp", "app,app", "app,!", "app", ""):
            with self.subTest(spec=spec):
                status, data = self.cli("--layers", spec)
                self.assertEqual(status, 2)
                self.assertFalse(data["complete"])

    def test_self_loop_independent_components_and_reproducibility(self):
        self.put("a.py", "import a")
        self.put("b.py", "import c")
        self.put("c.py", "import b")
        status, first = self.cli("--fail-on-cycle", "module-scope")
        self.assertEqual(status, 1)
        self.assertEqual([c["modules"] for c in first["cycles"]], [["a"], ["b", "c"]])
        self.assertEqual(first, self.cli()[1])

    def test_discovery_exclusions_no_target_execution(self):
        self.put("pyproject.toml", '[tool.deadcode-suite]\nexclude = ["skip.py"]')
        self.put("skip.py", "!bad")
        self.put("bad-name.py")
        self.put("side.py", "raise RuntimeError('must never be run')\n")
        self.put(".venv/no.py", "!bad")
        data = architecture_report(self.root)
        self.assertTrue(data["complete"])
        self.assertEqual([m["name"] for m in data["modules"]], ["side"])
        self.assertEqual(data["unmapped_paths"], ["bad-name.py"])

    def test_missing_root_is_not_a_clean_project(self):
        with self.assertRaises(ValueError):
            architecture_report(self.root / "no-project")

    def test_iterative_scc_handles_deep_chain(self):
        count = 3000
        graph = {str(i): {str(i + 1)} for i in range(count)}
        graph[str(count)] = set()
        self.assertEqual(_components(graph), [])
        graph[str(count)].add(str(count - 1))
        self.assertEqual(_components(graph), [(str(count - 1), str(count))])
