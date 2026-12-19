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

    def test_layer_cycle_without_module_cycle_and_duplicate_sites(self):
        self.put("ui/page.py", "import core.api\nimport core.api\nimport ui.theme\n")
        self.put("ui/theme.py")
        self.put("core/api.py")
        self.put("core/export.py", "def render():\n    import ui.theme\n")
        self.put("other.py", "import core.api\n")
        status, report = self.cli("--layers", "ui,core")
        self.assertEqual(status, 1)
        self.assertEqual(report["cycles"], [])
        graph = report["layer_graph"]
        self.assertEqual(graph["unassigned_modules"], 1)
        self.assertEqual(graph["layers"][0], {"name": "ui", "modules": 2, "fan_in": 1, "fan_out": 1})
        self.assertEqual([d["import_sites"] for d in graph["dependencies"]], [1, 2])
        cycle, = graph["cycles"]
        self.assertEqual({(e["path"], e["line"]) for e in cycle["witness"]},
                         {("core/export.py", 2), ("ui/page.py", 1)})
        self.assertNotIn("layer_graph", self.cli()[1])

    def test_layer_graph_respects_type_checking_filter(self):
        self.put("ui.py", "from typing import TYPE_CHECKING\nif TYPE_CHECKING:\n    import core\n")
        self.put("core.py", "import ui\n")
        _, report = self.cli("--layers", "ui,core", "--exclude-type-checking-imports")
        self.assertEqual(report["layer_graph"]["cycles"], [])
        self.assertEqual(report["layer_graph"]["layers"][0]["fan_out"], 0)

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


    def test_cycle_witness_traces_real_sites_and_prefers_eager_subset(self):
        self.put("a.py", "def connect():\n    import z\n")
        self.put("z.py", "import y\n")
        self.put("y.py", "def lazy():\n    import z\nimport z\nimport a\n")
        report = self.cli()[1]
        self.assertEqual(report["cycles"], [{"modules": ["a", "y", "z"],
                                             "contains_module_scope_cycle": True}])
        self.assertEqual(report["cycle_witnesses"], [{"component_index": 0, "edges": [
            {"source": "y", "target": "z", "phase": "module-scope", "path": "y.py", "line": 3},
            {"source": "z", "target": "y", "phase": "module-scope", "path": "z.py", "line": 1},
        ]}])

    def test_lazy_non_alphabetical_cycle_witness_and_self_loop(self):
        self.put("a.py", "import z\n")
        self.put("b.py", "def connect():\n    import a\n")
        self.put("selfmod.py", "import selfmod\n")
        self.put("z.py", "import b\n")
        data = self.cli()[1]
        witnesses = data["cycle_witnesses"]
        self.assertEqual([(edge["source"], edge["target"]) for edge in witnesses[0]["edges"]],
                         [("a", "z"), ("z", "b"), ("b", "a")])
        self.assertEqual(witnesses[0]["edges"][-1]["phase"], "function-local")
        self.assertEqual(witnesses[1]["edges"], [{"source": "selfmod", "target": "selfmod",
                                                 "phase": "module-scope", "path": "selfmod.py", "line": 1}])
        self.assertEqual(witnesses, self.cli()[1]["cycle_witnesses"])

    def test_coupling_counts_unique_neighbors_not_sites_or_self(self):
        self.put("app.py", "import leaf as x\nimport leaf as y\nimport app\nimport other\n")
        self.put("leaf.py")
        self.put("other.py", "def load():\n    import leaf\n")
        status, data = self.cli()
        self.assertEqual(status, 0)
        self.assertEqual(data["coupling"]["modules"], [
            {"module": "app", "path": "app.py", "fan_in": 0, "fan_out": 2},
            {"module": "leaf", "path": "leaf.py", "fan_in": 2, "fan_out": 0},
            {"module": "other", "path": "other.py", "fan_in": 1, "fan_out": 1},
        ])
        self.assertEqual(self.cli("--max-fan-in", "2", "--max-fan-out", "2")[0], 0)
        status, gated = self.cli("--max-fan-in", "1", "--max-fan-out", "1")
        self.assertEqual(status, 1)
        self.assertEqual(gated["coupling"]["violations"], [
            {"module": "app", "path": "app.py", "metric": "fan_out", "value": 2, "limit": 1},
            {"module": "leaf", "path": "leaf.py", "metric": "fan_in", "value": 2, "limit": 1},
        ])
        self.assertEqual(self.cli("--max-fan-out", "0")[0], 1)
        self.assertEqual(self.cli("--max-fan-out", "-1")[0], 2)

    def test_explicit_reachability_accounts_for_parents_and_deferred_imports(self):
        self.put("pkg/__init__.py", "import initialization\n")
        self.put("pkg/entry.py", "def later():\n    import leaf\n")
        self.put("init_helpers.py", "import importlib\nimportlib.import_module('only_dynamic')\n")
        self.put("only_dynamic.py")
        self.put("initialization.py")
        self.put("leaf.py")
        self.assertFalse(self.cli()[1]["reachability"]["evaluated"])
        status, data = self.cli("--root", "pkg.entry", "--root", "init_helpers", "--root", "pkg.entry")
        self.assertEqual(status, 0)
        self.assertEqual(data["reachability"], {"roots": ["init_helpers", "pkg.entry"], "evaluated": True,
                         "reachable_modules": ["init_helpers", "initialization", "leaf", "pkg", "pkg.entry"],
                         "unreachable_candidates": [{"module": "only_dynamic", "path": "only_dynamic.py"}]})
        self.assertNotIn(("pkg.entry", "pkg"), [(e["source"], e["target"]) for e in data["edges"]])

    def test_invalid_or_incomplete_roots_do_not_emit_candidates(self):
        self.put("entry.py")
        self.put("unused.py")
        status, report = self.cli("--root", "wrong")
        self.assertEqual(status, 2)
        self.assertFalse(report["reachability"]["evaluated"])
        self.assertEqual(report["reachability"]["unreachable_candidates"], [])
        self.put("broken.py", "!bad")
        status, report = self.cli("--root", "entry")
        self.assertEqual(status, 2)
        self.assertFalse(report["reachability"]["evaluated"])
        self.assertEqual(report["reachability"]["unreachable_candidates"], [])
        self.assertEqual(self.cli("--root", "")[0], 2)

    def test_architecture_text_displays_actionable_import_site(self):
        self.put("a.py", "import b\n")
        self.put("b.py", "import a\n")
        out = io.StringIO()
        with redirect_stdout(out):
            status = main(["architecture-preview", str(self.root), "--root", "a", "--max-fan-in", "0"])
        self.assertEqual(status, 1)
        self.assertIn('a -> b at "a.py":1 (module-scope)', out.getvalue())
        self.assertIn('Coupling violation a ("a.py"): fan_in 1 > 0', out.getvalue())
