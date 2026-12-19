"""Located projected layer cycles are distinct from real closed module chains."""
from contextlib import redirect_stdout, redirect_stderr
import io
import json
from pathlib import Path
import tempfile
import unittest

from flowtrellis.architecture import architecture_report
from flowtrellis.cli import main


class ArchitectureLayerEvidence(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)

    def put(self, rel, source=""):
        file = self.root / rel
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_text(source, encoding="utf-8")

    def main(self, layers="ui,core", fmt="json", extra=()):
        stdout = io.StringIO()
        with redirect_stdout(stdout), redirect_stderr(io.StringIO()):
            status = main(["architecture-preview", str(self.root), "--layers", layers,
                           "--format", fmt, *extra])
        return (status, json.loads(stdout.getvalue()) if fmt == "json" else stdout.getvalue())

    def aggregate_only(self):
        self.put("ui/page.py", "import core.api\n")
        self.put("core/api.py")
        self.put("core/export.py", "import ui.theme\n")
        self.put("ui/theme.py")

    def test_disconnected_module_edges_in_layer_cycle_are_not_corroboration(self):
        self.aggregate_only()
        status, data = self.main()
        self.assertEqual(status, 1)
        self.assertFalse(data["cycles"])
        projected, = data["layer_graph"]["cycles"]
        self.assertEqual(projected["layers"], ["core", "ui"])
        self.assertEqual([(edge["source"], edge["target"]) for edge in projected["witness"]],
                         [("core.export", "ui.theme"), ("ui.page", "core.api")])
        self.assertEqual(projected["module_cycle"], {"status": "not-observed", "phase": None,
                                                   "layers": [], "witness": []})
        _, output = self.main(fmt="text")
        self.assertIn("Layer cycle (aggregated imports)", output)
        self.assertIn("No closed module chain observed", output)

    def test_reconstruct_real_closed_cross_layer_chain_including_inner_hops(self):
        self.put("ui/page.py", "import core.api\n")
        self.put("core/api.py", "from . import formatter\n")
        self.put("core/formatter.py", "def callback():\n    import ui.page\n")
        data = self.main()[1]
        cycle = data["layer_graph"]["cycles"][0]["module_cycle"]
        self.assertEqual(cycle["status"], "observed")
        self.assertEqual(cycle["phase"], "requires-function-local-import")
        self.assertEqual(cycle["layers"], ["core", "ui"])
        trace = cycle["witness"]
        self.assertEqual([(e["source"], e["target"], e["path"], e["line"], e["phase"]) for e in trace], [
            ("core.formatter", "ui.page", "core/formatter.py", 2, "function-local"),
            ("ui.page", "core.api", "ui/page.py", 1, "module-scope"),
            ("core.api", "core.formatter", "core/api.py", 1, "module-scope"),
        ])
        self.assertEqual([edge["target"] for edge in trace], [edge["source"] for edge in trace[1:] + trace[:1]])
        _, output = self.main(fmt="text")
        self.assertIn("Observed closed module chain (requires-function-local-import)", output)

    def test_prefers_eager_cycle_but_does_not_claim_all_layers_participate(self):
        self.put("core/a.py", "def callback():\n    import ui.a\n")
        self.put("ui/a.py", "import core.a\nimport storage.api\n")
        self.put("storage/api.py", "import core.a\n")
        self.put("ui/z.py", "import core.z\n")
        self.put("core/z.py", "def callback():\n    import ui.z\n\nimport ui.z\n")
        data = self.main("ui,core,storage")[1]
        projected, = data["layer_graph"]["cycles"]
        self.assertEqual(projected["layers"], ["core", "storage", "ui"])
        cycle = projected["module_cycle"]
        self.assertEqual(cycle["layers"], ["core", "ui"])
        self.assertEqual(cycle["phase"], "module-scope")
        self.assertEqual([(e["source"], e["target"], e["line"]) for e in cycle["witness"]],
                         [("core.z", "ui.z", 4), ("ui.z", "core.z", 1)])
        self.assertEqual(self.main("ui,core,storage")[1], data)

    def test_a_cycle_via_unassigned_module_is_not_corroboration_within_layers(self):
        self.put("ui/a.py", "import core.b\n")
        self.put("core/b.py", "import helper\n")
        self.put("helper.py", "import ui.a\n")
        self.put("core/export.py", "import ui.theme\n")
        self.put("ui/theme.py")
        data = self.main()[1]
        self.assertEqual(data["cycles"][0]["modules"], ["core.b", "helper", "ui.a"])
        self.assertEqual(data["layer_graph"]["cycles"][0]["module_cycle"]["status"], "not-observed")

    def test_incomplete_scope_cannot_claim_absence_but_can_describe_observed_chain(self):
        self.aggregate_only()
        self.put("broken.py", "!bad")
        status, data = self.main()
        self.assertEqual(status, 2)
        self.assertFalse(data["complete"])
        self.assertEqual(data["layer_graph"]["cycles"][0]["module_cycle"]["status"], "incomplete")
        self.put("core/api.py", "import ui.page\n")
        status, data = self.main()
        self.assertEqual(status, 2)
        self.assertEqual(data["layer_graph"]["cycles"][0]["module_cycle"]["status"], "observed")

    def test_type_checking_filter_removes_corroborating_back_edge(self):
        self.aggregate_only()
        self.put("core/api.py", "from typing import TYPE_CHECKING\nif TYPE_CHECKING:\n    import ui.page\n")
        ordinary = architecture_report(self.root, layers=("ui", "core"))
        filtered = architecture_report(self.root, layers=("ui", "core"), exclude_type_checking_imports=True)
        self.assertEqual(ordinary["layer_graph"]["cycles"][0]["module_cycle"]["status"], "observed")
        self.assertEqual(filtered["layer_graph"]["cycles"][0]["module_cycle"]["status"], "not-observed")
        self.assertEqual(len(filtered["excluded_type_checking_imports"]), 1)
