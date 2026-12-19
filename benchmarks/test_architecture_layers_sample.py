"""Wheel-pinned Click example of a genuinely closed, deferred layer cycle."""
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path
import tempfile
import unittest

from architecture_external_sample import prepare
from flowtrellis.architecture import architecture_report


class ClickLayerSample(unittest.TestCase):
    def test_real_click_core_decorators_chain_is_not_eager(self):
        try:
            if version("click") != "8.4.2":
                self.skipTest("pinned Click wheel required")
        except PackageNotFoundError:
            self.skipTest("optional Click wheel absent")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.assertEqual(prepare(root, "click", "8.4.2", "click", "src"), 17)
            report = architecture_report(root, source_roots=("src",), layers=("click.core", "click.decorators"))
        self.assertTrue(report["complete"])
        cycle, = report["layer_graph"]["cycles"]
        evidence = cycle["module_cycle"]
        self.assertEqual((evidence["status"], evidence["phase"]), ("observed", "requires-function-local-import"))
        self.assertEqual(evidence["layers"], ["click.core", "click.decorators"])
        self.assertEqual([(edge["source"], edge["target"], edge["path"], edge["line"], edge["phase"])
                          for edge in evidence["witness"]], [
                             ("click.core", "click.decorators", "src/click/core.py", 1170, "function-local"),
                             ("click.decorators", "click.core", "src/click/decorators.py", 8, "module-scope"),
                         ])
