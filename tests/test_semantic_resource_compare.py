"""Profile comparison does not conflate measurement with analysis completeness."""
import importlib.util
from pathlib import Path
import tempfile
import unittest


script = Path(__file__).resolve().parents[1] / "benchmarks/semantic_resource_compare.py"
spec = importlib.util.spec_from_file_location("semantic_resource_compare", script)
bench = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bench)


def row(**overrides):
    return {"wall_seconds": 1.0, "peak_rss_kib": 100, "functions": 4,
            "known_return_types": 3, "exit": 0, "limited": False, "errors": 0, **overrides}


class ResourceComparisonTests(unittest.TestCase):
    def compare(self, *candidate):
        return bench.summarize({"baseline": [row(), row(), row()], "candidate": candidate}, 1.25)

    def test_intermediate_delays_do_not_dominate_median(self):
        r = self.compare(row(wall_seconds=5), row(), row(wall_seconds=1.1))
        self.assertEqual(r["gate"], "pass")
        self.assertEqual(r["ratios"]["wall_seconds"], 1.1)

    def test_measurement_limit_is_not_a_pass(self):
        r = self.compare(row(exit=2, limited=True), row(exit=2, limited=True))
        self.assertEqual(r["gate"], "incomplete")

    def test_mapped_function_scope_and_known_returns_are_separate(self):
        self.assertEqual(self.compare(row(functions=3))["gate"], "incomplete")
        self.assertEqual(self.compare(row(known_return_types=2))["gate"], "regressed")
        self.assertEqual(self.compare(row(peak_rss_kib=130))["gate"], "regressed")

    def test_fingerprint_covers_config_hidden_source_and_source_mutations(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root / ".sample").mkdir()
            (root / ".sample" / "example.py").write_text("value = 1\n")
            a = bench.source_manifest(root)
            self.assertEqual(a["files"], 1)
            (root / "pyproject.toml").write_text("[tool.flowtrellis]\n")
            b = bench.source_manifest(root)
            self.assertNotEqual(a["sha256"], b["sha256"])
            (root / ".sample" / "example.py").write_text("value = 2\n")
            self.assertNotEqual(b["sha256"], bench.source_manifest(root)["sha256"])
