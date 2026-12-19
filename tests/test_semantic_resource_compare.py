"""Profile comparison does not conflate measurement with analysis completeness."""
import importlib.util
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch


script = Path(__file__).resolve().parents[1] / "benchmarks/semantic_resource_compare.py"
spec = importlib.util.spec_from_file_location("semantic_resource_compare", script)
bench = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bench)


def row(**overrides):
    data = {"wall_seconds": 1.0, "peak_rss_kib": 100, "functions": 4,
            "known_return_types": 3, "exit": 0, "limited": False, "errors": 0, **overrides}
    data.setdefault("_observations", {str(i): ["int"] if i < data["known_return_types"] else None
                                     for i in range(data["functions"])})
    return data


class ResourceComparisonTests(unittest.TestCase):
    def test_isolated_worker_measures_peak_without_importing_target(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root / "fixture.py").write_text("raise RuntimeError()\ndef read(): return 42\n")
            sample = bench.sample(d, script.parents[1], root, "objects")
            self.assertEqual(sample["known_return_types"], 1)
            self.assertGreater(sample["peak_rss_kib"], 0)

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

    def test_equal_counts_cannot_hide_a_lost_known_result(self):
        r = self.compare(row(_observations={"0": None, "1": ["int"], "2": ["int"], "3": ["bool"]}))
        self.assertEqual(r["gate"], "regressed")
        self.assertEqual(r["observations"], {"status": "compared", "lost": 1, "changed": 0, "gained": 1})

    def test_changed_type_requires_review(self):
        r = self.compare(row(_observations={"0": ["str"], "1": ["int"], "2": ["int"], "3": None}))
        self.assertEqual(r["gate"], "needs-review")
        self.assertEqual(r["observations"]["changed"], 1)

    def test_equal_count_of_different_functions_or_unstable_maps_is_incomplete(self):
        one = row(_observations={"0": ["int"], "1": ["int"], "2": ["int"], "9": None})
        self.assertEqual(self.compare(one)["observations"]["status"], "different_function_scope")
        self.assertEqual(self.compare(row(), one)["observations"]["status"], "incomplete_or_unstable")
        self.assertEqual(self.compare(row(_observations=None))["gate"], "incomplete")

    def test_public_samples_do_not_include_function_observations(self):
        published = bench._public_samples({"baseline": [row()], "candidate": [row()]})
        self.assertNotIn("_observations", published["baseline"][0])
        self.assertEqual(published["candidate"][0]["known_return_types"], 3)

    def test_wrong_input_pin_rejects_before_any_checkout_access(self):
        with patch.object(bench, "clean_revision", side_effect=AssertionError("unexpected checkout access")):
            with self.assertRaisesRegex(bench.PinError, "source fixture"):
                bench.check_pins({"sha256": "a" * 64}, {"baseline": Path("x")},
                                 expected_input="b" * 64, revisions={"baseline": "c" * 40})

    @unittest.skipUnless(shutil.which("git"), "Git not available")
    def test_revision_requires_clean_non_sparse_checkout(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d).resolve()
            def git(*args):
                return subprocess.run(["git", "-C", str(root), *args], capture_output=True, check=True).stdout
            git("init", "-q")
            tracked = root / "one.py"
            tracked.write_text("x = 1\n")
            git("add", "one.py")
            git("-c", "user.name=Test", "-c", "user.email=test@example.invalid",
                "-c", "commit.gpgsign=false", "commit", "-qm", "test")
            expected = git("rev-parse", "HEAD").decode().strip()
            self.assertEqual(bench.clean_revision(root), expected)
            with self.assertRaisesRegex(bench.PinError, "does not match"):
                bench.check_pins({"sha256": "a" * 64}, {"baseline": root},
                                 revisions={"baseline": "b" * 40})
            tracked.write_text("x = 2\n")
            with self.assertRaisesRegex(bench.PinError, "must be clean"):
                bench.clean_revision(root)
            git("update-index", "--assume-unchanged", "one.py")
            with self.assertRaisesRegex(bench.PinError, "assume-unchanged"):
                bench.clean_revision(root)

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
