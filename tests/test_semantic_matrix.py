"""Distinct, named regression tests for the independently rule-labelled matrix."""
import importlib.util
import unittest
from pathlib import Path

path = Path(__file__).resolve().parents[1] / "benchmarks/run_semantic_matrix.py"
spec = importlib.util.spec_from_file_location("semantic_matrix_runner", path)
runner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(runner)


class SemanticMatrixTests(unittest.TestCase):
    pass


def make_test(case):
    def test(self):
        matched, actual = runner.check(case)
        self.assertTrue(matched, (case["id"], case["expected"], actual))
    return test


for case in runner.load_cases():
    setattr(SemanticMatrixTests, "test_"+case["id"].replace("-","_"), make_test(case))
