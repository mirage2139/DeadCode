"""One regression per distinct rule-labelled heap scenario."""
import importlib.util
import unittest
from pathlib import Path

spec = importlib.util.spec_from_file_location("object_matrix", Path(__file__).resolve().parents[1] / "benchmarks/object_matrix.py")
matrix = importlib.util.module_from_spec(spec)
spec.loader.exec_module(matrix)


class ObjectMatrixTests(unittest.TestCase):
    pass


def make_test(case):
    def test(self):
        ok, actual = matrix.check(case)
        self.assertTrue(ok, (case["id"], case["expected"], actual))
    return test


for case in matrix.cases():
    setattr(ObjectMatrixTests, "test_" + case["id"].replace("-", "_"), make_test(case))
