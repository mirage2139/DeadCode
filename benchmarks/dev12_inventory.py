"""Protect dev12 numerical floors without treating synthetic cases as external evidence."""
import json
import sys
import unittest
from pathlib import Path
from object_matrix import cases
from run_semantic_matrix import load_cases

ROOT = Path(__file__).resolve().parents[1]
test_count = unittest.defaultTestLoader.discover(str(ROOT / "tests")).countTestCases()
semantic_count = len(load_cases()) + sum(1 for _ in cases())
result = {"tests": test_count, "semantic_scenarios": semantic_count,
          "minimum_tests": 1500, "minimum_semantic_scenarios": 1000}
print(json.dumps(result, indent=2))
sys.exit(int(test_count < 1500 or semantic_count < 1000))
