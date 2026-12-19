"""Score experimental return-type summaries separately from security findings."""
import argparse
import json
from pathlib import Path
from deadcode_suite import Analyzer

ROOT = Path(__file__).resolve().parents[1]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--strict", action="store_true")
    args = parser.parse_args()
    expected = json.loads((ROOT / "benchmarks/semantic_cases.json").read_text(
        encoding="utf-8"))["cases"]
    result, errors = Analyzer(ROOT / "test_broken_project").semantic()
    observed = {r["function"]: r["return_types"] for r in result["functions"]}
    mismatches = [{"function": k, "expected": v, "actual": observed.get(k),
                   "missing": k not in observed}
                  for k, v in expected.items() if k not in observed or observed[k] != v]
    output = {"cases": len(expected), "matched": len(expected) - len(mismatches),
              "unknown_controls": sum(v is None for v in expected.values()),
              "mismatches": mismatches, "scan_errors": len(errors),
              "limited": result["budget_exhausted"]}
    print(json.dumps(output, indent=2))
    return int(bool(mismatches or errors or result["budget_exhausted"])) if args.strict else 0


if __name__ == "__main__":
    raise SystemExit(main())
