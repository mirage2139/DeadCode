"""Strict opt-in semantic benchmark on a frozen declarative corpus."""
import argparse
import ast
import json
from pathlib import Path
from deadcode_suite.discovery import Source
from deadcode_suite.semantic import Semantic

CORPUS = Path(__file__).with_name("semantic_matrix.json")


def load_cases():
    data = json.loads(CORPUS.read_text(encoding="utf-8"))
    cases = data["cases"]
    if data["schema"] != 1 or len({c["id"] for c in cases}) != len(cases):
        raise ValueError("invalid semantic case inventory")
    return cases


def check(case):
    source = case["source"]
    model = Semantic([Source("example.py", ast.parse(source), source)])
    report = model.report()
    row = next(r for r in report["functions"] if r["function"]=="example:probe")
    matched = row["return_types"] == case["expected"] and not report["budget_exhausted"]
    if "awaited" in case:
        matched = matched and row.get("awaited_return_types") == case["awaited"]
    return matched, row


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--strict", action="store_true")
    args = parser.parse_args()
    cases = load_cases()
    failures = []
    for case in cases:
        ok, actual = check(case)
        if not ok:
            failures.append({"id":case["id"], "expected":case["expected"], "actual":actual})
    report = {"cases":len(cases), "matched":len(cases)-len(failures),
              "families":len({c["family"] for c in cases}),
              "unknown_controls":sum(c["expected"] is None for c in cases),
              "failures":failures}
    print(json.dumps(report,indent=2))
    return int(args.strict and bool(failures))


if __name__ == "__main__":
    raise SystemExit(main())
