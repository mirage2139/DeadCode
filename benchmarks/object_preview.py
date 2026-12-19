"""Independent hand-labelled Broken Shop object cases, not part of the generated matrix."""
import argparse
import json
from pathlib import Path
from deadcode_suite import Analyzer

ROOT = Path(__file__).resolve().parents[1]
PREFIX = "static_cases.object_preview:"
EXPECTED = {
    "direct_read": ["int"], "inherited_dispatch": ["str"],
    "isolated_instances": ["int"], "update_through_alias": ["str"],
    "update_list": ["str"], "interprocedural_write": ["bytes"],
    "alternate_mutation": ["int", "str"], "opaque_call": None,
    "alias_identity": ["bool"], "return_record": ["static_cases.object_preview.Parcel"],
}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--strict", action="store_true")
    args = parser.parse_args()
    report, errors = Analyzer(ROOT / "test_broken_project").objects()
    observed = {r["function"]: r for r in report["functions"]}
    failures = []
    for name, expected in EXPECTED.items():
        row = observed.get(PREFIX + name)
        if row is None or row["return_types"] != expected:
            failures.append({"function": name, "expected": expected, "actual": row})
    record = observed.get(PREFIX+"return_record", {})
    if record.get("returned_fields") != {"payload": ["str"]} or len(record.get("return_sites", [])) != 1:
        failures.append({"function": "return_record", "evidence": record})
    print(json.dumps({"cases": len(EXPECTED), "matched": len(EXPECTED)-len(failures),
                      "failures": failures, "errors": len(errors), "limited": report["limited"]}, indent=2))
    return int(args.strict and bool(failures or errors or report["limited"]))


if __name__ == "__main__":
    raise SystemExit(main())
