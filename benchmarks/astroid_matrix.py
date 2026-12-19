"""Measure Astroid directly against both labelled scenario matrices, retaining all differences."""
import argparse
import hashlib
import json
from importlib.metadata import version
from pathlib import Path
import astroid
from astroid import bases, nodes
from astroid_parity import PIN, normalize
from object_matrix import cases as object_cases, check as check_object
from run_semantic_matrix import load_cases, check as check_semantic

BASELINE = Path(__file__).with_name("astroid_matrix_reference.json")


def reference(case):
    module = astroid.parse(case["source"], module_name="example")
    probe = module.locals["probe"][0]
    try:
        labels = []
        for value in probe.infer_call_result(None):
            label = "generator" if isinstance(value, bases.Generator) else normalize(value)
            labels.append(label)
        result = sorted(set(labels)) if labels and None not in labels else None
    except astroid.InferenceError:
        result = None
    if isinstance(probe, nodes.AsyncFunctionDef):
        # infer_call_result describes the awaited body, not the coroutine object.
        return {"types": ["coroutine"], "awaited": result}
    return {"types": result}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--strict", action="store_true")
    args = parser.parse_args()
    if version("astroid") != PIN:
        raise SystemExit(f"Astroid {PIN} required")
    rows = {}
    groups = {}
    for group, inventory, check in (
        ("semantic", load_cases(), check_semantic),
        ("object", object_cases(), check_object),
    ):
        stats = {"cases": 0, "native_correct": 0, "astroid_correct": 0, "reference_unknown": 0}
        for case in inventory:
            stats["cases"] += 1
            ok, _ = check(case)
            expected = {"types": case["expected"]}
            if "awaited" in case:
                expected["awaited"] = case["awaited"]
            actual = reference(case)
            stats["native_correct"] += int(ok)
            stats["astroid_correct"] += int(actual == expected)
            stats["reference_unknown"] += int(actual["types"] is None or ("awaited" in actual and actual["awaited"] is None))
            rows[group + ":" + case["id"]] = actual
        groups[group] = stats
    payload = json.dumps(rows, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    reference_hash = hashlib.sha256(payload.encode()).hexdigest()
    baseline = {"version": PIN, "sha256": reference_hash, "groups": groups}
    stable = BASELINE.exists() and json.loads(BASELINE.read_text(encoding="utf-8")) == baseline
    print(json.dumps({**baseline, "reference_stable": stable, "reference_rows": rows}, indent=2))
    return int(args.strict and (not stable or any(s["native_correct"] != s["cases"] for s in groups.values())))


if __name__ == "__main__":
    raise SystemExit(main())
