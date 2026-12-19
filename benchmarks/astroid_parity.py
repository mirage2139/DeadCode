"""Pinned external Astroid inference comparison; report disagreements without hiding them."""
import argparse
import json
from pathlib import Path
from importlib.metadata import version
import astroid
from astroid import nodes, bases
from deadcode_suite import Analyzer
from object_preview import EXPECTED, PREFIX, ROOT

PIN = "4.4.1"
BASELINE = Path(__file__).with_name("astroid_reference.json")


def normalize(value):
    if value is astroid.Uninferable:
        return None
    if isinstance(value, nodes.Const):
        return type(value.value).__name__
    for cls, name in ((nodes.List, "list"), (nodes.Tuple, "tuple"), (nodes.Dict, "dict"), (nodes.Set, "set")):
        if isinstance(value, cls):
            return name
    if isinstance(value, bases.Instance):
        return value.qname()
    return None


def infer(source, name):
    args = "unknown_argument" if name in {"alternate_mutation", "opaque_call"} else ""
    mod = astroid.parse(source + f"\n_astroid_result = {name}({args})\n",
                        module_name=PREFIX[:-1])
    try:
        labels = [normalize(v) for v in mod.body[-1].value.infer()]
    except astroid.InferenceError:
        return None
    return sorted(set(labels)) if labels and None not in labels else None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--strict", action="store_true")
    args = parser.parse_args()
    if version("astroid") != PIN:
        raise SystemExit(f"Astroid {PIN} required")
    source = (ROOT / "test_broken_project/static_cases/object_preview.py").read_text(encoding="utf-8")
    report, errors = Analyzer(ROOT / "test_broken_project").objects()
    observed = {r["function"]: r["return_types"] for r in report["functions"]}
    rows = []
    for name, expected in EXPECTED.items():
        rows.append({"case": name, "expected": expected,
                     "native": observed[PREFIX + name], "astroid": infer(source, name)})
    reference = {row["case"]: row["astroid"] for row in rows}
    baseline = json.loads(BASELINE.read_text(encoding="utf-8")) if BASELINE.exists() else None
    stable = baseline == {"version": PIN, "cases": reference}
    native_correct = sum(row["native"] == row["expected"] for row in rows)
    agreement = sum(row["native"] == row["astroid"] for row in rows)
    print(json.dumps({"version": PIN, "cases": len(rows), "agreement": agreement,
                      "native_correct": native_correct,
                      "astroid_correct": sum(row["astroid"] == row["expected"] for row in rows),
                      "reference_stable": stable, "rows": rows}, indent=2))
    return int(args.strict and (not stable or native_correct != len(rows) or errors or report["limited"]))


if __name__ == "__main__":
    raise SystemExit(main())
