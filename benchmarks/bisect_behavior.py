"""Measure exact index and mutation witnesses on pinned CPython bisect.py source.

The oracle independently uses a linear count and slice insertion of fixed
integer literals. The original source and adapters are parsed, never run.
"""
import argparse
import ast
import hashlib
import json
from pathlib import Path

from deadcode_suite.discovery import Source
from deadcode_suite.object_analysis import ObjectAnalysis
from deadcode_suite.semantic import Semantic


REVISION = "0fb18b02c8ad56299d6a2910be0bab8ad601ef24"
SOURCE_URL = f"https://github.com/python/cpython/blob/{REVISION}/Lib/bisect.py"
SHA256 = "f1cf7b85fc36b5da249813fc5ab97d9464f8cc1bc817f7146206fa2713e35999"
FIXTURE = Path(__file__).with_name("external_bisect") / "bisect.py.txt"
REFERENCE = Path(__file__).with_name("bisect_behavior.json")
SOURCE_CAP = 8192
BUDGET = 80_000

# Independently labeled by the linear rank oracle below. Explicit hi exercises
# bounded loops even when static analysis refuses to resolve len from wildcard
# imports; some real calls intentionally omit hi and must remain visible.
SEARCHES = (
    ("empty-list", (), 0, 0, 0, False),
    ("empty-tuple", (), 0, 0, 0, True),
    ("one-equal", (2,), 2, 0, 1, False),
    ("all-equal", (1, 1, 1), 1, 0, 3, True),
    ("duplicates", (0, 2, 2, 4), 2, 0, 4, False),
    ("negative-gap", (-5, -2, 0, 1), -3, 0, 4, True),
    ("before-range", (0, 3, 4, 9), -1, 0, 4, False),
    ("after-range", (0, 3, 4, 9), 10, 0, 4, True),
    ("empty-subrange", (0, 3, 4, 9), 2, 2, 2, False),
    ("clipped-subrange", (0, 2, 2, 2, 4), 2, 2, 4, True),
    ("default-hi-list", (-3, -1, -1, 2), -1, 0, None, False),
    ("default-hi-tuple", (0, 1, 1, 5), 1, 0, None, True),
)
INSERTS = (
    ("empty", (), 1),
    ("duplicates", (0, 2, 2, 4), 2),
    ("middle", (-3, -1, 4), 0),
)
SIDES = ("left", "right")


def verified_source(path):
    if not path.is_file():
        raise ValueError("expected the pinned CPython bisect source")
    with path.open("rb") as stream:
        raw = stream.read(SOURCE_CAP + 1)
    if len(raw) > SOURCE_CAP or hashlib.sha256(raw).hexdigest() != SHA256:
        raise ValueError("bisect source digest/size differs from the CPython pin")
    return raw.decode("utf-8")


def rank(values, needle, low, high, side):
    """Independent linear oracle for bounded, sorted integer literals."""
    upper = len(values) if high is None else high
    if side not in SIDES or not 0 <= low <= upper <= len(values) or values != tuple(sorted(values)):
        raise ValueError("oracle expects a bounded sorted tuple of integers")
    pool = values[low:upper]
    count = sum(item < needle if side == "left" else item <= needle for item in pool)
    return low + count


def adapters():
    probes = []
    code = ["from pinned_bisect import bisect_left, bisect_right, insort_left, insort_right\n"]

    def add(case, group, side, expected, args, body):
        name = f"probe_{len(probes):02d}"
        probes.append({"case": f"{group}:{case}:{side}", "probe": name, "group": group,
                       "expected": expected})
        code.append(f"\ndef {name}({args}):\n" + "\n".join(f"    {ln}" for ln in body) + "\n")

    for name, items, needle, low, high, use_tuple in SEARCHES:
        collection = items if use_tuple else list(items)
        params = f"{collection!r}, {needle}, {low}" + ("" if high is None else f", {high}")
        for side in SIDES:
            index = rank(items, needle, low, high, side)
            # Merely reporting the nominal type int cannot pass this witness.
            add(name, "rank", side, {"types": ["str"], "index": index}, "", [
                f"result = bisect_{side}({params})",
                f"if result == {index}:",
                "    return 'exact index'",
                "return 0",
            ])
    for name, items, needle in INSERTS:
        for side in SIDES:
            index = rank(items, needle, 0, len(items), side)
            final = list(items[:index] + (needle,) + items[index:])
            conditions = ["alias is original", "done is None", f"len(alias) == {len(final)}"]
            conditions.extend(f"alias[{pos}] == {value}" for pos, value in enumerate(final))
            add(name, "in-place", side, {"types": ["str"], "final_list": final}, "", [
                f"original = {list(items)!r}",
                "alias = original",
                f"done = insort_{side}(original, {needle}, 0, {len(items)})",
                *("    " * i + f"if {cond}:" for i, cond in enumerate(conditions)),
                "    " * len(conditions) + "return 'all slots and alias match'",
                "return 0",
            ])
    for side in SIDES:
        # Pure constant keys 0 and 4 yield indices 2 and 0 respectively for
        # needle 2. A monotone key sending 0→0 and 1→4 yields index 1. Thus
        # all three branch types have ordinary valid normal-call witnesses.
        add("opaque-key", "alternatives", side, {"types": ["bytes", "int", "str"],
                                               "possible_indices": [0, 1, 2]}, "key", [
            f"result = bisect_{side}((0, 1), 2, 0, 2, key=key)",
            "if result == 0:",
            "    return 'first'",
            "if result == 1:",
            "    return 0",
            "return b'last'",
        ])
    return "".join(code), probes


def classify(expected, observed, listed=True, limits=()):
    if not listed:
        return "unlisted"
    if observed is None:
        return "abstained"
    want, found = set(expected), set(observed)
    if want == found:
        return "limited" if limits else "exact"
    if want < found:
        return "extra-alternatives"
    return "lost-alternatives" if want & found else "disagreement"


def summarize(rows):
    results = {}
    for group in ("rank", "in-place", "alternatives"):
        group_rows = [r for r in rows if r["group"] == group]
        results[group] = {"total": len(group_rows)}
        for engine in ("scalar", "heap"):
            outcomes = [r[engine]["outcome"] for r in group_rows]
            results[group][engine] = {k: outcomes.count(k) for k in (
                "exact", "abstained", "unlisted", "limited", "extra-alternatives",
                "lost-alternatives", "disagreement")}
    return results


def measure_view(vendor, text, probes):
    sources = [Source("pinned_bisect.py", ast.parse(vendor, filename="pinned_bisect.py"), vendor),
               Source("behavior.py", ast.parse(text, filename="behavior.py"), text)]
    raw = {"scalar": Semantic(sources, budget=BUDGET).report(),
           "heap": ObjectAnalysis(sources, budget=BUDGET).report()}
    rows = {k: {r["function"]: r for r in report["functions"]} for k, report in raw.items()}
    result = []
    violations = []
    for template in probes:
        probe = dict(template)
        name = "behavior:" + probe["probe"]
        for engine, indexed in rows.items():
            row = indexed.get(name, {})
            inferred = row.get("return_types")
            limits = row.get("limit_reasons", [])
            outcome = classify(probe["expected"]["types"], inferred, name in indexed, limits)
            probe[engine] = {"types": inferred, "listed": name in indexed, "limits": limits, "outcome": outcome}
            if outcome in {"lost-alternatives", "disagreement"}:
                violations.append({"case": probe["case"], "engine": engine, "outcome": outcome})
        result.append(probe)
    complete = all(row[engine]["outcome"] == "exact" for row in result for engine in ("scalar", "heap"))
    return {"source_sha256": hashlib.sha256(vendor.encode("utf-8")).hexdigest(),
            "scan_limits": {k: report["limit_reasons"] for k, report in raw.items()},
            "resolved_external_probe_calls": {k: sum(
                edge["caller"].startswith("behavior:probe_") and edge["callee"].startswith("pinned_bisect:")
                for edge in report["observed_calls"]) for k, report in raw.items()},
            "verdict": "contradiction" if violations else "closed-sample-exact" if complete else "incomplete",
            "violations": violations, "summary": summarize(result), "rows": result}


def python_reference(vendor):
    separator = "\n# Overwrite above definitions with a fast C implementation\n"
    if vendor.count(separator) != 1:
        raise ValueError("pinned Python implementation boundary is missing or ambiguous")
    prefix = vendor.split(separator, 1)[0]
    functions = {node.name for node in ast.parse(prefix).body if isinstance(node, ast.FunctionDef)}
    if functions != {f"{family}_{side}" for family in ("bisect", "insort") for side in SIDES}:
        raise ValueError("pinned Python reference has unexpected definitions")
    return prefix


def measure(fixture=FIXTURE):
    vendor = verified_source(fixture)
    text, probes = adapters()
    views = {"full-module": measure_view(vendor, text, probes),
             "python-definitions": measure_view(python_reference(vendor), text, probes)}
    verdicts = {view["verdict"] for view in views.values()}
    verdict = ("contradiction" if "contradiction" in verdicts else "incomplete"
               if "incomplete" in verdicts else "closed-sample-exact")
    return {"schema": 1, "source": SOURCE_URL, "sha256": SHA256, "budget": BUDGET, "verdict": verdict,
            "adapter_sha256": hashlib.sha256(text.encode("utf-8")).hexdigest(), "views": views}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--strict", action="store_true", help="compare every oracle and observed row to the snapshot")
    args = parser.parse_args(argv)
    try:
        actual = measure()
        expected = json.loads(REFERENCE.read_text(encoding="utf-8")) if args.strict else None
    except (OSError, ValueError, SyntaxError) as error:
        parser.exit(2, f"{error}\n")
    print(json.dumps(actual, indent=2))
    return int(actual["verdict"] == "contradiction" or (args.strict and actual != expected))


if __name__ == "__main__":
    raise SystemExit(main())
