"""Measure known return shapes on unchanged CPython recursive functions, without running them."""
import argparse
import ast
import hashlib
from pathlib import Path
import json

from deadcode_suite.discovery import Source
from deadcode_suite.object_analysis import ObjectAnalysis
from deadcode_suite.semantic import Semantic


REVISION = "0fb18b02c8ad56299d6a2910be0bab8ad601ef24"
FIXTURES = Path(__file__).with_name("external_recursion")
BASELINE = Path(__file__).with_name("recursive_external.json")
BYTE_CAP = 24 * 1024
BUDGET = 50_000

# Labeled from the source contract before measuring, not from either analyzer.
# Expected=None is an open-world *negative control*, not an expected NoneType.
SAMPLES = {
    "glob": ("fa579f8a50a66313d34d339f10be0821c9b4fed6207e8ba8e29ed1c5e119f740",
             {"_iglob": ["generator"], "_rlistdir": ["generator"]},
             {"_join": None}),
    "gettext": ("0b514d40ef926694815e063da2696037cc9925f622adb27a243498eb87a5013e",
                {"_parse": ["tuple"]}, {"_as_int": None}),
    "rlcompleter": ("fee9ad9c55529be48329b78e982fbba0201bd218326eaf80a87996c9f8c805bb",
                    {"get_class_members": ["list"]}, {}),
}


def verified_source(path, digest):
    if not path.is_file():
        raise ValueError(f"{path.name}: missing pinned regular file")
    with path.open("rb") as stream:
        raw = stream.read(BYTE_CAP + 1)
    if len(raw) > BYTE_CAP or hashlib.sha256(raw).hexdigest() != digest:
        raise ValueError(f"{path.name}: source digest/size differs from CPython pin")
    return raw.decode("utf-8")


def direct_self_call_lines(fn):
    """Syntactic bare-name calls in the outer body; nested definitions aren't traversed."""
    pending = list(fn.body)
    lines = set()
    while pending:
        node = pending.pop()
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
            continue
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == fn.name:
            lines.add(node.lineno)
        pending.extend(ast.iter_child_nodes(node))
    return sorted(lines)


def score(row, analyzer):
    found = row[analyzer]
    if not found["listed"]:
        return "unlisted"
    if found["types"] is None:
        return "abstained"
    if row["expected"] is None:
        return "unsupported_claim"
    if found["types"] != row["expected"]:
        return "disagreement"
    if found.get("limits"):
        return "limited"
    return "exact"


def summarize(samples):
    outcomes = ("exact", "abstained", "unlisted", "unsupported_claim", "disagreement", "limited")
    report = {}
    for population in ("recursive", "open-control"):
        rows = [r for s in samples for r in s["rows"] if r["population"] == population]
        report[population] = {"total": len(rows)}
        for analyzer in ("scalar", "heap"):
            results = [score(row, analyzer) for row in rows]
            report[population][analyzer] = {outcome: results.count(outcome) for outcome in outcomes}
    return report


def analyze(module, tree, code):
    path = f"cp_rec_{module}.py"
    source = Source(path, tree, code)
    scalar_report = Semantic([source], budget=BUDGET).report()
    heap_report = ObjectAnalysis([source], budget=BUDGET).report()
    return f"cp_rec_{module}:", {
        "scalar": scalar_report, "heap": heap_report,
    }


def measure(directory=FIXTURES):
    codes = {module: verified_source(directory / f"{module}.py.txt", pin)
             for module, (pin, _, _) in SAMPLES.items()}
    samples = []
    for module, (pin, recursive, controls) in SAMPLES.items():
        code = codes[module]
        tree = ast.parse(code, filename=f"{module}.py")
        functions = {n.name: n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))}
        eligible = {name: lines for name, fn in functions.items() if (lines := direct_self_call_lines(fn))}
        if set(eligible) != set(recursive) or not set(controls).issubset(functions) or set(controls) & set(eligible):
            raise ValueError(f"{module}: oracle does not match the defined source population")
        prefix, native = analyze(module, tree, code)
        rows = []
        indexed = {key: {r["function"]: r for r in report["functions"]}
                   for key, report in native.items()}
        for name, expected in {**recursive, **controls}.items():
            fn = functions[name]
            row = {"function": name, "population": "recursive" if name in recursive else "open-control",
                   "definition": [fn.lineno, fn.end_lineno], "self_calls": eligible.get(name, []),
                   "expected": expected}
            for analyzer, found in indexed.items():
                key = prefix + name
                hit = found.get(key, {})
                row[analyzer] = {"listed": key in found, "types": hit.get("return_types"),
                                 "limits": hit.get("limit_reasons", [])}
            rows.append(row)
        samples.append({"module": module, "sha256": pin,
                        "source": f"https://github.com/python/cpython/blob/{REVISION}/Lib/{module}.py",
                        "module_limits": {name: report["limit_reasons"] for name, report in native.items()},
                        "scalar_recursive_contexts_resolved": native["scalar"]["recursive_contexts_resolved"],
                        "rows": rows})
    return {"schema": 1, "revision": REVISION, "budget": BUDGET, "summary": summarize(samples), "samples": samples}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--strict", action="store_true", help="fail if any committed result or limit changes")
    args = parser.parse_args()
    report = measure()
    print(json.dumps(report, indent=2))
    return int(args.strict and report != json.loads(BASELINE.read_text(encoding="utf-8")))


if __name__ == "__main__":
    raise SystemExit(main())
