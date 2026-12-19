"""Offline behavior checks for an exact, unopened-as-code Toolz 1.0.0 wheel."""
import argparse
import ast
import hashlib
import io
import json
from pathlib import Path
import zipfile

from deadcode_suite.discovery import Source
from deadcode_suite.object_analysis import ObjectAnalysis
from deadcode_suite.semantic import Semantic


WHEEL = "toolz-1.0.0-py3-none-any.whl"
SHA256 = "292c8f1c4e7516bf9086f8850935c799a874039c8bcf959d47b600e4c44a6236"
REFERENCE = Path(__file__).with_name("toolz_behavior.json")
ARCHIVE_CAP = 128 * 1024
MEMBER_CAP = 64 * 1024
MEMBERS = ("toolz/dicttoolz.py", "toolz/functoolz.py", "toolz/itertoolz.py")
BUDGET = 80_000

# Independently labeled from the Toolz 1.0.0 function bodies and docstrings.
# Every public dicttoolz callable is covered, under explicit documented normal
# inputs. Other sections are a labeled sample, not the complete Toolz API.
DICT_PUBLIC = {
    "merge": "merge({'a': 1}, {'a': 2, 'b': 3})",
    "merge_with": "merge_with(first_value, {'a': 1}, {'a': 2})",
    "valmap": "valmap(unchanged, {'a': 1})",
    "keymap": "keymap(unchanged, {'a': 1})",
    "itemmap": "itemmap(unchanged, {'a': 1})",
    "valfilter": "valfilter(accept, {'a': 1})",
    "keyfilter": "keyfilter(accept, {'a': 1})",
    "itemfilter": "itemfilter(accept, {'a': 1})",
    "assoc": "assoc({'a': 1}, 'a', 2)",
    "dissoc": "dissoc({'a': 1}, 'a')",
    "assoc_in": "assoc_in({'a': {'b': 1}}, ('a', 'b'), 2)",
    "update_in": "update_in({'a': {'b': 1}}, ('a', 'b'), unchanged)",
    "get_in": "get_in(('a', 'b'), {'a': {'b': 2}})",
}
ITERATORS = {
    "accumulate": ("accumulate(accept_pair, (1, 2))", "generator"),
    "interleave": ("interleave(((1, 2), (3,)))", "generator"),
    "unique": ("unique((1, 1, 2))", "generator"),
    "partition_all": ("partition_all(2, (1, 2, 3))", "generator"),
    "take": ("take(2, (1, 2, 3))", "islice"),
    "isiterable": ("isiterable((1, 2))", "bool"),
    "isdistinct": ("isdistinct((1, 2))", "bool"),
    "count": ("count((1, 2, 3))", "int"),
    "groupby": ("groupby(unchanged, (1, 2))", "dict"),
    "reduceby": ("reduceby(unchanged, accept_pair, (1, 2), 0)", "dict"),
}
# 'False' and bytes/int/str sentinels deliberately have different nominal
# types from the normal witness branch. This makes branch mistakes visible.
EFFECTS = {
    "identity_alias": ((), """obj = ['same']
result = identity(obj)
if result is obj:
    if result[0] == 'same':
        return result[0]
return False
""", "str"),
    "assoc_fresh_original_untouched": ((), """obj = {'a': 1}
result = assoc(obj, 'a', 'new')
if obj is not result:
    if obj['a'] == 1:
        if result['a'] == 'new':
            return result['a']
return False
""", "str"),
    "update_nested_original_untouched": ((), """obj = {'a': {'b': 1}}
result = update_in(obj, ('a', 'b'), as_text)
if obj is not result:
    if obj['a'] is not result['a']:
        if obj['a']['b'] == 1:
            if result['a']['b'] == 'new':
                return result['a']['b']
return False
""", "str"),
    "valmap_fresh_original_untouched": ((), """obj = {'a': 1}
result = valmap(as_text, obj)
if obj is not result:
    if obj['a'] == 1:
        if result['a'] == 'new':
            return result['a']
return False
""", "str"),
}
# Open controls mark a truly unconstrained normal result (not NoneType).
CONTROLS = {
    "identity_arbitrary_input": (("value",), "identity(value)"),
    "pipe_arbitrary_callback": (("func",), "pipe(0, func)"),
    "get_in_arbitrary_leaf": (("value", "default"), "get_in(('a',), {'a': value}, default)"),
    "first_arbitrary_item": (("value",), "first((value,))"),
    "assoc_arbitrary_factory": (("factory",), "assoc({'a': 1}, 'a', 2, factory=factory)"),
}
PRELUDE = """from toolz.dicttoolz import merge, merge_with, valmap, keymap, itemmap, valfilter, keyfilter, itemfilter
from toolz.dicttoolz import assoc, dissoc, assoc_in, update_in, get_in
from toolz.functoolz import identity, pipe
from toolz.itertoolz import accumulate, interleave, unique, partition_all, take, isiterable, isdistinct
from toolz.itertoolz import count, groupby, reduceby, first

def unchanged(value):
    return value

def first_value(values):
    return values[0]

def accept(value):
    return True

def accept_pair(first, second):
    return first

def as_text(value):
    return 'new'
"""


def wheel_sources(path):
    if not path.is_file():
        raise ValueError(f"{WHEEL}: expected a regular local wheel")
    with path.open("rb") as stream:
        raw = stream.read(ARCHIVE_CAP + 1)
    if len(raw) > ARCHIVE_CAP or hashlib.sha256(raw).hexdigest() != SHA256:
        raise ValueError(f"{WHEEL}: incorrect archive size or SHA-256")
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        members = archive.namelist()
        sources = {}
        for member in MEMBERS:
            if members.count(member) != 1 or archive.getinfo(member).file_size > MEMBER_CAP:
                raise ValueError(f"{member}: missing, ambiguous or oversized")
            with archive.open(member) as stream:
                text = stream.read(MEMBER_CAP + 1)
            if len(text) > MEMBER_CAP:
                raise ValueError(f"{member}: source byte limit exceeded")
            sources[member] = text
    return sources


def make_adapters():
    from textwrap import indent

    probes = []
    code = [PRELUDE]

    def case(group, name, args, body, expected):
        key = f"probe_{group}_{name}"
        code.append(f"\ndef {key}({', '.join(args)}):\n{indent(body, '    ')}\n")
        probes.append((group, name, key, expected))

    for name, expr in DICT_PUBLIC.items():
        case("mapping", name, (), "return " + expr, "int" if name == "get_in" else "dict")
    for name, (expr, expected) in ITERATORS.items():
        case("iterator", name, (), "return " + expr, expected)
    for name, (args, body, expected) in EFFECTS.items():
        case("effect", name, args, body, expected)
    for name, (args, expr) in CONTROLS.items():
        case("open", name, args, "return " + expr, None)
    return "".join(code), probes


def normalized_types(observed):
    if observed is None:
        return None
    return sorted({v.removeprefix("builtins.") if v != "itertools.islice" else "islice"
                   for v in observed})


def classify(expected, observed, listed, limits):
    if not listed:
        return "unlisted"
    if observed is None:
        return "abstained"
    if expected is None:
        return "unsupported_claim"
    if normalized_types(observed) != [expected]:
        return "disagreement"
    return "limited" if limits else "exact"


def aggregate(rows):
    results = {}
    for group in ("mapping", "iterator", "effect", "open"):
        grouped = [row for row in rows if row["group"] == group]
        results[group] = {"total": len(grouped)}
        for engine in ("scalar", "heap"):
            statuses = [row[engine]["outcome"] for row in grouped]
            results[group][engine] = {k: statuses.count(k) for k in (
                "exact", "abstained", "unlisted", "unsupported_claim", "disagreement", "limited")}
    return results


def public_inventory(node):
    for stmt in node.body:
        if isinstance(stmt, ast.Assign) and any(
                isinstance(t, ast.Name) and t.id == "__all__" for t in stmt.targets):
            return set(ast.literal_eval(stmt.value))
    raise ValueError("pinned mapping module has no literal __all__")


def run(wheel):
    sources = []
    pins = {}
    for path, data in wheel_sources(wheel).items():
        text = data.decode("utf-8")
        tree = ast.parse(text, filename=path)
        if path == "toolz/dicttoolz.py" and public_inventory(tree) != set(DICT_PUBLIC):
            raise ValueError("mapping oracle does not cover the full exported API")
        sources.append(Source(path, tree, text))
        pins[path] = {"sha256": hashlib.sha256(data).hexdigest(), "bytes": len(data)}
    code, probes = make_adapters()
    sources.append(Source("behavior.py", ast.parse(code, filename="behavior.py"), code))
    raw = {"scalar": Semantic(sources, budget=BUDGET).report(),
           "heap": ObjectAnalysis(sources, budget=BUDGET).report()}
    evidence = {k: {r["function"]: r for r in output["functions"]} for k, output in raw.items()}
    rows = []
    for group, name, fn, expected in probes:
        row = {"group": group, "case": name, "expected": expected}
        for engine, observed in evidence.items():
            key = "behavior:" + fn
            result = observed.get(key, {})
            inferred = result.get("return_types")
            limits = result.get("limit_reasons", [])
            row[engine] = {"types": inferred, "listed": key in observed, "limits": limits,
                           "outcome": classify(expected, inferred, key in observed, limits)}
        rows.append(row)
    return {"schema": 1, "wheel": WHEEL, "sha256": SHA256, "module_pins": pins, "budget": BUDGET,
            "adapter_sha256": hashlib.sha256(code.encode("utf-8")).hexdigest(),
            "project_limits": {k: output["limit_reasons"] for k, output in raw.items()},
            "summary": aggregate(rows), "rows": rows}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("wheel", type=Path, help=f"local {WHEEL}; read as data, not installed or imported")
    parser.add_argument("--strict", action="store_true", help="fail if any committed result, limit or oracle changes")
    args = parser.parse_args()
    try:
        report = run(args.wheel)
        expected = json.loads(REFERENCE.read_text(encoding="utf-8")) if args.strict else None
    except (OSError, ValueError, SyntaxError, zipfile.BadZipFile) as exc:
        parser.exit(2, f"{exc}\n")
    print(json.dumps(report, indent=2))
    return int(args.strict and report != expected)


if __name__ == "__main__":
    raise SystemExit(main())
