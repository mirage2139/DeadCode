"""Static type and value witnesses on a pinned, independently labeled CPython calendar slice."""
import argparse
import ast
import hashlib
import json
from pathlib import Path

from deadcode_suite.discovery import Source
from deadcode_suite.object_analysis import ObjectAnalysis
from deadcode_suite.semantic import Semantic


REVISION = "0fb18b02c8ad56299d6a2910be0bab8ad601ef24"
SHA256 = "33902e316ef7f4f7e1c686767a124a98b7ac4c7562ae921aa40d5b1a10066a00"
FIXTURE = Path(__file__).with_name("external_calendar") / "calendar.py.txt"
BASELINE = Path(__file__).with_name("calendar_numeric_external.json")
BYTE_CAP = 32 * 1024
BUDGET = 100_000
MODULE = "cp_calendar_oracle"
PREFIX = "__ft_calendar_"
GOOD, BAD = "int", "bytes"

# Hand-labeled before running either analyzer. Dates follow the proleptic
# Gregorian rule; intervals are [start, end), month pairs are (year, month).
# Each open witness must allow both a good and a bad exit; two concrete inputs
# for each are documented independently of these engines in the sample README.
CLOSED = {
    "leap_century_1900": ("isleap", (1900,), False),
    "leap_century_2000": ("isleap", (2000,), True),
    "leap_ordinary_2024": ("isleap", (2024,), True),
    "leap_ordinary_2023": ("isleap", (2023,), False),
    "leap_year_zero": ("isleap", (0,), True),
    "leap_negative_century": ("isleap", (-100,), False),
    "count_around_1900": ("leapdays", (1896, 1905), 2),
    "count_around_2000": ("leapdays", (1996, 2005), 3),
    "count_empty": ("leapdays", (2000, 2000), 0),
    "count_across_year_zero": ("leapdays", (-4, 1), 2),
    "next_year": ("_nextmonth", (2023, 12), (2024, 1)),
    "next_regular": ("_nextmonth", (2024, 2), (2024, 3)),
    "prev_year": ("_prevmonth", (2024, 1), (2023, 12)),
    "prev_regular": ("_prevmonth", (2024, 3), (2024, 2)),
    "february_non_leap_century": ("_monthlen", (1900, 2), 28),
    "february_leap_century": ("_monthlen", (2000, 2), 29),
    "february_2000_range": ("monthrange", (2000, 2), (1, 29)),
    "unix_epoch": ("timegm", ((1970, 1, 1, 0, 0, 0),), 0),
    "unix_pre_epoch": ("timegm", ((1969, 12, 31, 23, 59, 59),), -1),
}
OPEN = {
    "open_leap_decision": ("isleap", ("year",), True),
    "open_prev_result": ("_prevmonth", ("year", "month"), (2023, 12)),
}
STATUSES = ("exact", "abstained", "unlisted", "overapproximate", "disagreement", "invalid-witness")


def verified_source(path):
    if not path.is_file():
        raise ValueError(f"{path.name}: missing pinned regular source")
    with path.open("rb") as stream:
        raw = stream.read(BYTE_CAP + 1)
    if len(raw) > BYTE_CAP or hashlib.sha256(raw).hexdigest() != SHA256:
        raise ValueError(f"{path.name}: source digest/size differs from CPython pin")
    return raw.decode("utf-8")


def witness_conditions(value):
    """One nested if per condition: no short-circuit feature is required."""
    if type(value) is bool:
        return [f"observed is {value!r}"]
    if type(value) is int:
        return [f"observed == {value!r}"]
    if type(value) is tuple and all(type(part) is int for part in value):
        return [f"len(observed) == {len(value)}",
                *(f"observed[{index}] == {part!r}" for index, part in enumerate(value))]
    raise ValueError("the oracle supports only bool, int and fixed integer tuples")


def wrapper(case, function, args, value, *, opened=False):
    signature = ", ".join(args) if opened else ""
    actuals = ", ".join(args) if opened else ", ".join(map(repr, args))
    call = f"{function}({actuals})"
    shape = "" if opened else f"def {PREFIX}shape_{case}():\n    return {call}\n\n"
    body = [f"def {PREFIX}value_{case}({signature}):", f"    observed = {call}"]
    level = 1
    for condition in witness_conditions(value):
        body.append("    " * level + f"if {condition}:")
        level += 1
    body.extend(("    " * level + "return 1", "    return b'oracle-mismatch'", ""))
    return shape + "\n".join(body)


def observe(index, name):
    key = f"{MODULE}:{PREFIX}{name}"
    row = index.get(key, {})
    return {"listed": key in index, "types": row.get("return_types"),
            "limits": row.get("limit_reasons", [])}


def score_shape(observed, expected):
    if not observed["listed"]:
        return "unlisted"
    if observed["types"] is None:
        return "abstained"
    reported = set(observed["types"])
    if expected not in reported:
        return "disagreement"
    return "exact" if reported == {expected} else "overapproximate"


def score_witness(observed, *, opened):
    if not observed["listed"]:
        return "unlisted"
    if observed["types"] is None:
        return "abstained"
    reported = set(observed["types"])
    markers = {GOOD, BAD}
    if not reported or not reported <= markers:
        return "invalid-witness"
    if opened:
        return "exact" if reported == markers else "disagreement"
    if GOOD not in reported:
        return "disagreement"
    # Both markers mean the analyzer did not prove the independently expected
    # value. It is not incorrectly claiming that just the bad exit occurs.
    return "exact" if reported == {GOOD} else "abstained"


def summarize(rows):
    results = {}
    for kind in ("shape", "value", "open-control"):
        results[kind] = {}
        for engine in ("scalar", "heap"):
            statuses = []
            for row in rows:
                observations = row[engine]
                if kind == "open-control" and row["population"] == "open":
                    statuses.append(observations["value"]["outcome"])
                elif row["population"] == "closed" and kind in ("shape", "value"):
                    statuses.append(observations[kind]["outcome"])
            results[kind][engine] = {"total": len(statuses),
                                     **{status: statuses.count(status) for status in STATUSES}}
    return results


def measure(path=FIXTURE):
    code = verified_source(path)
    original = ast.parse(code, filename="calendar.py")
    direct = {node.name: node for node in original.body if isinstance(node, ast.FunctionDef)}
    if any(name.startswith(PREFIX) for name in direct):
        raise ValueError("pinned source conflicts with benchmark wrapper names")
    definitions = [(case, packed, False) for case, packed in CLOSED.items()]
    definitions.extend((case, packed, True) for case, packed in OPEN.items())
    if not {pack[0] for _, pack, _ in definitions} <= direct.keys():
        raise ValueError("pinned source does not cover the labeled functions")
    generated = "\n\n".join(wrapper(case, *pack, opened=opened)
                            for case, pack, opened in definitions)
    # This is syntax input to the two engines, not an imported Python module.
    combined = code + "\n\n" + generated
    source_path = MODULE + ".py"
    source = Source(source_path, ast.parse(combined, filename=source_path), combined)
    reports = {"scalar": Semantic([source], budget=BUDGET).report(),
               "heap": ObjectAnalysis([source], budget=BUDGET).report()}
    indexed = {engine: {row["function"]: row for row in report["functions"]}
               for engine, report in reports.items()}
    rows = []
    for case, (fn, args, value), opened in definitions:
        row = {"case": case, "function": fn, "definition": [direct[fn].lineno, direct[fn].end_lineno],
               "population": "open" if opened else "closed",
               "inputs": args, "oracle_value": value, "oracle_shape": None if opened else type(value).__name__}
        for engine, index in indexed.items():
            value_obs = observe(index, "value_" + case)
            value_obs["outcome"] = score_witness(value_obs, opened=opened)
            row[engine] = {"value": value_obs}
            if not opened:
                shape_obs = observe(index, "shape_" + case)
                shape_obs["outcome"] = score_shape(shape_obs, row["oracle_shape"])
                row[engine]["shape"] = shape_obs
        rows.append(row)
    report = {"schema": 1, "source": f"https://github.com/python/cpython/blob/{REVISION}/Lib/calendar.py",
              "sha256": SHA256, "budget": BUDGET, "summary": summarize(rows),
              "module_limits": {engine: report["limit_reasons"] for engine, report in reports.items()},
              "rows": rows}
    return report


def safe(report):
    """Never allow a snapshot or precomputed summary to legitimize a contradiction."""
    invalid = {"disagreement", "invalid-witness", "unlisted"}
    for row in report["rows"]:
        opened = row["population"] == "open"
        for engine in ("scalar", "heap"):
            observed = row[engine]
            if score_witness(observed["value"], opened=opened) in invalid:
                return False
            if not opened and score_shape(observed["shape"], row["oracle_shape"]) in invalid:
                return False
    return True

def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--strict", action="store_true", help="also require the committed observation snapshot")
    args = parser.parse_args(argv)
    try:
        # Normalize tuple inputs/values to their deterministic JSON representation.
        report = json.loads(json.dumps(measure()))
        baseline = json.loads(BASELINE.read_text(encoding="utf-8")) if args.strict else None
    except (OSError, ValueError) as error:
        parser.exit(2, f"{error}\n")
    print(json.dumps(report, indent=2))
    return int(not safe(report) or (args.strict and report != baseline))


if __name__ == "__main__":
    raise SystemExit(main())
