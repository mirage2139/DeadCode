"""Independent expected results from datetime and linear rank, no fixture execution."""
import ast
from datetime import date
import json

import bisect_behavior as bisect
import calendar_numeric_external as calendar
from deadcode_suite.discovery import Source
from deadcode_suite.object_analysis import ObjectAnalysis
from deadcode_suite.semantic import Semantic


def calendar_cases():
    # One entire Gregorian cycle, with an independent C date implementation.
    for year in range(1800, 2200):
        days = (date(year, 3, 1) - date(year, 2, 1)).days
        yield f"isleap({year})", f"is {days == 29}"


def rank_cases():
    # Every subrange of two arrays including duplicates and negative numbers.
    for values in ((-3, -1, 0, 2, 5), (0, 0, 1, 2, 2)):
        for lo in range(len(values) + 1):
            for hi in range(lo, len(values) + 1):
                for needle in range(-4, 7):
                    for side in bisect.SIDES:
                        index = bisect.rank(values, needle, lo, hi, side)
                        yield f"bisect_{side}({values}, {needle}, {lo}, {hi})", f"== {index}"


def check(source, cases, engine):
    probes = []
    for i, (call, condition) in enumerate(cases):
        probes.append(f"def witness_{i}():\n    if {call} {condition}: return True\n    return 'wrong'\n")
    text = source + "\n" + "\n".join(probes)
    instance = engine([Source("ref.py", ast.parse(text), text)], budget=500_000)
    report = instance.report()
    rows = {r["function"]: r for r in report["functions"]}
    failures = []
    for i in range(len(probes)):
        row = rows.get(f"ref:witness_{i}", {})
        if row.get("return_types") != ["bool"] or row.get("limit_reasons"):
            failures.append(i)
    return {"cases": len(probes), "failed": failures, "module_limits": report["limit_reasons"]}


def main():
    dates = calendar.verified_source(calendar.FIXTURE)
    definitions = bisect.python_reference(bisect.verified_source(bisect.FIXTURE))
    results = {"calendar_scalar": check(dates, calendar_cases(), Semantic),
               "calendar_heap": check(dates, calendar_cases(), ObjectAnalysis),
               "rank_heap": check(definitions, rank_cases(), ObjectAnalysis)}
    print(json.dumps(results, indent=2))
    return int(any(row["failed"] or row["module_limits"]
                   or row["cases"] != (924 if key == "rank_heap" else 400)
                   for key, row in results.items()))


if __name__ == "__main__":
    raise SystemExit(main())
