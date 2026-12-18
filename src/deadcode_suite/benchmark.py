"""Repeatable, read-only synthetic regression corpus; snippets are never executed."""
from pathlib import Path
from tempfile import TemporaryDirectory
from time import perf_counter

from .engine import Analyzer

CASES = (
    ("direct", "eval(input())\n", {("DC211", 1)}),
    ("overwrite", "x=input()\nx='safe'\neval(x)\n", set()),
    ("branch", "x=input()\nif flag:\n    x='safe'\neval(x)\n", {("DC211", 4)}),
    ("handler", "try:\n    raise ValueError()\nexcept ValueError:\n    eval(input())\n", {("DC211", 4)}),
    ("finally", "try:\n    x=input()\nfinally:\n    eval(x)\n", {("DC211", 4)}),
    ("method", "class Runner:\n    def run(self, x):\n        eval(x)\nr=Runner()\nr.run(input())\n", {("DC211", 3)}),
    ("sql", "db.execute('SELECT '+input())\n", {("DC212", 1)}),
    ("sql-parameters", "db.execute('SELECT ?', (input(),))\n", set()),
    ("numeric-sql", "db.execute(f'SELECT {int(input())}')\n", set()),
    ("path", "import sys\nopen(sys.argv[1])\n", {("DC213", 2)}),
    ("environment", "import os\neval(os.getenv('X'))\n", {("DC211", 2)}),
    ("http", "from flask import request\neval(request.args.get('x'))\n", {("DC211", 2)}),
)


def run_benchmark():
    result = {"cases": [], "tp": 0, "fp": 0, "fn": 0, "errors": 0}
    with TemporaryDirectory() as directory:
        path = Path(directory) / "fixture.py"
        for name, source, expected in CASES:
            path.write_text(source, encoding="utf-8")
            start = perf_counter()
            report = Analyzer(directory).taint()
            elapsed = (perf_counter() - start) * 1000
            actual = {(f.rule, f.line) for f in report.findings}
            tp, fp, fn = len(actual & expected), len(actual - expected), len(expected - actual)
            result["tp"] += tp
            result["fp"] += fp
            result["fn"] += fn
            result["errors"] += len(report.errors)
            result["cases"].append({"name": name, "pass": actual == expected and report.complete,
                                    "milliseconds": elapsed, "expected": sorted(expected), "actual": sorted(actual)})
    return result
