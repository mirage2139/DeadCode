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
    ("alias-field", "class R:\n    def run(self):\n        eval(self.x)\na=R()\nb=a\nb.x=input()\na.run()\n", {("DC211", 3)}),
    ("alias-isolation", "class R:\n    def run(self):\n        eval(self.x)\na=R()\nb=R()\na.x=input()\nb.x='safe'\nb.run()\n", set()),
    ("inherited-method", "class A:\n    def run(self,x):\n        eval(x)\nclass B(A):\n    pass\nb=B()\nb.run(input())\n", {("DC211", 3)}),
    ("container-slot", "a=[input(),'safe']\neval(a[0])\neval(a[1])\n", {("DC211", 2)}),
    ("nested-container", "a={'x':[input()]}\neval(a['x'][0])\n", {("DC211", 2)}),
    ("boolean-guard", "flag=False\nif flag:\n    eval(input())\n", set()),
    ("factory", "class R:\n    def run(self,x):\n        eval(x)\ndef create():\n    return R()\na=create()\na.run(input())\n", {("DC211", 3)}),
    ("identity-alias", "class R:\n    def run(self,x):\n        eval(x)\ndef same(x):\n    return x\na=same(R())\na.run('safe')\n", set()),
    ("parameter-write", "class R:\n    def run(self):\n        eval(self.x)\ndef setx(r,x):\n    r.x=x\na=R()\nsetx(a,input())\na.run()\n", {("DC211", 3)}),
    ("parameter-isolation", "class R:\n    def run(self):\n        eval(self.x)\ndef setx(r,x):\n    r.x=x\na=R()\nb=R()\nsetx(b,input())\na.run()\n", set()),
    ("mro-override", "class A:\n    def run(self,x):\n        eval(x)\nclass B(A):\n    pass\nclass C(A):\n    def run(self,x):\n        return x\nclass D(B,C):\n    pass\nD().run(input())\n", set()),
    ("mro-sink", "class A:\n    def run(self,x):\n        return x\nclass B(A):\n    pass\nclass C(A):\n    def run(self,x):\n        eval(x)\nclass D(B,C):\n    pass\nD().run(input())\n", {("DC211", 8)}),
    ("return-self", "class R:\n    def same(self):\n        return self\n    def run(self):\n        eval(self.x)\na=R()\na.x=input()\na.same().run()\n", {("DC211", 5)}),
    ("return-self-safe", "class R:\n    def same(self):\n        return self\n    def run(self):\n        eval(self.x)\na=R()\na.x='safe'\na.same().run()\n", set()),
)

# Cross-product of independently specified propagation patterns and sink contracts.
# Each expected location is the sink line, not generated from analyzer output.
def precision_cases():
    sinks = (
        ("eval", "", "eval(value)", "DC211"),
        ("exec", "", "exec(value)", "DC211"),
        ("shell", "import os\n", "os.system(value)", "DC211"),
        ("subprocess", "import subprocess\n", "subprocess.run(value, shell=True)", "DC211"),
        ("pickle", "import pickle\n", "pickle.loads(value)", "DC211"),
        ("sql", "", "db.execute(value, ())", "DC212"),
        ("path", "", "open(value)", "DC213"),
        ("raw-sql", "from django.db.models.expressions import RawSQL\n", "RawSQL(value, ())", "DC212"),
    )
    flows = (
        ("stdin", "value=input()\n", True),
        ("environment", "from os import getenv\nvalue=getenv('Q')\n", True),
        ("argv", "import sys\nvalue=sys.argv[1]\n", True),
        ("flask", "from flask import request\nvalue=request.form.get('q')\n", True),
        ("identity", "def identity(x): return x\nvalue=identity(input())\n", True),
        ("overwrite", "value=input()\nvalue='constant'\n", False),
        ("different-slot", "d={'tainted': input(), 'clean': 'constant'}\nvalue=d['clean']\n", False),
        ("known-branch", "flag=False\nvalue='constant'\nif flag: value=input()\n", False),
        ("ternary", "value=input() if False else 'constant'\n", False),
        ("callback-return", "def identity(x): return x\ndef apply(fn,x): return fn(x)\nvalue=apply(identity,input())\n", True),
    )
    for sink, preamble, call, rule in sinks:
        for flow, body, positive in flows:
            code = preamble + body + call + "\n"
            yield f"{sink}/{flow}", code, {(rule, code.count("\n"))} if positive else set()


CASES += tuple(precision_cases()) + (
    ("callback-sink", "def sink(v): eval(v)\ndef invoke(f,v): f(v)\ninvoke(sink,input())\n", {("DC211", 1)}),
    ("callback-safe", "def safe(v): return v\ndef invoke(f,v): f(v)\ninvoke(safe,input())\n", set()),
    ("function-alias", "def sink(v): eval(v)\nf=sink\nf(input())\n", {("DC211", 1)}),
    ("local-import", "def get():\n    import os as o\n    return o.getenv('Q')\neval(get())\n", {("DC211", 4)}),
    ("local-shadow", "def f():\n    import os as o\n    o=object()\n    eval(o.getenv('Q'))\nf()\n", set()),
    ("factory-context", "class R: pass\ndef make(): return R()\na=make()\nb=make()\na.x=input()\neval(b.x)\n", set()),
    ("factory-context-positive", "class R: pass\ndef make(): return R()\na=make()\nb=make()\na.x=input()\neval(a.x)\n", {("DC211", 6)}),
    ("short-circuit-and", "False and eval(input())\n", set()),
    ("short-circuit-or", "True or eval(input())\n", set()),
    ("short-circuit-possible", "flag and eval(input())\n", {("DC211", 1)}),
    ("fastapi-query", "from fastapi import FastAPI, Query\napp=FastAPI()\n@app.get('/')\ndef route(q: str=Query()):\n    eval(q)\n", {("DC211", 5)}),
    ("fastapi-parameterized", "from fastapi import FastAPI, Query\napp=FastAPI()\n@app.get('/')\ndef route(q: str=Query()):\n    db.execute('SELECT ?', (q,))\n", set()),
    ("django-request", "from django.http import HttpRequest\ndef route(r: HttpRequest):\n    eval(r.GET.get('q'))\n", {("DC211", 3)}),
    ("django-safe", "from django.http import HttpRequest\ndef route(r: HttpRequest):\n    db.execute('SELECT ?', (r.GET.get('q'),))\n", set()),
    ("sqlalchemy-text", "from sqlalchemy import text\ndb.execute(text(input()))\n", {("DC212", 2)}),
    ("sqlalchemy-bound", "from sqlalchemy import text\ndb.execute(text('SELECT :q'), {'q': input()})\n", set()),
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
