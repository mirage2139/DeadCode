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
    # dev10: distinct transfer/control contracts, positive and negative.
    # Each is composed with all eight independently labeled sink contracts.
    flows += (
        ("closure-capture", "def outer(x):\n    def inner(): return x\n    return inner()\nvalue=outer(input())\n", True),
        ("closure-clean", "def outer(x):\n    def inner(): return x\n    return inner()\nvalue=outer('constant')\n", False),
        ("closure-overwrite", "def outer(x):\n    x='constant'\n    def inner(): return x\n    return inner()\nvalue=outer(input())\n", False),
        ("nonlocal-write", "def outer():\n    x='constant'\n    def inner():\n        nonlocal x\n        x=input()\n    inner()\n    return x\nvalue=outer()\n", True),
        ("nonlocal-clean", "def outer():\n    x='constant'\n    def inner():\n        nonlocal x\n        x='other'\n    inner()\n    return x\nvalue=outer()\n", False),
        ("context-enter", "class C:\n    def __enter__(self): return input()\n    def __exit__(self,*args): return False\nwith C() as value: pass\n", True),
        ("context-enter-clean", "class C:\n    def __enter__(self): return 'constant'\n    def __exit__(self,*args): return False\nwith C() as value: pass\n", False),
        ("context-exit-field", "class C:\n    def __enter__(self): return self\n    def __exit__(self,*args): self.x=input()\nc=C()\nwith c: pass\nvalue=c.x\n", True),
        ("context-exit-other-field", "class C:\n    def __enter__(self): return self\n    def __exit__(self,*args): self.x=input()\nc=C()\nc.y='constant'\nwith c: pass\nvalue=c.y\n", False),
        ("factory-field", "class R: pass\ndef make(x):\n    r=R()\n    r.x=x\n    return r\nvalue=make(input()).x\n", True),
        ("factory-field-clean", "class R: pass\ndef make(x):\n    r=R()\n    r.x=x\n    return r\nvalue=make('constant').x\n", False),
        ("parameter-field", "class R: pass\ndef assign(r,x): r.x=x\nr=R()\nassign(r,input())\nvalue=r.x\n", True),
        ("parameter-field-isolated", "class R: pass\ndef assign(r,x): r.x=x\nr=R()\ns=R()\nassign(r,input())\ns.x='constant'\nvalue=s.x\n", False),
        ("inherited-return", "class A:\n    def get(self,x): return x\nclass B(A): pass\nvalue=B().get(input())\n", True),
        ("override-clean", "class A:\n    def get(self,x): return x\nclass B(A):\n    def get(self,x): return 'constant'\nvalue=B().get(input())\n", False),
        ("list-append", "a=[]\nb=a\nb.append(input())\nvalue=a[0]\n", True),
        ("dict-get", "a={'x':input()}\nvalue=a.get('x')\n", True),
        ("dict-get-clean", "a={'x':input(),'y':'constant'}\nvalue=a.get('y')\n", False),
        ("nested-subscript", "a={'x':[input(),'constant']}\nvalue=a['x'][0]\n", True),
        ("nested-subscript-clean", "a={'x':[input(),'constant']}\nvalue=a['x'][1]\n", False),
        ("exception-handler", "try:\n    raise ValueError()\nexcept ValueError:\n    value=input()\n", True),
        ("finally-overwrite", "try:\n    value=input()\nfinally:\n    value='constant'\n", False),
        ("loop-transfer", "value='constant'\nfor item in [input()]:\n    value=item\n", True),
        ("boolean-not", "flag=True\nvalue='constant'\nif not flag: value=input()\n", False),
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


def _run_case(case):
    name, source, expected = case
    with TemporaryDirectory() as directory:
        path = Path(directory) / "fixture.py"
        path.write_text(source, encoding="utf-8")
        start = perf_counter()
        report = Analyzer(directory).taint()
        elapsed = (perf_counter() - start) * 1000
    actual = {(f.rule, f.line) for f in report.findings}
    return {"name": name, "pass": actual == expected and report.complete,
            "milliseconds": elapsed, "expected": sorted(expected), "actual": sorted(actual),
            "tp": len(actual & expected), "fp": len(actual - expected),
            "fn": len(expected - actual), "errors": len(report.errors)}


def run_benchmark(workers=1):
    if not 1 <= workers <= 8:
        raise ValueError("workers must be between 1 and 8")
    if workers == 1:
        cases = list(map(_run_case, CASES))
    else:
        # Independent fixtures have no shared mutable state. Spawn is portable
        # and avoids forking a process with existing analysis threads.
        from concurrent.futures import ProcessPoolExecutor
        from multiprocessing import get_context
        with ProcessPoolExecutor(max_workers=workers, mp_context=get_context("spawn")) as pool:
            cases = list(pool.map(_run_case, CASES, chunksize=8))
    result = {key: sum(c[key] for c in cases) for key in ("tp", "fp", "fn", "errors")}
    result["cases"] = cases
    result["workers"] = workers
    result["precision"] = result["tp"] / (result["tp"] + result["fp"]) if result["tp"] + result["fp"] else None
    result["recall"] = result["tp"] / (result["tp"] + result["fn"]) if result["tp"] + result["fn"] else None
    result["negative_cases"] = sum(not c["expected"] for c in cases)
    result["negative_passed"] = sum(not c["expected"] and c["pass"] for c in cases)
    return result
