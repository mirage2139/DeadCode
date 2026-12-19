"""Independent regressions for context management and interprocedural resolution."""
import json
import io
import contextlib
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from deadcode_suite import Analyzer
from deadcode_suite.cli import main
from deadcode_suite.profiling import profile_project


class Dev9Tests(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)

    def source(self, text):
        (self.root / "app.py").write_text(text, encoding="utf-8")
        return Analyzer(self.root)

    def check(self, source, lines, edges=()):
        analyzer = self.source(source)
        report = analyzer.taint()
        self.assertFalse(report.errors)
        self.assertEqual({f.line for f in report.findings}, set(lines))
        graph, errors = analyzer.graph()
        self.assertFalse(errors)
        self.assertTrue(set(edges) <= {(e.caller, e.callee) for e in graph.edges})
        return graph

    def test_context_sql_and_safe_params(self):
        self.check("""import sqlite3
def query(db, value):
    db.execute("SELECT " + value)
def safe(db, value):
    db.execute("SELECT ?", (value,))
with sqlite3.connect(":memory:") as db:
    query(db, input())
    safe(db, input())
""", [3], [("app:<module>", "app:query")])

    def test_async_context_and_exit_edges(self):
        self.check("""class Session:
    async def __aenter__(self):
        return self
    async def __aexit__(self, *args):
        return False
    async def run(self, value):
        eval(value)
async def work():
    async with Session() as session:
        await session.run(input())
""", [7], [("app:work", "app.Session:__aenter__"),
          ("app:work", "app.Session:__aexit__"), ("app:work", "app.Session:run")])

    def test_context_return_keeps_follow_unreachable(self):
        a = self.source("""def work(cm):
    with cm:
        return 1
    print("never")
""")
        cfgs, errors = a.flow()
        self.assertFalse(errors)
        cfg = next(g for g in cfgs if g["scope"].startswith("work@"))
        self.assertFalse(next(b for b in cfg["blocks"] if b["line"] == 4 and b["kind"] == "Expr")["reachable"])

    def test_factories_nested_fields_and_aliases(self):
        self.check("""class Runner:
    def run(self, x):
        eval(x)
class Box:
    def __init__(self):
        self.runner = Runner()
def make():
    return Box()
box = make()
alias = box
alias.runner.run(input())
""", [3], [("app:<module>", "app.Runner:run"), ("app:make", "app.Box:__init__")])

    def test_parameter_specialization_positive_negative(self):
        self.check("""class Unsafe:
    def run(self, x):
        eval(x)
class Safe:
    def run(self, x):
        return x
def invoke(r, x):
    r.run(x)
invoke(Safe(), input())
invoke(Unsafe(), "1")
""", [], [("app:invoke", "app.Safe:run"), ("app:invoke", "app.Unsafe:run")])
        self.check("""class Runner:
    def run(self, x):
        eval(x)
def invoke(r, x):
    r.run(x)
invoke(Runner(), input())
""", [3], [("app:invoke", "app.Runner:run")])

    def test_annotation_polymorphism(self):
        self.check("""class Base:
    def run(self, x):
        return x
class Child(Base):
    def run(self, x):
        return x
def invoke(r: "Base"):
    r.run("safe")
""", [], [("app:invoke", "app.Base:run"), ("app:invoke", "app.Child:run")])

    def test_nested_function_and_class(self):
        self.check("""def outer(x):
    def inner(value):
        eval(value)
    class Runner:
        def run(self, value):
            inner(value)
    inner(x)
    Runner().run(x)
outer(input())
""", [3], [("app:outer", "app:outer.inner"), ("app:outer", "app.outer.Runner:run")])

    def test_profile_checks_sdk_cli(self):
        a = self.source("eval(input())\n")
        checks = ["security", "repo"]
        report = Analyzer(self.root, checks=checks, environment="active").run()
        profile = profile_project(self.root, 1, timing_only=True, checks=checks, environment="active")
        self.assertEqual(profile["findings"], len(report.findings))
        self.assertEqual(profile["checks"], checks)
        for command in ("audit", "profile"):
            out = io.StringIO()
            args = [command, str(self.root), "--checks", "security,repo", "--format", "json", "--fail-on", "never"]
            if command == "profile":
                args += ["--repeat", "1", "--timing-only"]
            with contextlib.redirect_stdout(out):
                self.assertEqual(main(args), 0)
            self.assertEqual(json.loads(out.getvalue())["checks"], checks)

if __name__ == "__main__":
    unittest.main()
