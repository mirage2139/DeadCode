"""Regression tests for incremental analysis, closure cells and graph worklist."""
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from deadcode_suite import Analyzer
from deadcode_suite.benchmark import CASES, run_benchmark


class Dev10Tests(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)

    def write(self, name, text):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")

    def test_summary_reuse_and_transitive_invalidation(self):
        self.write("source.py", "def read(): return input()\n")
        self.write("caller.py", "from source import read\ndef run(): eval(read())\n")
        self.write("independent.py", "def harmless(): return 42\n")
        a = Analyzer(self.root, incremental=True)
        first = a.run()
        self.assertTrue(any(f.rule == "DC211" for f in first.findings))
        self.assertEqual(a.run(), first)
        self.assertEqual(a.last_metrics["summary_cache"]["hits"], 3)
        self.write("source.py", "def read(): return 'safe'\n")
        changed = a.run()
        self.assertEqual(changed, Analyzer(self.root).run())
        self.assertFalse(any(f.rule == "DC211" for f in changed.findings))
        self.assertEqual(a.last_metrics["summary_cache"]["hits"], 1)
        self.assertEqual(a.last_metrics["summary_cache"]["misses"], 2)

    def test_summary_namespace_change_and_removal(self):
        self.write("x.py", "def get(): return input()\n")
        self.write("app.py", "from x import get\ndef f(): eval(get())\n")
        a = Analyzer(self.root, incremental=True)
        a.run()
        (self.root / "x.py").unlink()
        self.assertEqual(a.run(), Analyzer(self.root).run())
        self.assertEqual(a.last_metrics["summary_cache"]["hits"], 0)

    def test_graph_cache_invalidation(self):
        self.write("factory.py", "class R:\n    def run(self): pass\ndef make(): return R()\n")
        self.write("app.py", "from factory import make\nmake().run()\n")
        a = Analyzer(self.root, incremental=True)
        first = a.graph()
        self.assertIn(("app:<module>", "factory.R:run"), {(e.caller,e.callee) for e in first[0].edges})
        self.assertEqual(a.graph(), first)
        self.assertTrue(a.graph_cache_hit)
        self.write("factory.py", "class R:\n    def run(self): pass\ndef make(): return None\n")
        changed = a.graph()
        self.assertFalse(a.graph_cache_hit)
        self.assertEqual(changed, Analyzer(self.root).graph())
        self.assertNotIn(("app:<module>", "factory.R:run"), {(e.caller,e.callee) for e in changed[0].edges})

    def test_closure_and_nonlocal(self):
        self.write("app.py", """def outer(value):
    def capture():
        eval(value)
    capture()
outer(input())
def mutate():
    x = "safe"
    def setter():
        nonlocal x
        x = input()
    setter()
    eval(x)
mutate()
""")
        r = Analyzer(self.root).taint()
        self.assertFalse(r.errors)
        self.assertEqual({f.line for f in r.findings}, {3,12})

    def test_exit_effect_async_and_clean_field(self):
        self.write("app.py", """class C:
    async def __aenter__(self): return self
    async def __aexit__(self, *args): self.x=input()
async def run():
    c=C()
    c.y="safe"
    async with c: pass
    eval(c.x)
    eval(c.y)
""")
        r = Analyzer(self.root).taint()
        self.assertFalse(r.errors)
        self.assertEqual({f.line for f in r.findings}, {8})

    def test_union_narrowing_graph(self):
        self.write("app.py", """from typing import Optional, Union
class A:
    def run(self): pass
class B:
    def run(self): pass
def use(r: Optional[Union[A,B]]):
    if isinstance(r,A):
        r.run()
""")
        g, errors = Analyzer(self.root).graph()
        self.assertFalse(errors)
        edges = {(e.caller,e.callee) for e in g.edges}
        self.assertIn(("app:use","app.A:run"),edges)
        self.assertNotIn(("app:use","app.B:run"),edges)

    def test_benchmark_expanded_and_labels(self):
        self.assertGreaterEqual(len(CASES), 300)
        self.assertEqual(len({name for name,_,_ in CASES}),len(CASES))
        r = run_benchmark()
        self.assertEqual((r["fp"],r["fn"],r["errors"]),(0,0,0))


if __name__ == "__main__":
    unittest.main()
