"""Small hand-labelled points-to/CFG cases, separate from the generated matrix."""
import ast
import unittest

from deadcode_suite.discovery import Source
from deadcode_suite.object_analysis import ObjectAnalysis
from deadcode_suite.semantic import Semantic


def analyze(**modules):
    sources = [Source(name.replace(".", "/") + ".py", ast.parse(code), code)
               for name, code in modules.items()]
    report = ObjectAnalysis(sources, include_flow=True).report()
    key = next(reversed(modules)) + ":probe"
    result = next(row for row in report["functions"] if row["function"] == key)
    return result, report


class ObjectInterproceduralTests(unittest.TestCase):
    def test_literal_project_import_and_local_identity_decorator(self):
        target = """def keep(fn):
    return fn
@keep
def answer():
    return 'ok'
"""
        script = """from importlib import import_module as load
def probe():
    return load('plugin').answer()
"""
        for analyzer in (ObjectAnalysis, Semantic):
            for plugin, caller, expected in (
                (target, script, ["str"]),
                (target, script.replace("probe()", "probe(load)"), None),
                (target, script.replace("'plugin'", "name"), None),
                (target, "import importlib\nimportlib.import_module = other\n" + script, None),
                (target.replace("return fn", "return other"), script, None),
                (target.replace("@keep", "keep = other\n@keep"), script, None),
            ):
                with self.subTest(engine=analyzer.__name__, plugin=plugin, caller=caller):
                    sources = [Source(path, ast.parse(code), code) for path, code in
                               (("plugin.py", plugin), ("app.py", caller))]
                    rows = analyzer(sources).report()["functions"]
                    row = next(r for r in rows if r["function"] == "app:probe")
                    self.assertEqual(row["return_types"], expected)

    def test_local_closure_reads_current_path_and_writes_captured_slot(self):
        row, _ = analyze(sample="""
def probe(flag):
    box = [0]
    def set_value(value):
        box[0] = value
    def read():
        return box[0]
    alias = set_value
    box = [False]
    if flag:
        alias('ok')
    return read()
""")
        self.assertEqual(row["return_types"], ["bool", "str"])

    def test_escaped_closure_cannot_capture_caller_locals(self):
        row, _ = analyze(sample="""
def factory():
    value = 42
    def read():
        return value
    return read
def probe():
    value = 'wrong'
    read = factory()
    return read()
""")
        self.assertIsNone(row["return_types"])

    def test_bound_callback_keeps_original_receiver_after_rebinding(self):
        row, report = analyze(sample="""
class Box:
    def store(self, value):
        self.item = value
def forward(callback):
    callback('ok')
def probe():
    box = Box()
    box.item = 0
    original = box
    save = box.store
    box = Box()
    forward(save)
    return original.item
""")
        self.assertEqual(row["return_types"], ["str"])
        self.assertTrue(any(c["caller"] == "sample:forward" and c["callee"].endswith("store")
                            for c in report["observed_calls"]))

    def test_shadowed_callback_is_opaque(self):
        row, _ = analyze(sample="""
class Box:
    def store(self):
        return 1
def probe(external):
    box = Box()
    box.store = external
    callback = box.store
    return callback()
""")
        self.assertIsNone(row["return_types"])

    def test_extend_and_indexed_pop_preserve_nested_aliases(self):
        row, _ = analyze(sample="""
def probe():
    slot = [0]
    items = [1]
    items.extend((slot,))
    items.extend(items)
    alias = items.pop(-3)
    alias[0] = 'ok'
    return items[2][0]
""")
        self.assertEqual(row["return_types"], ["str"])

    def test_opaque_extend_invalidates_previous_slots(self):
        row, _ = analyze(sample="def probe(xs):\n a=[1]\n a.extend(xs)\n return a[0]")
        self.assertIsNone(row["return_types"])

    def test_import_alias_forwarded_to_update_while_preserving_loop_paths(self):
        row, report = analyze(
            helpers="def store(slot, value):\n slot[0] = value\n"
                    "def relay(setter, slot, value):\n setter(slot, value)\n",
            sample="from helpers import store as sink, relay\n"
                   "def probe():\n slot = [0]\n forward = sink\n"
                   " for item in ('skip', b'ok'):\n"
                   "  if item == 'skip':\n   continue\n"
                   "  relay(forward, slot, item)\n else:\n  return slot[0]\n",
        )
        self.assertEqual(row["return_types"], ["bytes"])
        self.assertEqual({(e["caller"], e["callee"]) for e in report["observed_calls"]},
                         {("sample:probe", "helpers:relay"), ("helpers:relay", "helpers:store")})
        self.assertTrue({"iterate", "continue", "exhausted", "return"}
                        <= {e["kind"] for e in report["flow_evidence"]})

    def test_callbacks_are_not_conflated_when_branches_choose_distinct_aliases(self):
        row, _ = analyze(sample="def left(slot):\n slot[0]=b'left'\n"
                                "def right(slot):\n slot[0]='right'\n"
                                "def run(fn, slot):\n fn(slot)\n"
                                "def probe(flag):\n slot=[False]\n"
                                " if flag:\n  setter=left\n else:\n  setter=right\n"
                                " for i in range(2):\n  run(setter, slot)\n return slot[0]\n")
        self.assertEqual(row["return_types"], ["bytes", "str"])

    def test_inner_break_resets_cursor_for_next_outer_iteration(self):
        row, _ = analyze(sample="def probe():\n slot=[0]\n"
                                " for item in (b'first', 'second'):\n"
                                "  for i in (0,1):\n   if i == 0:\n"
                                "    slot[0]=item\n    break\n"
                                " return slot[0]\n")
        self.assertEqual(row["return_types"], ["str"])

    def test_break_in_inner_else_targets_outer_loop(self):
        row, _ = analyze(sample="def probe():\n slot=[0]\n for item in (b'first', 'second'):\n"
                                "  slot[0]=item\n  for i in ():\n   pass\n"
                                "  else:\n   break\n else:\n  slot[0]=True\n"
                                " return slot[0]\n")
        self.assertEqual(row["return_types"], ["bytes"])

    def test_repeat_nested_while_within_finite_for_resets_its_local_iteration_count(self):
        row, report = analyze(sample="def probe():\n for _ in (0,1):\n  n=0\n"
                                     "  while n<20:\n   n=n+1\n return n\n")
        self.assertEqual(row["return_types"], ["int"])
        self.assertFalse(report["limited"])

    def test_iterable_expression_evaluated_once_per_entry(self):
        row, _ = analyze(sample="def make(items):\n items[0]=items[0]+1\n return (3,4)\n"
                                "def probe():\n state=[0]\n for value in make(state):\n  pass\n"
                                " if state[0]==1:\n  return 0\n return 'wrong count'\n")
        self.assertEqual(row["return_types"], ["int"])

    def test_shadowed_range_is_resolved_as_call_not_builtin(self):
        row, _ = analyze(sample="def range(n):\n return ('custom',)\n"
                                "def probe():\n for item in range(1000):\n  return item\n return 0\n")
        self.assertEqual(row["return_types"], ["str"])

    def test_unknown_callable_is_never_assumed_to_leave_heap_unchanged(self):
        row, _ = analyze(sample="def probe(callback):\n slot=[42]\n cb=callback\n"
                                " for item in (0,):\n  cb(slot)\n return slot[0]\n")
        self.assertIsNone(row["return_types"])

    def test_mutable_iterable_is_opaque(self):
        row, _ = analyze(sample="def probe():\n values=[1]\n for item in values:\n"
                                "  values.append(item)\n return 0\n")
        self.assertIsNone(row["return_types"])

    def test_refuses_range_exceeding_solver_limit(self):
        row, report = analyze(sample="def probe():\n for i in range(33):\n  pass\n return 0\n")
        self.assertIsNone(row["return_types"])
        self.assertTrue(report["limited"])
        self.assertEqual(row["limit_reasons"], ["loop-iterations"])

    def test_negative_range_step_and_destructuring(self):
        row, _ = analyze(sample="def probe():\n for i in range(6,1,-2):\n  pass\n"
                                " for x,y in ((1,'sample'),):\n  pass\n"
                                " if i==2:\n  return y\n return x\n")
        self.assertEqual(row["return_types"], ["str"])
