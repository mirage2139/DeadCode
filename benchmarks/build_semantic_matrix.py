"""Generate deterministic, rule-labelled static examples; never run target code.

The expectations derive from the documented builtin type rules and explicit
control-flow labels here, not from either analyzer under test.
"""
import json
from pathlib import Path

OUT = Path(__file__).with_name("semantic_matrix.json")
cases = []


def add(family, body, expected, *, prefix="", awaited=None):
    item = {"id": f"{family}-{sum(c['family']==family for c in cases):03d}",
            "family": family, "source": prefix + body, "expected": expected}
    if awaited is not None:
        item["awaited"] = awaited
    cases.append(item)


def expr(family, expression, expected):
    add(family, f"def probe():\n    return {expression}\n", expected)


# The table intentionally uses different builtin types and operators, not
# hundreds of identical literal replacements.
scalars = {"bool": "True", "int": "3", "float": "2.5", "complex": "2j"}
for a, x in scalars.items():
    for b, y in scalars.items():
        wide = "complex" if "complex" in (a, b) else "float" if "float" in (a, b) else "int"
        for op in ("+", "-", "*", "/"):
            result = "float" if op == "/" and wide != "complex" else wide
            expr("numeric", f"{x} {op} {y}", [result])
        if "complex" not in (a,b):
            for op in ("//", "%"):
                expr("division", f"{x} {op} {y}", [wide])
            for op in ("<", "<=", ">", ">="):
                expr("ordering", f"{x} {op} {y}", ["bool"])
        for op in ("==", "!="):
            expr("equality", f"{x} {op} {y}", ["bool"])
        if {a,b} <= {"int","bool"}:
            for op in ("&", "|", "^"):
                expr("bitwise", f"{x} {op} {y}", ["bool" if a==b=="bool" else "int"])

for kind, x in scalars.items():
    for op in ("+", "-"):
        expr("unary", f"{op}{x}", ["int" if kind=="bool" else kind])
    if kind in {"int","bool"}:
        expr("unary", f"~{x}", ["int"])
    expr("truth", f"not {x}", ["bool"])

values = {"int":"3", "str":"'word'", "bool":"False", "NoneType":"None", "float":"1.0", "bytes":"b'x'"}
for a,x in values.items():
    for b,y in values.items():
        for i, t in [(0,a),(1,b)]:
            expr("tuple-index", f"({x}, {y})[{i}]", [t])
        add("branch-union", f"def probe(flag):\n    if flag:\n        return {x}\n    return {y}\n", sorted({a,b}))
        add("context", f"def probe():\n    return choose({x}, {y})\n", [b],
            prefix="def choose(first, second):\n    return second\n")
        add("unpack", f"def probe():\n    a,b=({x},{y})\n    return a\n", [a])

for name, value in values.items():
    add("defaults", "def probe():\n    return choose()\n", [name],
        prefix=f"def choose(*, value={value}):\n    return value\n")
    add("loop-tuple", f"def probe():\n    for item in (1,{value}):\n        pass\n    return item\n", [name])
    add("await", f"async def probe():\n    return await work()\n", ["coroutine"],
        prefix=f"async def work():\n    return {value}\n", awaited=[name])

for body in [
    "return x", "return unknown()", "return (1,)[5]", "return 1/0",
    "return unknown + 1", "return (1,)[unknown]", "return f(*unknown)",
    "return f(**unknown)", "return 1j < 2", "return 'x' - 'y'",
    "return 1.2 & 2", "return len(unknown)", "return (1,) + unknown",
    "return unknown[0]", "return (lambda x: x)(1)",
]:
    add("unknown", "def probe():\n    "+body+"\n", None)

# Recursion and nominal dispatch controls added before running either tool.
add("recursive", "def probe(flag):\n    if flag: return 1\n    return probe(flag)\n", ["int"])
add("recursive", "def probe(flag):\n    if flag: return 'x'\n    return probe(flag)\n", ["str"])
add("recursive", "def probe(flag):\n    if flag: return 1\n    return probe(flag)+1\n", ["int"])
add("recursive", "def probe(flag):\n    if flag: return 1\n    return other(flag)\n",
    ["int","str"], prefix="def other(flag):\n    if flag: return 'x'\n    return probe(flag)\n")
add("nominal-dispatch", "def probe():\n    return A().value()\n", ["int"],
    prefix="class A:\n    def value(self): return 1\n")
add("nominal-dispatch", "def probe():\n    return B().value()\n", ["int"],
    prefix="class A:\n    def value(self): return 1\nclass B(A): pass\n")
add("nominal-dispatch", "def probe():\n    return B().value()\n", ["str"],
    prefix="class A:\n    def value(self): return 1\nclass B(A):\n    def value(self): return 'x'\n")
add("nominal-dispatch", "def probe(flag):\n    return (A() if flag else B()).value()\n",
    ["int","str"], prefix="class A:\n    def value(self): return 1\nclass B:\n    def value(self): return 'x'\n")

# Keep all cases: no cherry-picking based on a scanner's output.
if __name__ == "__main__":
    text = "{\n  \"schema\": 1,\n  \"cases\": [\n" + ",\n".join(
        "    "+json.dumps(c, ensure_ascii=True) for c in cases) + "\n  ]\n}\n"
    OUT.write_text(text, encoding="utf-8")
    print(len(cases), "labelled cases")
