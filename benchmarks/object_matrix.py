"""Rule-labelled object semantics matrix; inputs and expected types are independent of inference."""
import argparse
import ast
import json
from itertools import product
from textwrap import indent
from deadcode_suite.discovery import Source
from deadcode_suite.object_analysis import ObjectAnalysis

VALUES = {
    "int": "3", "str": "'text'", "bool": "True", "NoneType": "None",
    "float": "2.5", "bytes": "b'x'", "complex": "2j", "tuple": "(1,)",
}
BOX = """class Box:
    def __init__(self, value):
        self.value = value
    def read(self):
        return self.value
    def write(self, value):
        self.value = value
"""
# (name, prefix, function arguments, body, expected rule)
FAMILIES = [
    ("list-alias", "", "", "x=[{a}]\ny=x\ny.append({b})\nreturn x[1]", "b"),
    ("list-overwrite", "", "", "x=[{a}]\ny=x\ny[0]={b}\nreturn x[0]", "b"),
    ("list-independent", "", "", "x=[{a}]\ny=[{b}]\ny.clear()\nreturn x[0]", "a"),
    ("list-pop", "", "", "x=[{a},{b}]\ny=x\ny.pop()\nreturn x.pop()", "a"),
    ("dict-alias", "", "", "x={{'k':{a}}}\ny=x\ny['k']={b}\nreturn x.get('k')", "b"),
    ("dict-default", "", "", "x={{'k':{a}}}\nreturn x.get('missing',{b})", "b"),
    ("instance-field", BOX, "", "x=Box({a})\ny=x\ny.value={b}\nreturn x.read()", "b"),
    ("instance-separation", BOX, "", "x=Box({a})\ny=Box({b})\ny.write(None)\nreturn x.read()", "a"),
    ("method-mutation", BOX, "", "x=Box({a})\ny=x\ny.write({b})\nreturn x.value", "b"),
    ("parameter-effect", "def put(x,v):\n    x[0]=v\n", "", "x=[{a}]\nput(v={b},x=x)\nreturn x[0]", "b"),
    ("return-alias", "def identity(x):\n    return x\n", "", "x=[{a}]\ny=identity(x)\ny[0]={b}\nreturn x[0]", "b"),
    ("nested-alias", BOX, "", "x=Box([{a}])\ny=x.value\ny[0]={b}\nreturn x.value[0]", "b"),
    ("branch-field", BOX, "flag", "x=Box({a})\nif flag:\n    x.write({b})\nreturn x.read()", "union"),
]


def cases():
    for family, prefix, args, body, rule in FAMILIES:
        for (ta, a), (tb, b) in product(VALUES.items(), repeat=2):
            expected = sorted({ta, tb}) if rule == "union" else [ta if rule == "a" else tb]
            source = prefix + f"\ndef probe({args}):\n" + indent(body.format(a=a, b=b), "    ") + "\n"
            yield {"id": f"{family}-{ta}-{tb}", "family": family, "source": source, "expected": expected}


def check(case):
    source = case["source"]
    report = ObjectAnalysis([Source("example.py", ast.parse(source), source)]).report()
    row = next(r for r in report["functions"] if r["function"] == "example:probe")
    return not report["limited"] and row["return_types"] == case["expected"], row["return_types"]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--strict", action="store_true")
    args = parser.parse_args()
    inventory = list(cases())
    failures = []
    for case in inventory:
        ok, actual = check(case)
        if not ok:
            failures.append({"id": case["id"], "expected": case["expected"], "actual": actual})
    print(json.dumps({"cases": len(inventory), "matched": len(inventory)-len(failures),
                      "families": len(FAMILIES), "failures": failures}, indent=2))
    return int(args.strict and bool(failures))


if __name__ == "__main__":
    raise SystemExit(main())
