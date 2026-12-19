"""Optional actual Pyright comparison on the frozen native semantic matrix.

Only static type-checker output is read. Unknown or unsupported output is
kept distinct from a concrete inferred type; no target code is executed.
"""
import argparse
import ast
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path
from importlib.metadata import version
from run_semantic_matrix import load_cases, check

NAMES = {"int", "bool", "float", "complex", "str", "bytes", "tuple", "list",
         "dict", "set", "generator", "coroutine", "async_generator"}


def normalize_type(text):
    # Split unions only outside brackets and quoted literals.
    pieces, start, depth, quote, escaped = [], 0, 0, None, False
    for i, char in enumerate(text):
        if quote:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == quote:
                quote = None
        elif char in "'\"":
            quote = char
        elif char == "[":
            depth += 1
        elif char == "]":
            depth -= 1
        elif char == "|" and depth == 0:
            pieces.append(text[start:i].strip())
            start = i+1
    pieces.append(text[start:].strip())
    types = set()
    for part in pieces:
        if part in {"Unknown", "Any"}:
            return None, "unknown"
        if part == "None":
            types.add("NoneType")
        elif part in NAMES:
            types.add(part)
        elif part.startswith("Literal[") and part.endswith("]"):
            try:
                # Literal[None, 'x', 1] -> parse a tuple, never evaluate code.
                values = ast.literal_eval("(" + part[8:-1] + ",)")
                types.update(type(v).__name__ for v in values)
            except (ValueError, SyntaxError):
                return None, "unsupported"
        elif part.startswith(("Coroutine[", "CoroutineType[")):
            types.add("coroutine")
        elif part.startswith("AsyncGenerator["):
            types.add("async_generator")
        elif part.startswith("Generator["):
            types.add("generator")
        elif part.split("[",1)[0] in NAMES:
            types.add(part.split("[",1)[0])
        else:
            return None, "unsupported"
    return sorted(types), "known"


def run():
    cases = load_cases()
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        for case in cases:
            source = case["source"]
            probe = next(n for n in ast.parse(source).body
                         if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n.name == "probe")
            arg = "flag" if probe.args.args else ""
            if "awaited" in case:
                source += f"\nasync def observe(flag):\n    reveal_type(await probe({arg}))\n"
            else:
                source += f"\ndef observe(flag):\n    reveal_type(probe({arg}))\n"
            (root / (case["id"]+".py")).write_text(source, encoding="utf-8")
        (root / "pyrightconfig.json").write_text(json.dumps({"include":["*.py"]}), encoding="utf-8")
        proc = subprocess.run([sys.executable,"-m","pyright","--outputjson","--project",str(root)],
                              capture_output=True,text=True,encoding="utf-8",timeout=120,cwd=root)
        if proc.returncode not in (0,1):
            raise RuntimeError(f"Pyright failed with exit {proc.returncode}")
        raw = json.loads(proc.stdout)
        observed = {}
        for diag in raw["generalDiagnostics"]:
            if diag["severity"]=="information":
                match = re.match(r'Type of ".*" is "(.*)"$',diag["message"])
                if match:
                    observed[Path(diag["file"]).stem] = match.group(1)
        rows = []
        for case in cases:
            expected = case.get("awaited",case["expected"])
            expected_native_ok, _ = check(case)
            raw_type = observed.get(case["id"])
            actual, status = normalize_type(raw_type) if raw_type is not None else (None,"missing")
            rows.append({"id":case["id"],"expected":expected,"reference_raw":raw_type,
                         "reference_types":actual,"reference_status":status,
                         "reference_match":status in {"known","unknown"} and expected==actual,
                         "native_match":expected_native_ok})
        return {"reference":"Pyright","version":version("pyright"),"cases":len(cases),
                "reference_matched":sum(r["reference_match"] for r in rows),
                "native_matched":sum(r["native_match"] for r in rows),
                "reference_missing":sum(r["reference_status"]=="missing" for r in rows),
                "reference_unsupported":sum(r["reference_status"]=="unsupported" for r in rows),
                "reference_diagnostics":raw["summary"],"rows":rows}


if __name__ == "__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output",type=Path)
    parser.add_argument("--strict",action="store_true",help="Verify pinned reference behavior and native labels")
    args=parser.parse_args()
    result=run()
    if args.output:
        args.output.write_text(json.dumps(result,indent=2)+"\n",encoding="utf-8")
    print(json.dumps({k:v for k,v in result.items() if k!="rows"},indent=2))

    if args.strict:
        baseline=json.loads(Path(__file__).with_name("pyright_reference_matrix.json").read_text(encoding="utf-8"))
        actual={r["id"]:{"types":r["reference_types"],"status":r["reference_status"]} for r in result["rows"]}
        if result["version"] != baseline["version"] or actual != baseline["cases"]:
            raise SystemExit("Pinned Pyright reference behavior changed")
        if result["native_matched"] != result["cases"]:
            raise SystemExit("Native regression")
