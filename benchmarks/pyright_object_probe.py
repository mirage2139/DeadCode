"""Cross-check a standalone module's object return shapes with installed Pyright."""
import argparse
import ast
import io
import json
import os
from collections import Counter
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import tokenize

from deadcode_suite.discovery import Source
from deadcode_suite.object_analysis import ObjectAnalysis
from pyright_semantic_parity import normalize_type


PIN = "1.1.414"
MAX_SOURCE_BYTES = 64 * 1024
MAX_OUTPUT_BYTES = 2 * 1024 * 1024
MAX_FUNCTIONS = 32
MAX_ARGS = 16
TIMEOUT = 30
MODULE = "ft_pyright_object_sample"
_REVEAL = re.compile(r'^Type of ".*" is "(.*)"$')


def read_bounded(path, maximum):
    if not stat.S_ISREG(path.stat().st_mode):
        raise ValueError(f"{path.name}: expected a regular file")
    with path.open("rb") as stream:
        raw = stream.read(maximum + 1)
    if len(raw) > maximum:
        raise ValueError(f"{path.name}: exceeds the {maximum}-byte limit")
    return raw


def instrument(text):
    """Append static reveals and index exact lines in the temporary copy."""
    tree = ast.parse(text, filename=MODULE + ".py")
    native = ObjectAnalysis([Source(MODULE + ".py", tree, text)]).report()
    rows_by_key = {row["function"]: row for row in native["functions"]}
    direct = [node for node in tree.body if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))]
    counts = Counter(node.name for node in direct)
    names = {node.id for node in ast.walk(tree) if isinstance(node, ast.Name)}
    names.update(node.name for node in direct)

    def fresh(prefix):
        name = prefix
        while name in names:
            name += "_"
        names.add(name)
        return name

    reveal = fresh("_flowtrellis_pyright_reveal")
    lines = text.split("\n")
    lines.extend(["", f"from typing import reveal_type as {reveal}", ""])
    probes = {}
    skipped = 0
    for node in direct:
        row = rows_by_key.get(f"{MODULE}:{node.name}")
        args = node.args
        positional = (*args.posonlyargs, *args.args)
        size = len(positional) + len(args.kwonlyargs)
        if (row is None or row["line"] != node.lineno or counts[node.name] != 1
                or node.decorator_list or args.vararg or args.kwarg
                or size > MAX_ARGS or len(probes) >= MAX_FUNCTIONS):
            skipped += 1
            continue
        variables = [f"_arg{i}" for i in range(size)]
        supplied = variables[:len(positional)] + [f"{param.arg}={value}"
                    for param, value in zip(args.kwonlyargs, variables[len(positional):])]
        observer = fresh("_flowtrellis_pyright_observe")
        lines.append(f"def {observer}({', '.join(variables)}):")
        probes[len(lines)] = {"function": node.name, "line": node.lineno,
                              "native_types": row["return_types"],
                              "native_limits": row["limit_reasons"]}
        lines.extend([f"    {reveal}({node.name}({', '.join(supplied)}))", ""])
    return "\n".join(lines), probes, skipped, native["limit_reasons"]


def observations(raw, path, probes):
    if not isinstance(raw, dict) or raw.get("version") != PIN:
        raise ValueError(f"expected output from Pyright {PIN}")
    diagnostics = raw.get("generalDiagnostics")
    if not isinstance(diagnostics, list):
        raise ValueError("Pyright result is missing generalDiagnostics")
    found = {}
    for item in diagnostics:
        if not isinstance(item, dict) or item.get("severity") != "information":
            continue
        match = _REVEAL.fullmatch(item["message"]) if isinstance(item.get("message"), str) else None
        if not match or not isinstance(item.get("file"), str):
            continue
        if Path(item["file"]).resolve() != path:
            continue
        span = item.get("range")
        start = span.get("start") if isinstance(span, dict) else None
        line = start.get("line") if isinstance(start, dict) else None
        if type(line) is int and line in probes:
            found.setdefault(line, []).append(match.group(1))
    result = []
    for line, row in probes.items():
        labels = found.get(line, [])
        if len(labels) != 1:
            types, status = None, "ambiguous" if labels else "missing"
        else:
            types, status = normalize_type(labels[0])
        native = row["native_types"]
        if types is None and native is None:
            relation = "neither"
        elif types is None:
            relation = "native-only"
        elif native is None:
            relation = "pyright-only"
        elif native == types:
            relation = "agree"
        else:
            relation = "differ"
        result.append({**row, "pyright_types": types, "pyright_status": status, "relation": relation})
    return result


def compare(module, package, node):
    """Use a trusted outside installation; do not invoke package installers."""
    module, package, node = module.resolve(), package.resolve(), node.resolve()
    entry = (package / "index.js").resolve()
    if (package.is_relative_to(module.parent) or node.is_relative_to(module.parent)
            or not entry.is_relative_to(package) or not entry.is_file() or not node.is_file()):
        raise ValueError("select trusted Pyright and Node installations outside the source directory")
    metadata = json.loads(read_bounded(package / "package.json", 32 * 1024))
    if not isinstance(metadata, dict) or (metadata.get("name"), metadata.get("version")) != ("pyright", PIN):
        raise ValueError(f"select the installed npm package pyright@{PIN}")
    raw_source = read_bounded(module, MAX_SOURCE_BYTES)
    encoding, _ = tokenize.detect_encoding(io.BytesIO(raw_source).readline)
    text = raw_source.decode(encoding).replace("\r\n", "\n").replace("\r", "\n")
    source, probes, skipped, limits = instrument(text)
    with tempfile.TemporaryDirectory(prefix="ft-pyright-") as directory:
        root = Path(directory).resolve()
        target = root / (MODULE + ".py")
        target.write_text(source, encoding="utf-8")
        config = root / "pyrightconfig.json"
        config.write_text(json.dumps({"include": [target.name], "useLibraryCodeForTypes": False,
                                      "reportMissingImports": "none"}), encoding="utf-8")
        env = {key: value for key, value in os.environ.items()
               if key not in {"NODE_OPTIONS", "NODE_PATH", "PYTHONPATH", "PYTHONHOME"}}
        output = root / "output.json"
        with output.open("wb") as stream:
            proc = subprocess.run([str(node), str(entry), "--project", str(config), "--outputjson",
                                   "--pythonpath", sys.executable],
                                  cwd=root, env=env, stdout=stream, stderr=subprocess.DEVNULL,
                                  timeout=TIMEOUT, check=False)
        if proc.returncode not in (0, 1):
            raise ValueError(f"Pyright failed with exit {proc.returncode}")
        raw = json.loads(read_bounded(output, MAX_OUTPUT_BYTES))
        rows = observations(raw, target, probes)
    return {"tool": "Pyright", "version": PIN, "source": module.name, "isolated_module": True,
            "functions_skipped": skipped, "native_limits": limits, "rows": rows}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("module", type=Path, help="standalone Python source module to compare")
    parser.add_argument("--pyright-package", required=True, type=Path,
                        help=f"trusted already-installed npm pyright@{PIN} package directory")
    parser.add_argument("--node", type=Path, default=shutil.which("node"),
                        help="trusted Node executable (default: installed node from PATH)")
    args = parser.parse_args(argv)
    if not args.node:
        parser.error("installed Node executable required")
    try:
        result = compare(args.module, args.pyright_package, args.node)
    except (OSError, ValueError, UnicodeError, SyntaxError, subprocess.TimeoutExpired) as error:
        parser.exit(2, f"{error}\n")
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
