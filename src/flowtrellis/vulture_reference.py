"""Opt-in location-level comparison with the installed MIT Vulture tool."""
from __future__ import annotations

import argparse
import ast
from importlib.metadata import PackageNotFoundError, version
import json
from pathlib import Path

from deadcode_suite.engine import Analyzer


PIN = "2.16"
MAX_FILES = 1024
MAX_BYTES = 16 * 1024 * 1024
NATIVE_RULES = {"DC101": "unused_import", "DC106": "unused_variable",
                "DC102": "unreachable", "DC109": "unreachable"}
REFERENCE_TYPES = {"import": "unused_import", "variable": "unused_variable",
                   "unreachable_code": "unreachable"}


def vulture_engine():
    try:
        if version("vulture") != PIN:
            raise ValueError(f"Vulture {PIN} required for reference comparison")
        from vulture import Vulture
    except (ImportError, PackageNotFoundError) as error:
        raise ValueError(f"Install the optional Vulture {PIN} reference first") from error
    return Vulture()


def compare_unused(root: Path | str, *, min_confidence: int = 60) -> dict:
    """Compare corresponding locations without making Vulture part of the audit."""
    if type(min_confidence) is not int or not 0 <= min_confidence <= 100:
        raise ValueError("min_confidence must be an integer from 0 to 100")
    peer = vulture_engine()
    seen = set()
    reference_errors = set()
    bytes_used = 0

    def scan(source):
        nonlocal bytes_used
        bytes_used += len(source.text.encode("utf-8", errors="surrogatepass"))
        if len(seen) >= MAX_FILES or bytes_used > MAX_BYTES:
            raise ValueError("reference input exceeds file or byte limit")
        seen.add(source.path)
        # Both analysers receive native discovery's same static source snapshot.
        # Validate Vulture's stricter type-comment grammar before sending bytes.
        try:
            ast.parse(source.text, filename=source.path, type_comments=True)
            peer.scan(source.text, filename=source.path)
        except (SyntaxError, ValueError, RecursionError):
            reference_errors.add(source.path)

    report = Analyzer(root, checks=("code",)).run(on_source=scan)
    issues = sorted({error.path for error in report.errors} | reference_errors)
    if peer.exit_code:
        raise ValueError("Vulture rejected the reference input")
    native = {(f.path, f.line, NATIVE_RULES[f.rule]) for f in report.findings
              if f.rule in NATIVE_RULES}
    reference = {}
    for item in peer.get_unused_code(min_confidence=min_confidence):
        path = item.filename.as_posix()
        if path not in seen or path in reference_errors or item.typ not in REFERENCE_TYPES:
            continue
        key = (path, item.first_lineno, REFERENCE_TYPES[item.typ])
        reference[key] = max(reference.get(key, 0), item.confidence)
    rows = []
    counts = dict.fromkeys(("both", "native_only", "vulture_only"), 0)
    for path, line, kind in sorted(native | reference.keys()):
        key = (path, line, kind)
        confidence = reference.get(key)
        status = ("both" if key in native and key in reference else
                  "native_only" if key in native else "vulture_only")
        counts[status] += 1
        rows.append({"path": path, "line": line, "kind": kind, "status": status,
                     "vulture_confidence": confidence})
    return {"schema": 1, "reference": "vulture", "reference_version": PIN,
            "scope": "mapped_code_locations_not_symbol_identity", "files": len(seen),
            "complete": not issues, "issue_paths": issues, "min_vulture_confidence": min_confidence,
            "counts": counts, "locations": rows}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("path", nargs="?", type=Path, default=Path("."))
    parser.add_argument("--min-confidence", type=int, default=60)
    args = parser.parse_args(argv)
    try:
        result = compare_unused(args.path, min_confidence=args.min_confidence)
    except (ValueError, OSError, RecursionError) as error:
        parser.exit(2, f"reference unavailable: {error}\n")
    print(json.dumps(result, indent=2))
    return 0 if result["complete"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
