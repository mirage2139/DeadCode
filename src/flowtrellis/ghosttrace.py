"""Opt-in, offline line evidence from two explicit, caller-owned JSON exports.

No path *inside* either document is opened. Static findings are never suppressed.
"""
from __future__ import annotations

import argparse
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
import unicodedata

MAX_BYTES = 4 * 1024 * 1024  # per artifact, before decoding
MAX_FILES = 4_096
MAX_REFS = 200_000         # includes duplicates in all imported line arrays
MAX_FINDINGS = 25_000
MAX_LINE = 10_000_000


class EvidenceError(ValueError):
    """Validation failed. Messages do not contain untrusted document content."""


def _unique_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise EvidenceError("duplicate JSON object key")
        result[key] = value
    return result


def _invalid_constant(_):
    raise EvidenceError("non-finite JSON constant")


def _read(path: Path):
    # lstat rejects symlinks, directories and FIFOs before opening. NOFOLLOW and
    # descriptor rechecking defend a swapped final component where supported.
    try:
        if not stat.S_ISREG(path.lstat().st_mode):
            raise EvidenceError("expected regular, non-symlink JSON artifact")
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        with os.fdopen(os.open(path, flags | getattr(os, "O_BINARY", 0)), "rb") as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode):
                raise EvidenceError("expected regular JSON artifact")
            if info.st_size > MAX_BYTES:
                raise EvidenceError("JSON artifact exceeds byte limit")
            raw = stream.read(MAX_BYTES + 1)
        if len(raw) > MAX_BYTES:
            raise EvidenceError("JSON artifact exceeds byte limit")
        obj = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_pairs,
                         parse_constant=_invalid_constant)
    except EvidenceError:
        raise
    except (OSError, UnicodeError, ValueError, RecursionError, OverflowError) as exc:
        raise EvidenceError("could not read valid bounded UTF-8 JSON") from exc
    if not isinstance(obj, dict):
        raise EvidenceError("expected a JSON object")
    return obj, hashlib.sha256(raw).hexdigest()


def _path(raw, *, root=False):
    if (not isinstance(raw, str) or not 1 <= len(raw) <= 1024 or ":" in raw
            or any(unicodedata.category(c).startswith("C") for c in raw)):
        raise EvidenceError("expected a portable repository-relative path")
    path = raw.replace("\\", "/")
    if root and path == ".":
        return path
    if any(part in {"", ".", ".."} for part in path.split("/")):
        raise EvidenceError("expected a canonical repository-relative path")
    return path


def _valid_line(value):
    return type(value) is int and 1 <= value <= MAX_LINE


@dataclass(frozen=True)
class _Lines:
    executed: set[int]
    missing: set[int]
    excluded: set[int]


def _coverage(data):
    meta, files = data.get("meta"), data.get("files")
    if not isinstance(meta, dict) or type(meta.get("format")) is not int or meta["format"] not in (2, 3):
        raise EvidenceError("expected coverage.py JSON format 2 or 3")
    if not isinstance(files, dict) or len(files) > MAX_FILES:
        raise EvidenceError("expected a bounded coverage files map")
    indexed = {}
    refs = 0
    for raw, entry in files.items():
        path = _path(raw)
        if path in indexed:
            raise EvidenceError("ambiguous normalized coverage path")
        if not path.endswith(".py") or not isinstance(entry, dict):
            raise EvidenceError("expected a Python coverage file entry")
        sets = []
        for field in ("executed_lines", "missing_lines", "excluded_lines"):
            lines = entry.get(field)
            if not isinstance(lines, list):
                raise EvidenceError("missing or invalid coverage line array")
            refs += len(lines)
            if refs > MAX_REFS or not all(_valid_line(n) for n in lines):
                raise EvidenceError("coverage line number or reference limit invalid")
            sets.append(set(lines))
        record = _Lines(*sets)
        if record.missing & (record.executed | record.excluded):
            raise EvidenceError("coverage line states contradict one another")
        indexed[path] = record
    return indexed, meta["format"]


def _annotation(indexed, path, line):
    record = indexed.get(path)
    if record is None:
        return "unknown", "file_not_reported"
    # An excluded statement can still occur in coverage.py's executed_lines.
    if line in record.excluded:
        return "unknown", "excluded_from_measurement"
    if line in record.executed:
        return "observed", "executed_line"
    if line in record.missing:
        return "not_observed_in_run", "reported_missing_line"
    return "unknown", "line_not_reported"


def _annotations(report, indexed):
    findings, complete = report.get("findings"), report.get("complete")
    version = report.get("schema_version")
    if (type(version) is not int or version != 1 or type(complete) is not bool
            or not isinstance(findings, list) or len(findings) > MAX_FINDINGS):
        raise EvidenceError("expected a bounded FlowTrellis schema 1 findings report")
    rows = []
    for i, finding in enumerate(findings):
        if not isinstance(finding, dict):
            raise EvidenceError("invalid static finding")
        path = _path(finding.get("path"), root=True)
        rule, line = finding.get("rule"), finding.get("line")
        if not isinstance(rule, str) or not re.fullmatch(r"DC[0-9]{3,8}", rule) or not _valid_line(line):
            raise EvidenceError("invalid static finding rule or line")
        state, reason = _annotation(indexed, path, line)
        rows.append({"finding_index": i, "rule": rule, "path": path, "line": line,
                     "line_evidence": state, "reason": reason})
    return rows, complete


def summarize(coverage_json: Path, findings_json: Path | None = None, *,
              same_checkout: bool = False) -> dict:
    """Summarize artifacts only; joining requires the caller to confirm their source tree."""
    if (findings_json is not None) != same_checkout:
        raise EvidenceError("joining reports requires --findings-json and --same-checkout together")
    data, coverage_hash = _read(Path(coverage_json))
    indexed, fmt = _coverage(data)
    del data
    counts = [{"path": p, "observed": len(r.executed - r.excluded),
               "not_observed_in_run": len(r.missing), "excluded": len(r.excluded)}
              for p, r in sorted(indexed.items())]
    result = {
        "schema_version": 1, "kind": "flowtrellis.ghosttrace.line_evidence",
        "scope": "provided_coverage_run_only",
        "coverage": {"format": fmt, "sha256": coverage_hash, "files": counts},
        "source_revision_verified": False, "static_report": None,
        "annotations": [],
    }
    if findings_json is not None:
        findings, static_hash = _read(Path(findings_json))
        result["annotations"], complete = _annotations(findings, indexed)
        result["static_report"] = {"sha256": static_hash, "complete": complete,
                                   "alignment": "caller_asserted_same_checkout"}
    return result


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="flowtrellis ghosttrace",
                                     description="Summarize caller-owned line evidence, offline. Does not run the project.")
    parser.add_argument("--coverage-json", required=True, type=Path, help="local coverage.py JSON (format 2 or 3)")
    parser.add_argument("--findings-json", type=Path, help="optional FlowTrellis schema 1 static JSON report")
    parser.add_argument("--same-checkout", action="store_true", help="confirm both inputs describe the same tree and relative root")
    args = parser.parse_args(argv)
    try:
        result = summarize(args.coverage_json, args.findings_json, same_checkout=args.same_checkout)
    except EvidenceError as exc:
        print(f"ghosttrace: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(result, ensure_ascii=True, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
