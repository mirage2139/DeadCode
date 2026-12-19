"""Opt-in, offline line evidence and snapshots for caller-owned coverage exports.

No path *inside* any document is opened. Static findings are never suppressed.
"""
from __future__ import annotations

import argparse
from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass
import hashlib
import io
import json
import os
from pathlib import Path
import re
import stat
import sys
import unicodedata

MAX_BYTES = 4 * 1024 * 1024  # per artifact, before decoding
MAX_FILES = 4_096
MAX_REFS = 200_000         # includes duplicate line references before deduplication
MAX_FINDINGS = 25_000
MAX_LINE = 10_000_000
MAX_CHANGED_DETAILS = 10_000
MANIFEST_KIND = "flowtrellis.ghosttrace.source_snapshot"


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


def _read_artifact_bytes(path: Path):
    # lstat rejects symlinks, directories and FIFOs before opening. NOFOLLOW and
    # descriptor rechecking defend a swapped final component where supported.
    try:
        if not stat.S_ISREG(path.lstat().st_mode):
            raise EvidenceError("expected regular, non-symlink artifact")
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        with os.fdopen(os.open(path, flags | getattr(os, "O_BINARY", 0)), "rb") as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode):
                raise EvidenceError("expected regular artifact")
            if info.st_size > MAX_BYTES:
                raise EvidenceError("artifact exceeds byte limit")
            raw = stream.read(MAX_BYTES + 1)
        if len(raw) > MAX_BYTES:
            raise EvidenceError("artifact exceeds byte limit")
    except OSError as exc:
        raise EvidenceError("could not read bounded artifact") from exc
    return raw


def _parse_json(raw: bytes):
    try:
        obj = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_pairs,
                         parse_constant=_invalid_constant)
    except EvidenceError:
        raise
    except (UnicodeError, ValueError, RecursionError, OverflowError) as exc:
        raise EvidenceError("could not read valid bounded UTF-8 JSON") from exc
    if not isinstance(obj, dict):
        raise EvidenceError("expected a JSON object")
    return obj


def _read(path: Path):
    raw = _read_artifact_bytes(path)
    return _parse_json(raw), hashlib.sha256(raw).hexdigest()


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
    return indexed, meta["format"], refs


_LCOV_LINE = re.compile(r"([0-9]{1,8}),([0-9]{1,20})(?:,[A-Za-z0-9+/_=-]{1,128})?")
_LCOV_COUNT = re.compile(r"[0-9]{1,8}")
_LCOV_IGNORED = frozenset(("VER", "FN", "FNDA", "FNL", "FNA", "FNF", "FNH",
                           "BRDA", "BRF", "BRH", "MCDC", "MCF", "MCH"))


def _lcov_coverage(text: str):
    """Read LCOV's line records only; metadata never proves source alignment."""
    indexed = {}
    path = None
    measured = None
    totals = {}
    refs = 0
    for row in io.StringIO(text, newline="\n"):
        line = row.removesuffix("\n").removesuffix("\r")
        if not line:
            continue
        if line.startswith("#") and path is None and not indexed:
            continue
        field, sep, value = line.partition(":")
        if field == "TN" and sep and path is None:
            continue
        if field == "SF" and sep and path is None:
            path = _path(value)
            if path in indexed or not path.endswith(".py") or len(indexed) >= MAX_FILES:
                raise EvidenceError("invalid, duplicate or excessive LCOV source files")
            measured = _Lines(set(), set(), set())
            totals = {}
            continue
        if path is None:
            raise EvidenceError("invalid LCOV record boundary")
        if line == "end_of_record":
            if (("LF" in totals and totals["LF"] != len(measured.executed) + len(measured.missing))
                    or ("LH" in totals and totals["LH"] != len(measured.executed))):
                raise EvidenceError("LCOV line totals contradict measurements")
            indexed[path] = measured
            path = None
        elif field == "DA" and sep:
            match = _LCOV_LINE.fullmatch(value)
            refs += 1
            if match is None or refs > MAX_REFS:
                raise EvidenceError("LCOV line measurement or reference limit invalid")
            number, count = map(int, match.groups()[:2])
            if not _valid_line(number) or number in measured.executed or number in measured.missing:
                raise EvidenceError("invalid or duplicate LCOV measured line number")
            (measured.executed if count else measured.missing).add(number)
        elif field in ("LF", "LH") and sep:
            if field in totals or _LCOV_COUNT.fullmatch(value) is None:
                raise EvidenceError("invalid or duplicate LCOV line total")
            totals[field] = int(value)
        elif not (sep and field in _LCOV_IGNORED):
            raise EvidenceError("invalid or unsupported LCOV field")
    if path is not None or not indexed:
        raise EvidenceError("expected complete LCOV source records")
    return indexed, "lcov", refs


def _load_coverage(path: Path, *, json_only: bool = False):
    raw = _read_artifact_bytes(path)
    prefix = raw.removeprefix(b"\xef\xbb\xbf").lstrip(b" \t\n\r")
    if not json_only and prefix.startswith((b"#", b"TN:", b"SF:")):
        try:
            content = raw.decode("utf-8-sig")
        except UnicodeError as exc:
            raise EvidenceError("expected bounded UTF-8 LCOV") from exc
        parsed = _lcov_coverage(content)
    else:
        parsed = _coverage(_parse_json(raw))
    return *parsed, hashlib.sha256(raw).hexdigest()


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


def _finding_locations(report):
    findings, complete = report.get("findings"), report.get("complete")
    version = report.get("schema_version")
    if (type(version) is not int or version != 1 or type(complete) is not bool
            or not isinstance(findings, list) or len(findings) > MAX_FINDINGS):
        raise EvidenceError("expected a bounded FlowTrellis schema 1 findings report")
    locations = []
    for finding in findings:
        if not isinstance(finding, dict):
            raise EvidenceError("invalid static finding")
        path = _path(finding.get("path"), root=True)
        rule, line = finding.get("rule"), finding.get("line")
        if not isinstance(rule, str) or not re.fullmatch(r"DC[0-9]{3,8}", rule) or not _valid_line(line):
            raise EvidenceError("invalid static finding rule or line")
        locations.append((path, line, rule))
    return locations, complete


def _annotations(locations, indexed, alignment=None):
    rows = []
    for i, (path, line, rule) in enumerate(locations):
        state, reason = _annotation(indexed, path, line)
        if alignment is not None and path in indexed:
            source_state = alignment[path]
            if source_state != "matching_source_bytes":
                state, reason = "unknown", source_state
        rows.append({"finding_index": i, "rule": rule, "path": path, "line": line,
                     "line_evidence": state, "reason": reason})
    return rows


def _snapshot_path(raw):
    path = _path(raw)
    parts = path.split("/")
    if not path.endswith(".py") or len(parts) > 32 or any(p.startswith(".") for p in parts):
        raise EvidenceError("expected a non-hidden repository-relative Python source")
    return path


def capture_snapshot(artifact_json: Path, artifact_kind: str, root: Path, sources: Iterable[str]) -> dict:
    """Bind one trusted artifact digest to a bounded, explicitly selected Python snapshot."""
    from .ghosttrace_snapshot import SnapshotError, digest_selected_sources

    selected = set()
    for source in sources:
        name = _snapshot_path(source)
        if name in selected or len(selected) >= MAX_FILES:
            raise EvidenceError("duplicate or excessive source snapshot paths")
        selected.add(name)
    if not selected:
        raise EvidenceError("at least one explicit --source is required for a snapshot")
    if artifact_kind == "coverage":
        _, _, _, artifact_hash = _load_coverage(Path(artifact_json))
    elif artifact_kind == "findings":
        data, artifact_hash = _read(Path(artifact_json))
        _finding_locations(data)
        del data
    else:
        raise EvidenceError("invalid snapshot artifact role")
    try:
        digests = digest_selected_sources(Path(root), tuple(sorted(selected)))
    except SnapshotError as exc:
        raise EvidenceError(str(exc)) from exc
    result = {"schema_version": 1, "kind": MANIFEST_KIND, "artifact_role": artifact_kind,
              "artifact_sha256": artifact_hash, "source_files": digests}
    # Leave room for stdout's newline; a generated snapshot must be importable.
    if len(json.dumps(result, ensure_ascii=True, indent=2)) >= MAX_BYTES:
        raise EvidenceError("generated source snapshot exceeds artifact byte limit")
    return result


def _load_snapshot(path, role, artifact_hash):
    data, manifest_hash = _read(Path(path))
    version, files = data.get("schema_version"), data.get("source_files")
    if (type(version) is not int or version != 1 or data.get("kind") != MANIFEST_KIND
            or data.get("artifact_role") != role or data.get("artifact_sha256") != artifact_hash):
        raise EvidenceError("source snapshot is incompatible with its input artifact")
    if not isinstance(files, dict) or not 1 <= len(files) <= MAX_FILES:
        raise EvidenceError("expected a bounded source snapshot file map")
    for name, digest in files.items():
        if (_snapshot_path(name) != name or not isinstance(digest, str)
                or re.fullmatch(r"[a-f0-9]{64}", digest) is None):
            raise EvidenceError("invalid source snapshot file entry")
    return files, manifest_hash


def _alignment(indexed, left, right):
    def compare(path):
        if path not in left or path not in right:
            return "source_not_snapshotted"
        if left[path] != right[path]:
            return "source_bytes_differ"
        return "matching_source_bytes"

    return {path: compare(path) for path in indexed}


def summarize(coverage_json: Path, findings_json: Path | None = None, *,
              same_checkout: bool = False, coverage_manifest: Path | None = None,
              findings_manifest: Path | None = None, _json_only: bool = False) -> dict:
    """Summarize artifacts; joins require caller assertion or two bound snapshots."""
    snapshot_join = coverage_manifest is not None and findings_manifest is not None
    if ((coverage_manifest is not None or findings_manifest is not None) and not snapshot_join
            or same_checkout and snapshot_join):
        raise EvidenceError("use both source snapshots or --same-checkout, not both modes")
    if (findings_json is not None) != (same_checkout or snapshot_join):
        raise EvidenceError("joining requires --findings-json and --same-checkout or both source snapshots")
    indexed, fmt, _, coverage_hash = _load_coverage(Path(coverage_json), json_only=_json_only)
    counts = [{"path": p, "observed": len(r.executed - r.excluded),
               "not_observed_in_run": len(r.missing), "excluded": None if fmt == "lcov" else len(r.excluded)}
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
        locations, complete = _finding_locations(findings)
        del findings
        alignment = None
        mode = "caller_asserted_same_checkout"
        if snapshot_join:
            left, left_hash = _load_snapshot(coverage_manifest, "coverage", coverage_hash)
            right, right_hash = _load_snapshot(findings_manifest, "findings", static_hash)
            alignment = _alignment(indexed, left, right)
            mode = "paired_source_snapshots"
            result["source_alignment"] = {
                "trust": "caller_captured_alongside_artifacts",
                "coverage_manifest_sha256": left_hash,
                "findings_manifest_sha256": right_hash,
                "files": [{"path": p, "status": alignment[p]} for p in sorted(alignment)],
            }
        result["annotations"] = _annotations(locations, indexed, alignment)
        result["static_report"] = {"sha256": static_hash, "complete": complete, "alignment": mode}
    return result


def _measure_changes(current, baseline):
    now = current.executed - current.excluded
    before = baseline.executed - baseline.excluded
    gained, lost = (now & baseline.missing), (before & current.missing)
    still_observed = len(now & before)
    still_missing = len(baseline.missing & current.missing)
    all_lines = now | before | current.missing | baseline.missing | current.excluded | baseline.excluded
    totals = {"newly_observed": len(gained), "no_longer_observed": len(lost),
              "observed_in_both": still_observed, "missing_in_both": still_missing,
              "unknown": len(all_lines) - len(gained) - len(lost) - still_observed - still_missing}
    return totals, gained, lost


def compare_runs(coverage_json: Path, baseline_json: Path, *,
                 coverage_manifest: Path, baseline_manifest: Path, _json_only: bool = False) -> dict:
    """Compare explicit line measurements only for files with matching snapshotted bytes."""
    current_index, current_fmt, _, current_hash = _load_coverage(Path(coverage_json), json_only=_json_only)
    baseline_index, baseline_fmt, _, baseline_hash = _load_coverage(Path(baseline_json))
    left, left_hash = _load_snapshot(coverage_manifest, "coverage", current_hash)
    right, right_hash = _load_snapshot(baseline_manifest, "coverage", baseline_hash)
    alignment = _alignment(current_index.keys() & baseline_index.keys(), left, right)
    files, details, total_changes = [], [], 0
    for path in sorted(current_index.keys() | baseline_index.keys()):
        status = alignment.get(path, "file_not_in_both_runs")
        row = {"path": path, "status": status, "counts": None}
        files.append(row)
        if status != "matching_source_bytes":
            continue
        row["counts"], gained, lost = _measure_changes(current_index[path], baseline_index[path])
        total_changes += len(gained) + len(lost)
        room = MAX_CHANGED_DETAILS - len(details)
        if room > 0:
            details.extend({"path": path, "line": line,
                            "change": "newly_observed" if line in gained else "no_longer_observed"}
                           for line in sorted(gained | lost)[:room])
    return {"schema_version": 1, "kind": "flowtrellis.ghosttrace.run_comparison",
            "scope": "provided_coverage_runs_only", "source_revision_verified": False,
            "trust": "caller_captured_alongside_artifacts",
            "current": {"format": current_fmt, "sha256": current_hash, "manifest_sha256": left_hash},
            "baseline": {"format": baseline_fmt, "sha256": baseline_hash, "manifest_sha256": right_hash},
            "files": files, "changed_line_count": total_changes, "changed_lines": details,
            "detail_truncated": len(details) < total_changes}


MAX_WORKLOADS = 8
_STATES = ("observed_in_all", "observed_in_some", "missing_in_all", "unknown")


def _workload_alignment(records, path):
    if any(path not in index for index, _ in records):
        return "file_not_in_all_runs"
    hashes = [manifest.get(path) for _, manifest in records]
    if None in hashes:
        return "source_not_snapshotted"
    if len(set(hashes)) != 1:
        return "source_bytes_differ"
    return "matching_source_bytes"


def _classify(line, records):
    observed = []
    for i, record in enumerate(records, 1):
        if line in record.excluded:
            return "unknown", ()
        if line in record.executed:
            observed.append(i)
        elif line not in record.missing:
            return "unknown", ()
    if len(observed) == len(records):
        return "observed_in_all", ()
    if not observed:
        return "missing_in_all", ()
    return "observed_in_some", observed


def workload_matrix(workloads):
    """Compare 2–8 local (coverage_json, bound_snapshot_json) pairs without target code."""
    pairs = []
    for pair in workloads:
        if len(pairs) == MAX_WORKLOADS:
            raise EvidenceError("too many workload inputs")
        if not isinstance(pair, (list, tuple)) or len(pair) != 2:
            raise EvidenceError("expected coverage and snapshot paths for each workload")
        pairs.append(pair)
    if len(pairs) < 2:
        raise EvidenceError("at least two workload inputs are required")
    records, runs, seen = [], [], set()
    file_count = ref_count = 0
    for i, (coverage, snapshot) in enumerate(pairs, 1):
        index, fmt, refs, digest = _load_coverage(Path(coverage))
        if digest in seen:
            raise EvidenceError("duplicate coverage artifact")
        seen.add(digest)
        file_count += len(index)
        ref_count += refs
        if file_count > MAX_FILES or ref_count > MAX_REFS:
            raise EvidenceError("workload matrix exceeds aggregate file or line limit")
        manifest, manifest_hash = _load_snapshot(snapshot, "coverage", digest)
        records.append((index, {p: manifest[p] for p in index if p in manifest}))
        runs.append({"run": i, "format": fmt, "sha256": digest, "manifest_sha256": manifest_hash})
    paths = sorted(set().union(*(index.keys() for index, _ in records)))
    files, details, detail_count = [], [], 0
    for path in paths:
        status = _workload_alignment(records, path)
        row = {"path": path, "status": status, "counts": None}
        files.append(row)
        if status != "matching_source_bytes":
            continue
        linesets = [index[path] for index, _ in records]
        lines = set().union(*(s for r in linesets for s in (r.executed, r.missing, r.excluded)))
        counts = Counter(dict.fromkeys(_STATES, 0))
        for line in sorted(lines):
            state, observed = _classify(line, linesets)
            counts[state] += 1
            if state not in ("observed_in_some", "missing_in_all"):
                continue
            detail_count += 1
            if len(details) < MAX_CHANGED_DETAILS:
                details.append({"path": path, "line": line, "state": state, "observed_in": list(observed)})
        row["counts"] = dict(counts)
    return {"schema_version": 1, "kind": "flowtrellis.ghosttrace.workload_matrix",
            "scope": "provided_coverage_runs_only", "source_revision_verified": False,
            "trust": "caller_captured_alongside_artifacts", "workloads": runs,
            "files": files, "detail_count": detail_count, "line_details": details,
            "detail_truncated": len(details) < detail_count}


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="flowtrellis ghosttrace",
                                     description="Summarize caller-owned line evidence, offline. Does not run the project.")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--coverage", type=Path, help="local coverage.py JSON or first-party LCOV")
    mode.add_argument("--coverage-json", type=Path, help="local coverage.py JSON only (format 2 or 3)")
    mode.add_argument("--snapshot-coverage", type=Path, metavar="FILE", help="capture source bytes for a coverage artifact")
    mode.add_argument("--snapshot-findings", type=Path, metavar="FILE", help="capture source bytes for a static artifact")
    mode.add_argument("--workload", action="append", nargs=2, type=Path, metavar=("COVERAGE", "MANIFEST"),
                      help="compare two to eight explicitly selected coverage runs (repeat for each pair)")
    parser.add_argument("--findings-json", type=Path, help="optional FlowTrellis schema 1 static JSON report")
    parser.add_argument("--same-checkout", action="store_true", help="confirm both inputs describe the same tree and relative root")
    parser.add_argument("--coverage-manifest", type=Path, metavar="FILE", help="bound source snapshot for the coverage artifact")
    parser.add_argument("--findings-manifest", type=Path, metavar="FILE", help="bound source snapshot for the static artifact")
    parser.add_argument("--baseline-coverage", type=Path, metavar="FILE", help="compare another local coverage export")
    parser.add_argument("--baseline-manifest", type=Path, metavar="FILE", help="bound source snapshot for the baseline export")
    parser.add_argument("--source-root", type=Path, metavar="ROOT", help="explicit local source root for snapshot mode")
    parser.add_argument("--source", action="append", metavar="RELATIVE.py", help="explicit source for snapshot mode (repeatable)")
    args = parser.parse_args(argv)
    try:
        result = _from_args(args)
    except EvidenceError as exc:
        print(f"ghosttrace: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(result, ensure_ascii=True, indent=2))
    return 0


def _from_args(args):
    if args.workload is not None:
        if any((args.findings_json, args.same_checkout, args.coverage_manifest, args.findings_manifest,
                args.baseline_coverage, args.baseline_manifest, args.source_root, args.source)):
            raise EvidenceError("workload matrix does not accept snapshot, baseline or join options")
        return workload_matrix(args.workload)
    if args.coverage is not None or args.coverage_json is not None:
        if args.source_root is not None or args.source is not None:
            raise EvidenceError("source paths are only used in snapshot mode")
        if args.baseline_coverage is not None or args.baseline_manifest is not None:
            return _compare_from_args(args)
        return summarize(args.coverage or args.coverage_json, args.findings_json, same_checkout=args.same_checkout,
                         coverage_manifest=args.coverage_manifest, findings_manifest=args.findings_manifest,
                         _json_only=args.coverage_json is not None)
    if (args.findings_json or args.same_checkout or args.coverage_manifest or args.findings_manifest
            or args.baseline_coverage or args.baseline_manifest):
        raise EvidenceError("report join options cannot be used in snapshot mode")
    if args.source_root is None or args.source is None:
        raise EvidenceError("snapshot mode requires --source-root and explicit --source paths")
    if args.snapshot_coverage is not None:
        return capture_snapshot(args.snapshot_coverage, "coverage", args.source_root, args.source)
    return capture_snapshot(args.snapshot_findings, "findings", args.source_root, args.source)


def _compare_from_args(args):
    if args.findings_json or args.findings_manifest or args.same_checkout:
        raise EvidenceError("run comparison does not accept a static report or --same-checkout")
    if args.baseline_coverage is None or args.coverage_manifest is None or args.baseline_manifest is None:
        raise EvidenceError("run comparison requires baseline coverage and both coverage snapshots")
    return compare_runs(args.coverage or args.coverage_json, args.baseline_coverage,
                        coverage_manifest=args.coverage_manifest, baseline_manifest=args.baseline_manifest,
                        _json_only=args.coverage_json is not None)


if __name__ == "__main__":
    raise SystemExit(main())
