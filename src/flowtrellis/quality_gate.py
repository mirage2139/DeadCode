"""Deterministic gate reporting for native findings; no target or Git execution."""
from collections import Counter, defaultdict
from dataclasses import replace

from deadcode_suite.model import Report, ScanError
from deadcode_suite.reporting import apply_baseline, filter_paths, fingerprint
from deadcode_suite.severity import SEVERITIES


def _path_list(paths, name):
    if paths is None:
        return None
    if isinstance(paths, str):
        raise ValueError(f"{name} must be a sequence of exact repository-relative paths")
    try:
        paths = tuple(paths)
    except TypeError as exc:
        raise ValueError(f"{name} must be a sequence of exact repository-relative paths") from exc
    if any(not isinstance(path, str) or "\0" in path or "\\" in path
           or any(part in {"", ".", ".."} for part in path.split("/")) for path in paths):
        raise ValueError(f"{name} must be exact repository-relative forward-slash paths")
    return sorted(set(paths))


def _finding_key(item):
    return (item.path, item.line, item.rule, item.message, item.category, item.severity,
            item.confidence, item.recommendation, item.trace, item.taint_kinds)


def quality_gate(report: Report, *, baseline=None, paths=None, fail_on="medium", analyzed_paths=None):
    """Return `(exit_code, schema-1 Report JSON data with gate metadata)`.

    Reuse native exact-path and legacy baseline matching. Baselines count
    occurrences without line identity; if a count increases, all current
    indistinguishable locations remain possible rather than fabricating one
    exact new line. No resolved findings or safe-to-remove claims are made.
    """
    if fail_on not in (*SEVERITIES, "never"):
        raise ValueError("invalid quality-gate severity threshold")
    requested = _path_list(paths, "paths")
    analyzed = _path_list(analyzed_paths, "analyzed_paths")
    missing = (sorted(set(requested) - set(analyzed))
               if requested is not None and analyzed is not None else [])
    scoped = filter_paths(report, requested) if requested is not None else report
    scoped = replace(scoped, findings=tuple(sorted(scoped.findings, key=_finding_key)))
    unmatched = apply_baseline(scoped, baseline) if baseline is not None else scoped
    deltas = Counter(fingerprint(finding) for finding in unmatched.findings)
    current = Counter(fingerprint(finding) for finding in scoped.findings)

    candidates, indices = [], defaultdict(list)
    for finding in scoped.findings:
        key = fingerprint(finding)
        if deltas[key]:
            indices[key].append(len(candidates))
            candidates.append(finding)

    over = 0
    groups = []
    for key, positions in indices.items():
        first = candidates[positions[0]]
        count = deltas[key]
        threshold_hit = fail_on != "never" and SEVERITIES.index(first.severity) >= SEVERITIES.index(fail_on)
        if threshold_hit:
            over += count
        groups.append({
            "fingerprint": key,
            "finding_indexes": positions,
            "occurrences": current[key],
            "new_occurrences": count if baseline is not None else None,
            "location_identity": (
                "observed" if baseline is None else
                "new-fingerprint" if count == current[key] else "ambiguous-occurrence"
            ),
        })
    errors = set(scoped.errors)
    errors.update(ScanError(path, "requested path was not analyzed") for path in missing)
    visible = replace(scoped, findings=tuple(candidates), errors=tuple(sorted(errors, key=lambda e: (e.path, e.message))))
    if not visible.complete:
        status, exit_code = "incomplete", 2
    elif over:
        status, exit_code = "findings_at_threshold", 1
    else:
        status, exit_code = "clear_at_threshold", 0
    payload = visible.to_dict()
    payload["gate"] = {
        "status": status, "exit_code": exit_code, "fail_on": fail_on,
        "baseline_applied": baseline is not None, "paths": requested, "unreviewed_paths": missing,
        "scoped_findings": len(scoped.findings), "candidate_locations": len(candidates),
        "new_occurrences": len(unmatched.findings) if baseline is not None else None,
        "at_threshold_occurrences": over,
    }
    payload["candidate_groups"] = groups
    return exit_code, payload
