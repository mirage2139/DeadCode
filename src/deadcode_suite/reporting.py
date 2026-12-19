"""Read-only changed-file views, explicit baselines and SARIF 2.1.0 export."""
from collections import Counter
from dataclasses import replace
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
from urllib.parse import quote

from ._version import __version__
from .fileio import read_text


def _git(root, *args):
    env = dict(os.environ, GIT_OPTIONAL_LOCKS="0", GIT_TERMINAL_PROMPT="0")
    # Ignore inherited repository overrides; disable executable fsmonitor and diff drivers.
    for key in ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_EXTERNAL_DIFF"):
        env.pop(key, None)
    try:
        proc = subprocess.run(["git", "-c", "core.fsmonitor=false", "-c", "core.quotepath=false",
                               "-C", str(root), *args], env=env, capture_output=True, timeout=30)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ValueError("Git unavailable or timed out") from exc
    if proc.returncode:
        raise ValueError("Git command failed; check repository and base revision")
    return proc.stdout


def changed_paths(root, base="HEAD"):
    root = Path(root).resolve()
    top = os.fsdecode(_git(root, "rev-parse", "--show-toplevel").rstrip(b"\r\n"))
    if Path(top).resolve() != root:
        raise ValueError("diff mode requires the Git repository root")
    if not base or base.startswith("-") or "\0" in base:
        raise ValueError("invalid Git base revision")
    sha = _git(root, "rev-parse", "--verify", "--end-of-options", base + "^{commit}").strip().decode("ascii")
    if not re.fullmatch(r"[a-f0-9]{40}|[a-f0-9]{64}", sha):
        raise ValueError("invalid Git revision result")
    tracked = _git(root, "diff", "--no-ext-diff", "--no-textconv", "--no-renames", "--name-only", "-z", sha, "--")
    untracked = _git(root, "ls-files", "--others", "--exclude-standard", "-z", "--")
    return {os.fsdecode(p) for p in (tracked + untracked).split(b"\0") if p}


def filter_paths(report, paths):
    paths = set(paths)
    return replace(report, findings=tuple(f for f in report.findings
                    if f.path in paths or any(s.path in paths for s in f.trace)))


def fingerprint(finding):
    # No raw source, no line: occurrence counts survive line shifts.
    # DC601 identifies a cyclic component by its canonical path, phase/severity
    # and member list. A newly located representative cycle is presentation
    # evidence, not a change to that component's legacy baseline identity.
    trace = [] if finding.rule == "DC601" else [(s.path, s.label) for s in finding.trace]
    fields = [finding.rule, finding.path, finding.message, finding.severity, finding.confidence,
              list(finding.taint_kinds), trace]
    return hashlib.sha256(json.dumps(fields, ensure_ascii=True, separators=(",", ":")).encode()).hexdigest()


def baseline_data(report):
    if not report.complete:
        raise ValueError("refusing to baseline incomplete analysis")
    return {"schema": 1, "engine": __version__, "checks": list(report.checks),
            "fingerprints": dict(sorted(Counter(fingerprint(f) for f in report.findings).items()))}


def write_baseline(report, path):
    data = baseline_data(report)
    # Exclusive creation: never silently replace an existing file or symlink.
    with Path(path).open("x", encoding="utf-8") as file:
        json.dump(data, file, indent=2)
        file.write("\n")


def apply_baseline(report, data):
    if (not isinstance(data, dict) or data.get("schema") != 1
            or data.get("engine") != __version__ or data.get("checks") != list(report.checks)):
        raise ValueError("baseline version or selected checks mismatch")
    counts = data.get("fingerprints")
    if not isinstance(counts, dict) or any(not re.fullmatch(r"[a-f0-9]{64}", k)
        or type(v) is not int or v < 1 for k, v in counts.items()):
        raise ValueError("invalid baseline fingerprints")
    remaining = Counter(counts)
    new = []
    for finding in report.findings:
        key = fingerprint(finding)
        if remaining[key]:
            remaining[key] -= 1
        else:
            new.append(finding)
    return replace(report, findings=tuple(new))


def load_baseline(path):
    path = Path(path)
    if not path.exists() and not path.is_symlink():
        raise ValueError("Baseline file does not exist: " + str(path))
    return json.loads(read_text(path).lstrip("\ufeff"))


def _location(path, line):
    return {"physicalLocation": {"artifactLocation": {"uri": quote(path, safe="/")},
                                 "region": {"startLine": max(1, line)}}}


def to_sarif(report):
    levels = {"high": "error", "medium": "warning", "low": "note", "info": "note"}
    rules = {f.rule: {"id": f.rule, "name": f.rule, "shortDescription": {"text": f.rule + " review candidate"}}
             for f in report.findings}
    results = []
    for f in report.findings:
        result = {"ruleId": f.rule, "level": levels[f.severity], "message": {"text": f.message},
                  "locations": [_location(f.path, f.line)],
                  "partialFingerprints": {"deadcode/v1": fingerprint(f)},
                  "properties": {"confidence": f.confidence, "severity": f.severity, "recommendation": f.recommendation}}
        if f.trace:
            result["codeFlows"] = [{"threadFlows": [{"locations": [
                {"location": dict(_location(s.path, s.line), message={"text": s.label})} for s in f.trace]}]}]
        results.append(result)
    return {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
            "runs": [{"tool": {"driver": {"name": "DeadCode", "version": __version__,
                       "informationUri": "https://github.com/mirage2139/DeadCode",
                       "rules": [rules[k] for k in sorted(rules)]}},
                       "invocations": [{"executionSuccessful": report.complete,
                            "toolExecutionNotifications": [{"level": "error", "message": {"text": e.message},
                                "locations": [_location(e.path, 1)]} for e in report.errors]}],
                       "results": results}]}
