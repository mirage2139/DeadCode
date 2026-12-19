"""Interleave two trusted worktrees against the same immutable Python input."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import statistics
import subprocess
import sys
import tempfile


WORKER = Path(__file__).with_name("real_sample_profile.py").resolve()


def source_manifest(target):
    """Fingerprint a bounded plain input tree; do not publish paths or bytes."""
    manifest = hashlib.sha256()
    count = 0
    size = 0
    def traversal_error(error):
        raise error
    for directory, dirs, files in os.walk(target, followlinks=False, onerror=traversal_error):
        root = Path(directory)
        dirs[:] = sorted(d for d in dirs if d != ".git" and not (root / d).is_symlink())
        for name in sorted(files):
            path = root / name
            if path.suffix != ".py" and name != "pyproject.toml":
                continue
            if path.is_symlink() or not path.is_file():
                raise ValueError("expected a regular, non-symlink input file")
            with path.open("rb") as stream:
                raw = stream.read(2 * 1024 * 1024 + 1)
            count += 1
            size += len(raw)
            if count > 4096 or len(raw) > 2 * 1024 * 1024 or size > 64 * 1024 * 1024:
                raise ValueError("target benchmark input exceeds limits")
            path_id = path.relative_to(target).as_posix().encode()
            manifest.update(len(path_id).to_bytes(4, "big") + path_id)
            manifest.update(hashlib.sha256(raw).digest())
    if not count:
        raise ValueError("expected bounded Python inputs")
    return {"files": count, "sha256": manifest.hexdigest()}


class PinError(ValueError):
    """Fixed provenance diagnostics; never include target paths or source."""


def clean_revision(path):
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    # Preserve the checkout's effective line-ending policy, without inheriting
    # global filters, fsmonitor commands or aliases in the verification process.
    eol = subprocess.run(["git", "-C", str(path), "config", "--get", "core.autocrlf"],
                         env=env, capture_output=True, timeout=15).stdout.strip().lower()
    options = ["-c", "core.autocrlf=" + eol.decode("ascii")] if eol in (b"true", b"false", b"input") else []
    env.update(GIT_OPTIONAL_LOCKS="0", GIT_TERMINAL_PROMPT="0", GIT_CONFIG_NOSYSTEM="1",
               GIT_CONFIG_GLOBAL=os.devnull)

    def git(*args):
        return subprocess.run(
            ["git", *options, "-c", "core.fsmonitor=false", "-C", str(path), *args],
            env=env, capture_output=True, timeout=15, check=True,
        ).stdout

    try:
        top = Path(os.fsdecode(git("rev-parse", "--show-toplevel").rstrip(b"\r\n"))).resolve()
        if path != top:
            raise PinError("revision pin requires the Git checkout root")
        head = git("rev-parse", "--verify", "HEAD^{commit}").strip().decode("ascii")
        if not re.fullmatch(r"[a-f0-9]{40}|[a-f0-9]{64}", head):
            raise PinError("invalid checkout revision")
        if git("status", "--porcelain=v1", "--untracked-files=normal", "--ignore-submodules=none"):
            raise PinError("pinned checkout must be clean")
        flags = git("ls-files", "-v", "-z").split(b"\0")
        if any(record[:1] == b"S" or record[:1].islower() for record in flags):
            raise PinError("pinned checkout has skip-worktree or assume-unchanged entries")
        return head
    except (OSError, UnicodeError, subprocess.SubprocessError) as exc:
        raise PinError("could not verify pinned checkout") from exc


def check_pins(source, paths, *, expected_input=None, revisions=None):
    if expected_input is not None and source["sha256"] != expected_input:
        raise PinError("source fixture does not match the requested SHA-256")
    if revisions is not None:
        for kind, path in paths.items():
            if clean_revision(path) != revisions[kind]:
                raise PinError(f"{kind} checkout does not match the requested Git revision")
    return {"input_sha256": expected_input, "revisions": revisions}


def sample(worker_dir, checkout, target, tool):
    env = {**os.environ, "PYTHONPATH": str(checkout / "src"), "PYTHONDONTWRITEBYTECODE": "1"}
    p = subprocess.run([sys.executable, str(WORKER), str(target), "--worker", tool, "--compare-functions"],
                       cwd=worker_dir, env=env, capture_output=True, text=True,
                       encoding="utf-8", timeout=125, check=True)
    return json.loads(p.stdout)


def _observation_delta(rows):
    observed = {}
    for kind, samples in rows.items():
        maps = [sample.get("_observations") for sample in samples]
        if (any(not isinstance(value, dict) for value in maps) or
                any(value != maps[0] for value in maps[1:]) or
                any(len(value) != sample["functions"] or
                    sum(types is not None for types in value.values()) != sample["known_return_types"]
                    for value, sample in zip(maps, samples))):
            return {"status": "incomplete_or_unstable", "lost": None, "changed": None, "gained": None}
        observed[kind] = maps[0]
    baseline, candidate = observed["baseline"], observed["candidate"]
    if baseline.keys() != candidate.keys():
        return {"status": "different_function_scope", "lost": None, "changed": None, "gained": None}
    return {
        "status": "compared",
        "lost": sum(baseline[key] is not None and candidate[key] is None for key in baseline),
        "changed": sum(baseline[key] is not None and candidate[key] is not None
                       and baseline[key] != candidate[key] for key in baseline),
        "gained": sum(baseline[key] is None and candidate[key] is not None for key in baseline),
    }


def summarize(rows, max_ratio):
    medians = {kind: {k: statistics.median(r[k] for r in results)
                      for k in ("wall_seconds", "peak_rss_kib")}
               for kind, results in rows.items()}
    ratios = {k: medians["candidate"][k] / medians["baseline"][k]
              for k in ("wall_seconds", "peak_rss_kib")}
    incomplete = any(r["exit"] != 0 or r["limited"] or r["errors"]
                     for results in rows.values() for r in results)
    same_count = len({r["functions"] for results in rows.values() for r in results}) == 1
    candidate_types = min(r["known_return_types"] for r in rows["candidate"])
    baseline_types = max(r["known_return_types"] for r in rows["baseline"])
    delta = _observation_delta(rows)
    gate = ("incomplete" if incomplete or not same_count or delta["status"] != "compared" else
            "regressed" if delta["lost"] or max(ratios.values()) > max_ratio else
            "needs-review" if delta["changed"] else "pass")
    return {"medians": medians, "ratios": {k: round(v, 3) for k, v in ratios.items()},
            "same_function_count": same_count,
            "observations": delta, "gate": gate, "known_return_types": {
                "baseline": baseline_types, "candidate": candidate_types}}


def _public_samples(rows):
    return {kind: [{key: value for key, value in sample.items() if key != "_observations"}
                   for sample in samples] for kind, samples in rows.items()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("baseline", type=Path, help="trusted baseline FlowTrellis worktree")
    parser.add_argument("candidate", type=Path, help="trusted candidate FlowTrellis worktree")
    parser.add_argument("target", type=Path, help="unchanging source fixture; it is not executed")
    parser.add_argument("--tool", choices=("objects", "semantic"), default="objects")
    parser.add_argument("--repeats", type=int, choices=(3, 5, 7), default=3)
    parser.add_argument("--max-ratio", type=float, default=1.25)
    parser.add_argument("--require-complete", action="store_true")
    parser.add_argument("--pin-input-sha256", metavar="SHA256", help="require the expected source manifest")
    parser.add_argument("--pin-baseline", metavar="COMMIT", help="require this exact clean baseline commit")
    parser.add_argument("--pin-candidate", metavar="COMMIT", help="require this exact clean candidate commit")
    args = parser.parse_args()
    if sys.platform not in ("linux", "darwin", "win32") or not 1 <= args.max_ratio < 10:
        parser.error("Linux/macOS/Windows and a ratio in [1, 10) are required")
    if args.pin_input_sha256 is not None and not re.fullmatch(r"[a-f0-9]{64}", args.pin_input_sha256):
        parser.error("--pin-input-sha256 takes a complete lowercase SHA-256")
    revisions = None
    if args.pin_baseline is not None or args.pin_candidate is not None:
        if not all(value and re.fullmatch(r"[a-f0-9]{40}|[a-f0-9]{64}", value)
                   for value in (args.pin_baseline, args.pin_candidate)):
            parser.error("--pin-baseline and --pin-candidate require both complete lowercase commit hashes")
        revisions = {"baseline": args.pin_baseline, "candidate": args.pin_candidate}
    base, candidate, target = args.baseline.resolve(), args.candidate.resolve(), args.target.resolve()
    paths = {"baseline": base, "candidate": candidate}
    try:
        if base == candidate or not target.is_dir() or any(
                not (p / "src/deadcode_suite/__main__.py").is_file() for p in (base, candidate)):
            raise ValueError("two distinct trusted FlowTrellis worktrees and one target directory are required")
        if any(target == p or target.is_relative_to(p / "src") or p.is_relative_to(target)
               for p in (base, candidate)):
            raise ValueError("use a target outside both analyzer source trees")
        source = source_manifest(target)
        pins = check_pins(source, paths, expected_input=args.pin_input_sha256, revisions=revisions)
        results = {"baseline": [], "candidate": []}
        with tempfile.TemporaryDirectory(prefix="ft-semantic-profile-") as directory:
            for n in range(args.repeats):
                order = (("baseline", base), ("candidate", candidate))
                for kind, implementation in order if n % 2 == 0 else order[::-1]:
                    results[kind].append(sample(directory, implementation, target, args.tool))
        after = source_manifest(target)
        if after != source:
            raise PinError("source manifest changed between samples")
        check_pins(after, paths, expected_input=args.pin_input_sha256, revisions=revisions)
        report = summarize(results, args.max_ratio)
    except PinError as error:
        parser.exit(2, f"benchmark unavailable: {error}\n")
    except (OSError, ValueError, ZeroDivisionError, KeyError, subprocess.SubprocessError) as error:
        parser.exit(2, f"benchmark unavailable: {type(error).__name__}\n")
    print(json.dumps({"schema": 2, "tool": args.tool, "input": source, "samples": _public_samples(results),
                      "repeats": args.repeats, "max_ratio": args.max_ratio, "verified_pins": pins, **report}, indent=2))
    return int(report["gate"] in {"regressed", "needs-review"} or (args.require_complete and report["gate"] != "pass"))


if __name__ == "__main__":
    raise SystemExit(main())
