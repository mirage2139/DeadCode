"""Profile a supplied source directory without importing or executing its target modules."""
import argparse
import hashlib
import json
import subprocess
import sys
import time
from pathlib import Path


def blob_sha(path):
    data = path.read_bytes()
    return hashlib.sha1(f"blob {len(data)}\0".encode() + data, usedforsecurity=False).hexdigest()


def function_observations(rows):
    # This map stays between the two trusted local processes; the comparison
    # publishes only aggregate counts, never names, positions, types or hashes.
    result = {}
    for row in rows:
        try:
            path, line, function, types = (row[k] for k in ("path", "line", "function", "return_types"))
        except (KeyError, TypeError):
            return None
        if not isinstance(path, str) or type(line) is not int or line < 1 or not isinstance(function, str):
            return None
        if types is not None and (not isinstance(types, list) or not types or
                                  any(not isinstance(typ, str) for typ in types)):
            return None
        key = hashlib.sha256(json.dumps([path, line, function], ensure_ascii=True).encode("ascii")).hexdigest()
        if key in result:
            return None
        result[key] = sorted(set(types)) if types is not None else None
    return result


def measure(target, command, options, *, compare_functions=False):
    import resource  # isolated child resource accounting; Linux/macOS only
    start = time.perf_counter()
    process = subprocess.run(
        [sys.executable, "-m", "deadcode_suite", command, str(target), "--format", "json", *options],
        capture_output=True, text=True, timeout=120, check=False,
    )
    wall = time.perf_counter() - start
    rss = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss
    if sys.platform == "darwin":
        rss //= 1024
    report = json.loads(process.stdout)
    rows = report.get("functions", [])
    result = {"exit": process.returncode, "wall_seconds": round(wall, 4), "peak_rss_kib": rss,
              "functions": len(rows), "known_return_types": sum(r["return_types"] is not None for r in rows),
              "errors": len(report.get("errors", [])), "limited": report.get("limited", report.get("budget_exhausted"))}
    if compare_functions:
        result["_observations"] = function_observations(rows)
    if "summary" in report:
        result["findings"] = report["summary"]
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("target", type=Path)
    parser.add_argument("--source-revision", default=None)
    parser.add_argument("--worker", choices=["objects", "semantic", "audit"])
    parser.add_argument("--compare-functions", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.compare_functions and args.worker not in ("objects", "semantic"):
        parser.error("--compare-functions needs an objects/semantic comparison worker")
    if args.worker:
        flags = {"objects": [], "semantic": ["--semantic-budget", "50000", "--semantic-depth", "10"], "audit": ["--fail-on", "high"]}
        print(json.dumps(measure(args.target, args.worker, flags[args.worker], compare_functions=args.compare_functions)))
        return 0
    files = {str(p.relative_to(args.target)): blob_sha(p) for p in sorted(args.target.rglob("*.py")) if p.is_file()}
    rows = {}
    for command in ("objects", "semantic", "audit"):
        # A fresh worker provides per-command peak child RSS.
        process = subprocess.run([sys.executable, __file__, str(args.target), "--worker", command],
                                 capture_output=True, text=True, check=True)
        rows[command] = json.loads(process.stdout)
    print(json.dumps({"source_revision": args.source_revision, "python": sys.version.split()[0],
                      "files": files, "measurements": rows}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
