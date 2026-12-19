"""Profile a supplied source directory without importing or executing its target modules."""
import argparse
import hashlib
import json
import os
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


def peak_kib(child):
    if sys.platform != "win32":
        import resource
        peak = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss
        return peak // 1024 if sys.platform == "darwin" else peak

    import ctypes
    from ctypes import wintypes

    class Counters(ctypes.Structure):
        _fields_ = [("cb", wintypes.DWORD), ("faults", wintypes.DWORD),
                    ("peak_working_set", ctypes.c_size_t), ("rest", ctypes.c_size_t * 7)]

    # CPython keeps the original process handle alive after communicate().
    # Opening the PID again would race with PID reuse.
    get_info = ctypes.WinDLL("kernel32", use_last_error=True).K32GetProcessMemoryInfo
    get_info.argtypes = [wintypes.HANDLE, ctypes.POINTER(Counters), wintypes.DWORD]
    get_info.restype = wintypes.BOOL
    counters = Counters(ctypes.sizeof(Counters))
    if not get_info(int(child._handle), ctypes.byref(counters), counters.cb):
        raise ctypes.WinError(ctypes.get_last_error())
    return counters.peak_working_set // 1024


def measure(target, command, options, *, compare_functions=False):
    start = time.perf_counter()
    argv = [sys.executable, "-m", "deadcode_suite", command, str(target), "--format", "json", *options]
    env = None
    if sys.platform == "win32" and sys.prefix != sys.base_prefix:
        # Bypass the venv redirector: its own working set excludes Python.
        argv[0] = sys._base_executable
        env = {**os.environ, "__PYVENV_LAUNCHER__": sys.executable}
    with subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env) as process:
        try:
            output, _ = process.communicate(timeout=120)
        except subprocess.TimeoutExpired:
            process.kill()
            process.communicate()
            raise
        wall = time.perf_counter() - start
        rss = peak_kib(process)
    report = json.loads(output)
    rows = report.get("functions", [])
    result = {"exit": process.returncode, "wall_seconds": round(wall, 4), "peak_rss_kib": rss,
              "functions": len(rows), "known_return_types": sum(r["return_types"] is not None for r in rows),
              "errors": len(report.get("errors", [])), "limited": report.get("limited", report.get("budget_exhausted")),
              "limit_reasons": report.get("limit_reasons", []), "steps": report.get("steps")}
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
