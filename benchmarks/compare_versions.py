"""Compare trusted DeadCode source trees on identical target directories.

Run with Python 3.11+ and packaging installed. Baseline/current are directories
containing deadcode_suite; targets are scanned, not imported or executed.
"""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys

RUNNER = """
import json, sys, time, tracemalloc
from statistics import median
from deadcode_suite import Analyzer, __version__
path, repeat = sys.argv[1], int(sys.argv[2])
def scan():
    return Analyzer(path, checks=['code','security','architecture']).run()
times=[]
for _ in range(repeat):
    start=time.perf_counter()
    report=scan()
    times.append((time.perf_counter()-start)*1000)
tracemalloc.start()
measured=scan()
peak=tracemalloc.get_traced_memory()[1]
tracemalloc.stop()
print(json.dumps(dict(version=__version__, files=report.files_analyzed,
    findings=len(report.findings), errors=len(report.errors),
    complete=report.complete and measured.complete, median_ms=median(times),
    samples_ms=times, python_peak_bytes=peak)))
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--baseline", required=True, type=Path)
    parser.add_argument("--current", default=Path(__file__).resolve().parents[1] / "src", type=Path)
    parser.add_argument("--repeat", default=3, type=int)
    parser.add_argument("projects", nargs="+", type=Path)
    args = parser.parse_args()
    if not 1 <= args.repeat <= 20:
        parser.error("repeat must be between 1 and 20")
    results = []
    for project in args.projects:
        row = {"project": project.resolve().name}
        for label, src in (("baseline", args.baseline), ("current", args.current)):
            if not (src / "deadcode_suite" / "__init__.py").is_file():
                parser.error(f"{label} must contain deadcode_suite")
            env = dict(os.environ, PYTHONPATH=str(src.resolve()))
            process = subprocess.run([sys.executable, "-c", RUNNER, str(project.resolve()), str(args.repeat)],
                                     cwd=src.resolve(), env=env, capture_output=True, text=True, timeout=300, check=True)
            row[label] = json.loads(process.stdout)
        results.append(row)
    print(json.dumps(results, indent=2))
    return 0 if all(row[k]["complete"] for row in results for k in ("baseline", "current")) else 2


if __name__ == "__main__":
    raise SystemExit(main())
