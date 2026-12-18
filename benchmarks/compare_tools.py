"""Optional comparative timing/count benchmark (not comparable ground truth).

Use a trusted environment with Bandit, Vulture and Ruff installed. Do not execute
scanned target code. Reports only aggregate counts, never snippets.
"""
import argparse
import json
from pathlib import Path
from statistics import median
import subprocess
import sys
import time


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repeat", type=int, default=3)
    parser.add_argument("projects", nargs="+", type=Path)
    args = parser.parse_args()
    if not 1 <= args.repeat <= 20:
        parser.error("repeat must be between 1 and 20")
    results = []
    for project in args.projects:
        root = str(project.resolve())
        row = {"project": project.resolve().name}
        commands = {
            "deadcode-security": ["-m", "deadcode_suite", "security", root, "--format", "json", "--fail-on", "never"],
            "deadcode-code": ["-m", "deadcode_suite", "code", root, "--format", "json", "--fail-on", "never"],
            "bandit": ["-m", "bandit", "-q", "-r", root, "-f", "json", "--exit-zero"],
            "vulture": ["-m", "vulture", root, "--min-confidence", "60"],
            "ruff": ["-m", "ruff", "check", "--isolated", "--no-cache", "--output-format", "json", root],
        }
        for label, command in commands.items():
            durations = []
            for _ in range(args.repeat):
                start = time.perf_counter()
                try:
                    p = subprocess.run([sys.executable, *command], capture_output=True, text=True, timeout=120)
                except subprocess.TimeoutExpired:
                    row[label] = {"status": "timeout"}
                    break
                durations.append((time.perf_counter()-start)*1000)
                acceptable = {0, 3} if label == "vulture" else {0, 1} if label == "ruff" else {0}
                if p.returncode not in acceptable:
                    row[label] = {"status": "error", "exit": p.returncode}
                    break
            else:
                if label == "vulture":
                    count, errors = len(p.stdout.splitlines()), 0
                else:
                    obj = json.loads(p.stdout)
                    count = len(obj if label == "ruff" else obj["results"] if label == "bandit" else obj["findings"])
                    errors = 0 if label == "ruff" else len(obj.get("errors", []))
                row[label] = {"status": "ok" if not errors else "incomplete", "findings": count,
                              "errors": errors, "median_ms": median(durations)}
        results.append(row)
        print(json.dumps(row), flush=True)
    return 0 if all(value.get("status") == "ok" for row in results for key, value in row.items() if key != "project") else 2


if __name__ == "__main__":
    raise SystemExit(main())
