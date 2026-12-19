"""Compare two saved profile JSON results; run on the same host/source/config."""
import argparse
import json
from pathlib import Path


def compare(baseline, candidate, max_ratio):
    for key in ("project", "python_files", "checks", "environment", "incremental"):
        if baseline.get(key) != candidate.get(key):
            raise ValueError(f"Different profile scope: {key}")
    if not baseline.get("complete") or not candidate.get("complete"):
        raise ValueError("Incomplete profile")
    if baseline["median_ms"] <= 0 or candidate["median_ms"] <= 0:
        raise ValueError("Invalid median")
    ratio = candidate["median_ms"] / baseline["median_ms"]
    return ratio, ratio <= max_ratio


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("baseline", type=Path)
    parser.add_argument("candidate", type=Path)
    parser.add_argument("--max-ratio", type=float, default=1.25)
    args = parser.parse_args()
    if args.max_ratio <= 0:
        parser.error("--max-ratio must be positive")
    try:
        baseline, candidate = [json.loads(p.read_text(encoding="utf-8-sig")) for p in (args.baseline,args.candidate)]
        ratio, passed = compare(baseline, candidate, args.max_ratio)
    except (OSError, ValueError, KeyError) as exc:
        parser.error(str(exc))
    print(f"Profile ratio: {ratio:.3f}x | limit {args.max_ratio:.3f}x | {'PASS' if passed else 'FAIL'}")
    return int(not passed)


if __name__ == "__main__":
    raise SystemExit(main())
