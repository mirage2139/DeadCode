"""Command line entry point."""
import argparse
from importlib.metadata import PackageNotFoundError, version
import json
import sys

from .engine import Analyzer, CHECKS
from .model import SEVERITIES


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="deadcode-suite", description="Read-only Python and repository analysis")
    try:
        release = version("deadcode-suite")
    except PackageNotFoundError:
        release = "development"
    parser.add_argument("--version", action="version", version=release)
    parser.add_argument("command", choices=("scan", "audit", *CHECKS))
    parser.add_argument("path", nargs="?", default=".")
    parser.add_argument("--format", choices=("text", "json"), default="text")
    parser.add_argument("--fail-on", choices=(*SEVERITIES, "never"), default="high")
    args = parser.parse_args(argv)
    try:
        report = Analyzer(args.path, checks=None if args.command in ("scan", "audit") else [args.command]).run()
    except (OSError, ValueError, TypeError) as exc:
        print(f"deadcode-suite: {type(exc).__name__}: {json.dumps(str(exc))}", file=sys.stderr)
        return 2
    if args.format == "json":
        print(json.dumps(report.to_dict(), indent=2, ensure_ascii=True))
    else:
        for item in report.findings:
            # JSON quoting escapes control characters in untrusted paths/messages.
            print(f"{json.dumps(item.path)}:{item.line} [{item.severity.upper()}] "
                  f"{item.rule} {json.dumps(item.message)}")
            print(f"  {item.recommendation} (confidence: {item.confidence})")
        for error in report.errors:
            print(f"INCOMPLETE {json.dumps(error.path)}: {json.dumps(error.message)}")
        print(f"{report.files_analyzed} Python files parsed | {len(report.findings)} findings | "
              f"{len(report.errors)} errors")
    if not report.complete:
        return 2
    if args.fail_on != "never" and any(SEVERITIES.index(f.severity) >= SEVERITIES.index(args.fail_on)
                                     for f in report.findings):
        return 1
    return 0
