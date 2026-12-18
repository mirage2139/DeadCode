"""Command line entry point."""
import argparse
from importlib.metadata import PackageNotFoundError, version
import json
import os
import sys
import time

from .engine import Analyzer, CHECKS
from .model import Report, SEVERITIES
from .terminal import Terminal, is_terminal, virtual_terminal


def exit_status(report: Report, fail_on: str) -> int:
    if not report.complete:
        return 2
    if fail_on != "never" and any(SEVERITIES.index(f.severity) >= SEVERITIES.index(fail_on)
                                  for f in report.findings):
        return 1
    return 0


def plain_report(report: Report) -> None:
    for item in report.findings:
        print(f"{json.dumps(item.path)}:{item.line} [{item.severity.upper()}] "
              f"{item.rule} {json.dumps(item.message)}")
        print(f"  {json.dumps(item.recommendation)[1:-1]} (confidence: {item.confidence})")
    for error in report.errors:
        print(f"INCOMPLETE {json.dumps(error.path)}: {json.dumps(error.message)}")
    print(f"{report.files_analyzed} Python files parsed | {len(report.findings)} findings | "
          f"{len(report.errors)} errors")


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="deadcode-suite", description="Read-only Python and repository analysis")
    try:
        release = version("deadcode-suite")
    except PackageNotFoundError:
        release = "development"
    parser.add_argument("--version", action="version", version=release)
    parser.add_argument("command", nargs="?", default="audit", choices=("scan", "audit", *CHECKS))
    parser.add_argument("path", nargs="?", default=".")
    parser.add_argument("--format", choices=("text", "json"), default="text")
    parser.add_argument("--fail-on", choices=(*SEVERITIES, "never"), default="high")
    parser.add_argument("--plain", action="store_true", help="use stable plain text, without decoration")
    parser.add_argument("--no-animation", action="store_true", help="disable the live progress line")
    parser.add_argument("--verbose", "-v", action="store_true", help="include recommendations in interactive results")
    args = parser.parse_args(argv)
    try:
        analyzer = Analyzer(args.path, checks=None if args.command in ("scan", "audit") else [args.command])
        if args.format == "text" and not args.plain and is_terminal(sys.stdout):
            with virtual_terminal(sys.stdout) as vt:
                terminal = Terminal(colors=vt and "NO_COLOR" not in os.environ,
                                    animate=vt and not args.no_animation)
                terminal.header(release, str(analyzer.root), args.command)
                start = time.monotonic()
                with terminal.progress() as progress:
                    report = analyzer.run(on_stage=progress.update)
                result = exit_status(report, args.fail_on)
                terminal.report(report, time.monotonic() - start, result, verbose=args.verbose)
                return result
        report = analyzer.run()
        if args.format == "json":
            print(json.dumps(report.to_dict(), indent=2, ensure_ascii=True))
        else:
            plain_report(report)
        return exit_status(report, args.fail_on)
    except KeyboardInterrupt:
        print("\nAnalysis interrupted.", file=sys.stderr)
        return 130
    except (OSError, ValueError, TypeError) as exc:
        print(f"deadcode-suite: {type(exc).__name__}: {json.dumps(str(exc))}", file=sys.stderr)
        return 2
