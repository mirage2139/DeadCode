"""Command line entry point."""
import argparse
from dataclasses import replace
from ._version import __version__
import json
import os
import sys
import time

from .engine import Analyzer, CHECKS
from .model import Report, SEVERITIES
from .terminal import Terminal, context_rows, is_terminal, virtual_terminal, flow_lines


def exit_status(report: Report, fail_on: str) -> int:
    if not report.complete:
        return 2
    if fail_on != "never" and any(SEVERITIES.index(f.severity) >= SEVERITIES.index(fail_on)
                                  for f in report.findings):
        return 1
    return 0


def plain_report(report: Report, *, sources=None, redacted=None, hidden=0) -> None:
    for item in report.findings:
        print(f"{json.dumps(item.path)}:{item.line} [{item.severity.upper()}] "
              f"{item.rule} {json.dumps(item.message)}")
        if sources is not None:
            for number, line, selected in context_rows(item, sources, redacted or set()):
                print(f"  {'>' if selected else ' '} {number:4} | {json.dumps(line)[1:-1]}")
        for step in item.trace:
            print(f"  -> {json.dumps(step.path)}:{step.line} {json.dumps(step.label)}")
        print(f"  {json.dumps(item.recommendation)[1:-1]} (confidence: {item.confidence})")
    for error in report.errors:
        print(f"INCOMPLETE {json.dumps(error.path)}: {json.dumps(error.message)}")
    print(f"Python files parsed: {report.files_analyzed} | {len(report.findings)} findings | "
          f"{len(report.errors)} errors")
    if hidden:
        print(f"{hidden} additional findings hidden; exit status uses all findings.")


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="deadcode-suite", description="Read-only Python and repository analysis")
    release = __version__
    parser.add_argument("--version", action="version", version=release)
    parser.add_argument("command", nargs="?", default="audit", choices=("scan", "audit", "graph", "flow", "taint", "benchmark", "profile", *CHECKS))
    parser.add_argument("path", nargs="?", default=".")
    parser.add_argument("--repeat", type=int, default=3, help="timed repetitions for profile")
    parser.add_argument("--format", choices=("text", "json"), default="text")
    parser.add_argument("--fail-on", choices=(*SEVERITIES, "never"), default="high")
    parser.add_argument("--plain", action="store_true", help="use stable plain text, without decoration")
    parser.add_argument("--no-animation", action="store_true", help="disable the live progress line")
    parser.add_argument("--verbose", "-v", action="store_true", help="include full traces and recommendations in interactive results")
    parser.add_argument("--min-severity", choices=SEVERITIES, default="info",
                        help="hide lower-severity findings (does not change exit status)")
    parser.add_argument("--context", action="store_true", help="show scanned source lines in text (may contain sensitive code)")
    parser.add_argument("--closed-world", action="store_true", help="report functions not reachable from modeled graph roots")
    parser.add_argument("--entry-point", action="append", default=[], metavar="MODULE:FUNCTION",
                        help="additional call graph root (repeatable)")
    parser.add_argument("--environment", default="auto", metavar="AUTO|ACTIVE|PATH",
                        help="inspect a project virtual environment or scanner interpreter")
    args = parser.parse_args(argv)
    if (args.closed_world or args.entry_point) and args.command not in ("audit", "scan", "code", "graph"):
        parser.error("graph options require audit, scan, code or graph")
    if args.context and args.format == "json":
        parser.error("--context is only supported for text output")
    snapshots = {} if args.context else None
    context_redactions = set()

    def capture(source):
        if snapshots is not None:
            snapshots[source.path] = source.text
            from .checks.secrets import findings
            context_redactions.update((f.path, f.line) for f in findings(source))

    def view(report):
        visible = tuple(f for f in report.findings if SEVERITIES.index(f.severity) >= SEVERITIES.index(args.min_severity))
        redacted = context_redactions | {(f.path, f.line) for f in report.findings if f.rule == "DC208"}
        return replace(report, findings=visible), len(report.findings) - len(visible), redacted

    try:
        if args.command == "profile":
            from .profiling import profile_project
            result = profile_project(args.path, args.repeat)
            if args.format == "json":
                print(json.dumps(result, indent=2))
            else:
                print(f"DEADCODE PROFILE | {result['python_files']} Python files | {result['repeat']} runs")
                for name, elapsed in result["stage_median_ms"].items():
                    print(f"  {name}: {elapsed:.2f} ms")
                print(f"Median: {result['median_ms']:.2f} ms | Python peak: {result['python_peak_bytes']/1048576:.2f} MiB")
                print(f"{result['findings']} findings | {result['errors']} errors")
            return 0 if result["complete"] else 2
        if args.command == "benchmark":
            from .benchmark import run_benchmark
            result = run_benchmark()
            if args.format == "json":
                print(json.dumps(result, indent=2))
            else:
                print("DEADCODE BENCHMARK | synthetic, not a real-world accuracy estimate")
                for case in result["cases"]:
                    print(f"  {'PASS' if case['pass'] else 'FAIL'} {case['name']} | {case['milliseconds']:.2f} ms")
                print(f"TP {result['tp']} | FP {result['fp']} | FN {result['fn']} | {result['errors']} errors")
            return 0 if all(case["pass"] for case in result["cases"]) else 1
        analyzer = Analyzer(args.path, checks=None if args.command in ("scan", "audit") else ["code"] if args.command in ("graph", "flow") else ["security"] if args.command == "taint" else [args.command],
                            closed_world=args.closed_world or bool(args.entry_point), entry_points=args.entry_point, environment=args.environment)
        if args.command == "flow":
            from dataclasses import asdict
            graphs, errors = analyzer.flow()
            if args.format == "json":
                print(json.dumps({"graphs": graphs, "errors": [asdict(e) for e in errors]}, indent=2))
            else:
                print(f"DEADCODE FLOW | {len(graphs)} scopes")
                for graph in graphs:
                    if not args.plain:
                        for line in flow_lines(graph, args.verbose):
                            print(line)
                        continue
                    print(f"{graph['path']}:{graph['scope']} | {len(graph['blocks'])} blocks | {len(graph['reaching_definitions'])} use-def links")
                    for block in graph["blocks"]:
                        print(f"  B{block['id']}  line {block['line']}  {block['kind']}" + ("" if block["reachable"] else " [unreachable]"))
                    for edge in graph["edges"]:
                        print(f"    B{edge['from']} --{edge['kind']}--> B{edge['to']}")
                    for link in graph["reaching_definitions"]:
                        print(f"    {link['name']}: B{link['definition']} -> use B{link['use']}")
                for error in errors:
                    print(f"  Scan error: {json.dumps(error.path)}: {json.dumps(error.message)}")
            return 2 if errors else 0
        if args.command == "graph":
            graph, errors = analyzer.graph()
            if args.format == "json":
                from dataclasses import asdict
                data = graph.to_dict()
                data["errors"] = [asdict(error) for error in errors]
                print(json.dumps(data, indent=2, ensure_ascii=True))
            else:
                print(f"DEADCODE CALL GRAPH | {len(graph.functions)} functions | {len(graph.edges)} edges")
                print("Roots: " + (", ".join(graph.roots) or "(none observed)"))
                for edge in graph.edges:
                    print(f"  {edge.caller} --{edge.kind}--> {edge.callee}")
                print(f"Reachable: {len(graph.reachable)} | Not modeled as reachable: {len(graph.unreachable)}")
                for name in graph.unreachable:
                    print(f"  ? {name}")
                print(f"Unresolved calls: {graph.unresolved_calls}")
                for note in graph.coverage_notes:
                    print(f"  Note: {note}")
                for error in errors:
                    print(f"  Scan error: {json.dumps(error.path)}: {json.dumps(error.message)}")
            return 2 if errors else 0
        if args.format == "text" and not args.plain and is_terminal(sys.stdout):
            with virtual_terminal(sys.stdout) as vt:
                terminal = Terminal(colors=vt and "NO_COLOR" not in os.environ,
                                    animate=vt and not args.no_animation)
                terminal.header(release, str(analyzer.root), args.command)
                start = time.monotonic()
                with terminal.progress() as progress:
                    report = analyzer.run(on_stage=progress.update, on_source=capture if args.context else None, only_taint=args.command == "taint")
                result = exit_status(report, args.fail_on)
                visible, hidden, redacted = view(report)
                terminal.report(visible, time.monotonic() - start, result, verbose=args.verbose,
                                sources=snapshots, hidden=hidden, redacted=redacted, total_summary=report.to_dict()["summary"])
                return result
        report = analyzer.run(on_source=capture if args.context else None, only_taint=args.command == "taint")
        visible, hidden, redacted = view(report)
        if args.format == "json":
            data = visible.to_dict()
            if hidden:
                data["hidden_findings"] = hidden
                data["total_findings"] = len(report.findings)
                data["total_summary"] = report.to_dict()["summary"]
            print(json.dumps(data, indent=2, ensure_ascii=True))
        else:
            plain_report(visible, sources=snapshots, redacted=redacted, hidden=hidden)
            if hidden:
                print("Total severity: " + " | ".join(f"{level.upper()} {count}" for level, count in reversed(list(report.to_dict()["summary"].items()))))
        return exit_status(report, args.fail_on)
    except KeyboardInterrupt:
        print("\nAnalysis interrupted.", file=sys.stderr)
        return 130
    except (OSError, ValueError, TypeError) as exc:
        print(f"deadcode-suite: {type(exc).__name__}: {json.dumps(str(exc))}", file=sys.stderr)
        return 2
