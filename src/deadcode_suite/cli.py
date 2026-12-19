"""Command line entry point."""
import argparse
from dataclasses import replace
from ._version import __version__
import json
import os
import sys
import time
from pathlib import Path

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


def parse_args(argv=None, *, prog="deadcode-suite", version=__version__):
    parser = argparse.ArgumentParser(prog=prog, description="Read-only Python and repository analysis")
    parser.add_argument("--version", action="version", version=version)
    parser.add_argument("command", nargs="?", default="audit", choices=("scan", "audit", "graph", "flow", "semantic", "objects", "taint", "benchmark", "profile", *CHECKS))
    parser.add_argument("path", nargs="?", default=".")
    parser.add_argument("--checks", help="comma-separated check names or all (audit/scan/profile)")
    parser.add_argument("--workers", type=int, default=1, help="independent benchmark workers (1..8)")
    parser.add_argument("--semantic-budget", type=int, default=None, metavar="STEPS",
                        help="semantic evaluation step limit (default 5000)")
    parser.add_argument("--semantic-depth", type=int, default=None, metavar="DEPTH",
                        help="semantic call depth limit (default 8)")
    parser.add_argument("--semantic-objects", action="store_true",
                        help="compare scalar and heap return-type evidence (semantic only)")
    parser.add_argument("--object-flow", action="store_true",
                        help="include observed object-analysis CFG edges (objects only)")
    parser.add_argument("--semantic-graph", action="store_true",
                        help="correlate semantic calls with the static call graph")
    parser.add_argument("--repeat", type=int, default=3, help="timed repetitions for profile")
    parser.add_argument("--format", choices=("text", "json", "sarif"), default="text")
    parser.add_argument("--fail-on", choices=(*SEVERITIES, "never"), default="high")
    parser.add_argument("--plain", action="store_true", help="use stable plain text, without decoration")
    parser.add_argument("--no-animation", action="store_true", help="disable the live progress line")
    parser.add_argument("--verbose", "-v", action="store_true", help="include full traces and recommendations in interactive results")
    parser.add_argument("--min-severity", choices=SEVERITIES, default="info",
                        help="hide lower-severity findings (does not change exit status)")
    parser.add_argument("--timing-only", action="store_true", help="skip separate tracemalloc pass in profile")
    parser.add_argument("--incremental", action="store_true", help="reuse in-memory parse/index cache across profile runs")
    parser.add_argument("--diff", metavar="BASE", help="scan full project, report findings touching changed Git paths")
    parser.add_argument("--baseline", metavar="FILE", help="report findings not present in this baseline")
    parser.add_argument("--write-baseline", metavar="FILE", help="create baseline from complete unfiltered scan")
    parser.add_argument("--context", action="store_true", help="show scanned source lines in text (may contain sensitive code)")
    parser.add_argument("--closed-world", action="store_true", help="report functions not reachable from modeled graph roots")
    parser.add_argument("--entry-point", action="append", default=[], metavar="MODULE:FUNCTION",
                        help="additional call graph root (repeatable)")
    parser.add_argument("--environment", default="auto", metavar="AUTO|ACTIVE|PATH",
                        help="inspect a project virtual environment or scanner interpreter")
    parser.add_argument("--output", metavar="FILE", help="create UTF-8 JSON/SARIF file (no overwrite)")
    parser.add_argument("--cache-dir", metavar="DIR", help="trusted private cache directory outside scan root")
    parser.add_argument("--offline", action="store_true", help="never refresh the OSV advisory cache over the network")
    args = parser.parse_args(argv)
    if args.semantic_objects and args.command != "semantic":
        parser.error("--semantic-objects requires the semantic command")
    if args.object_flow and args.command != "objects":
        parser.error("--object-flow requires the objects command")
    if args.semantic_budget is not None or args.semantic_depth is not None or args.semantic_graph:
        if args.command not in ("semantic", "objects") or (args.semantic_graph and args.command != "semantic"):
            parser.error("semantic limits require semantic command")
        if ((args.semantic_budget is not None and not 1 <= args.semantic_budget <= 1000000)
                or (args.semantic_depth is not None and not 1 <= args.semantic_depth <= 64)):
            parser.error("semantic budget must be 1..1000000 and depth 1..64")
    if not 1 <= args.workers <= 8 or (args.workers != 1 and args.command != "benchmark"):
        parser.error("--workers 1..8 is supported for benchmark only")
    if args.checks is not None:
        if args.command not in ("audit", "scan", "profile"):
            parser.error("--checks requires audit, scan or profile")
        args.checks = tuple(CHECKS) if args.checks == "all" else tuple(dict.fromkeys(x.strip() for x in args.checks.split(",")))
        if not args.checks or set(args.checks) - set(CHECKS):
            parser.error("--checks must be all or comma-separated: " + ", ".join(CHECKS))
    if args.output and (args.format not in ("json", "sarif") or args.command in ("graph", "flow", "semantic", "objects", "profile", "benchmark")):
        parser.error("--output requires a JSON or SARIF finding report")
    if args.cache_dir and args.command not in ("audit", "scan", "security", "taint"):
        parser.error("--cache-dir requires an audit, scan, security or taint report")
    if (args.closed_world or args.entry_point) and args.command not in ("audit", "scan", "code", "graph"):
        parser.error("graph options require audit, scan, code or graph")
    if args.context and args.format != "text":
        parser.error("--context is only supported for text output")
    special = args.command in ("graph", "flow", "semantic", "objects", "profile", "benchmark")
    if special and (args.diff or args.baseline or args.write_baseline or args.format == "sarif"):
        parser.error("diff, baseline and SARIF are supported for finding reports only")
    if args.write_baseline and (args.diff or args.baseline):
        parser.error("--write-baseline requires an unfiltered full scan")
    if (args.incremental or args.timing_only) and args.command != "profile":
        parser.error("--incremental is for repeated profile scans; SDK supports repeated Analyzer runs")
    return args


def emit_json(data, path=None):
    content = json.dumps(data, indent=2, ensure_ascii=True) + "\n"
    if path is None:
        print(content, end="")
    else:
        with Path(path).open("x", encoding="utf-8", newline="\n") as file:
            file.write(content)


def run_diagnostics(args):
    if args.command == "profile":
        from .profiling import profile_project
        result = profile_project(args.path, args.repeat, incremental=args.incremental, timing_only=args.timing_only, checks=args.checks, environment=args.environment)
        if args.format == "json":
            print(json.dumps(result, indent=2))
        else:
            print(f"DEADCODE PROFILE | {result['python_files']} Python files | {result['repeat']} runs")
            print("Checks: " + ", ".join(result["checks"]))
            for name, elapsed in result["stage_median_ms"].items():
                print(f"  {name}: {elapsed:.2f} ms ({result['stage_percent'][name]:.1f}%)")
            peak = result["python_peak_bytes"]
            memory = f"{peak/1048576:.2f} MiB" if peak is not None else "not measured"
            print(f"Median: {result['median_ms']:.2f} ms | Python peak: {memory}")
            print(f"Cold: {result['cold_ms']:.2f} ms")
            if result["warm_median_ms"] is not None:
                print(f"Warm median: {result['warm_median_ms']:.2f} ms | speedup: {result['warm_speedup']:.2f}x")
            print(f"AST nodes: {result['ast_nodes']} | throughput: {result['files_per_second']:.1f} files/s")
            if result["cache"] is not None:
                print(f"Cache (last timed pass): {result['cache']['hits']} hits | {result['cache']['misses']} misses")
            if result.get("summary_cache") is not None:
                stats = result["summary_cache"]
                print(f"Function summaries: {stats['hits']} hits | {stats['misses']} misses")
            print(f"{result['findings']} findings | {result['errors']} errors")
        return 0 if result["complete"] else 2
    if args.command == "benchmark":
        from .benchmark import run_benchmark
        result = run_benchmark(args.workers)
        if args.format == "json":
            print(json.dumps(result, indent=2))
        else:
            print("DEADCODE BENCHMARK | synthetic, not a real-world accuracy estimate")
            for case in result["cases"]:
                print(f"  {'PASS' if case['pass'] else 'FAIL'} {case['name']} | {case['milliseconds']:.2f} ms")
            print(f"TP {result['tp']} | FP {result['fp']} | FN {result['fn']} | {result['errors']} errors")
        return 0 if all(case["pass"] for case in result["cases"]) else 1


def run_graph(args, analyzer):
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
            print(f"Dynamic/unresolved calls: {graph.dynamic_calls} | Unresolved calls: {graph.unresolved_calls} (legacy total)")
            print(f"  builtin {graph.builtin_calls} | external {graph.external_calls} | dynamic {graph.dynamic_calls} | constructor {graph.constructor_calls}")
            for note in graph.coverage_notes:
                print(f"  Note: {note}")
            for error in errors:
                print(f"  Scan error: {json.dumps(error.path)}: {json.dumps(error.message)}")
        return 2 if errors else 0


def main(argv=None, *, prog="deadcode-suite", product=None) -> int:
    title, release = product or (None, __version__)
    version = f"{title} {release} (DeadCode engine {__version__})" if title else release
    args = parse_args(argv, prog=prog, version=version)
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

    def select(report):
        from .reporting import filter_paths, apply_baseline, load_baseline, write_baseline
        if analyzer.disk_cache is not None:
            print("Taint disk cache: " + ("HIT" if analyzer.disk_cache.hit else "MISS (or incomplete scan)"), file=sys.stderr)
        original = len(report.findings)
        if args.write_baseline:
            write_baseline(report, args.write_baseline)
        if args.baseline:
            report = apply_baseline(report, load_baseline(args.baseline))
        if args.diff:
            report = filter_paths(report, paths)
        if original != len(report.findings):
            print(f"Selected {len(report.findings)} of {original} findings by diff/baseline; exit status uses selected findings.", file=sys.stderr)
        return report

    try:
        if args.command in ("profile", "benchmark"):
            return run_diagnostics(args)
        analyzer = Analyzer(args.path, checks=args.checks if args.command in ("scan", "audit") else ["code"] if args.command in ("graph", "flow", "semantic", "objects") else ["security"] if args.command == "taint" else [args.command],
                            closed_world=args.closed_world or bool(args.entry_point), entry_points=args.entry_point, environment=args.environment, cache_dir=args.cache_dir)
        if not args.offline and args.command in ("audit", "scan", "security") and (args.checks is None or "security" in args.checks) and args.format == "text" and is_terminal(sys.stdout) and not os.environ.get("CI") and not os.environ.get("DEADCODE_OFFLINE"):
            from .advisory_cache import refresh_if_needed
            refresh_if_needed(analyzer.root, lambda message: print(message, file=sys.stderr))
        if args.diff:
            from .reporting import changed_paths
            paths = changed_paths(analyzer.root, args.diff)
        if args.command == "objects":
            from dataclasses import asdict
            result, errors = analyzer.objects(budget=args.semantic_budget or 50000, depth=args.semantic_depth or 10,
                                              include_flow=args.object_flow)
            result["errors"] = [asdict(error) for error in errors]
            if args.format == "json":
                print(json.dumps(result, indent=2, ensure_ascii=True))
            else:
                print("DEADCODE OBJECTS | experimental abstract heap")
                if args.object_flow:
                    print(f"Observed CFG edges: {len(result['flow_evidence'])} (use JSON for coordinates)")
                for row in result["functions"]:
                    print(row["function"] + ": " + (", ".join(row["return_types"]) if row["return_types"] else "unknown"))
                if result["limited"]:
                    print("Analysis limit reached: " + ", ".join(result["limit_reasons"]))
            return 2 if errors or result["limited"] else 0
        if args.command == "semantic":
            from dataclasses import asdict
            result, errors = analyzer.semantic(budget=args.semantic_budget or 5000,
                                               depth=args.semantic_depth or 8, include_graph=args.semantic_graph,
                                               include_objects=args.semantic_objects)
            result["errors"] = [asdict(error) for error in errors]
            if args.format == "json":
                print(json.dumps(result, indent=2, ensure_ascii=True))
            else:
                print("DEADCODE SEMANTIC | experimental return types")
                if args.semantic_objects:
                    evidence = result["heap_evidence"]
                    print(f"Compared scalar and heap evidence for {len(evidence['functions'])} functions (see JSON).")
                    if evidence["heap_limited"]:
                        print("Heap analysis limit reached: " + ", ".join(evidence["heap_limit_reasons"]))

                for row in result["functions"]:
                    types = row["return_types"]
                    print(f"{row['function']}: {', '.join(types) if types is not None else 'unknown'}")
                if result["budget_exhausted"]:
                    print("Analysis limit reached: " + ", ".join(result["limit_reasons"]))
            return 2 if errors or result["budget_exhausted"] or result.get("heap_evidence", {}).get("heap_limited") else 0
        if args.command in ("flow", "graph"):
            return run_graph(args, analyzer)
        if args.format == "text" and not args.plain and is_terminal(sys.stdout):
            with virtual_terminal(sys.stdout) as vt:
                terminal = Terminal(colors=vt and "NO_COLOR" not in os.environ,
                                    animate=vt and not args.no_animation)
                terminal.header(release, str(analyzer.root), args.command, title=title)
                start = time.monotonic()
                with terminal.progress() as progress:
                    report = analyzer.run(on_stage=progress.update, on_source=capture if args.context else None, only_taint=args.command == "taint")
                report = select(report)
                result = exit_status(report, args.fail_on)
                visible, hidden, redacted = view(report)
                terminal.report(visible, time.monotonic() - start, result, verbose=args.verbose,
                                sources=snapshots, hidden=hidden, redacted=redacted, total_summary=report.to_dict()["summary"])
                return result
        report = analyzer.run(on_source=capture if args.context else None, only_taint=args.command == "taint")
        report = select(report)
        visible, hidden, redacted = view(report)
        if args.format == "sarif":
            from .reporting import to_sarif
            emit_json(to_sarif(visible), args.output)
        elif args.format == "json":
            data = visible.to_dict()
            if hidden:
                data["hidden_findings"] = hidden
                data["total_findings"] = len(report.findings)
                data["total_summary"] = report.to_dict()["summary"]
            emit_json(data, args.output)
        else:
            plain_report(visible, sources=snapshots, redacted=redacted, hidden=hidden)
            if hidden:
                print("Total severity: " + " | ".join(f"{level.upper()} {count}" for level, count in reversed(list(report.to_dict()["summary"].items()))))
        return exit_status(report, args.fail_on)
    except KeyboardInterrupt:
        print("\nAnalysis interrupted.", file=sys.stderr)
        return 130
    except (OSError, ValueError, TypeError) as exc:
        print(f"{prog}: {type(exc).__name__}: {json.dumps(str(exc))}", file=sys.stderr)
        return 2
