"""One offline, read-only entry point for the write-check-fix loop."""
from __future__ import annotations

import argparse
from dataclasses import asdict
import json
import os

from deadcode_suite.engine import Analyzer, CHECKS
from deadcode_suite.reporting import changed_paths, load_baseline
from deadcode_suite.severity import SEVERITIES


def _output(result):
    print(json.dumps(result, indent=2, ensure_ascii=True))


def _explain_heap(analyzer, result, code, function, max_events):
    report, errors = analyzer.explain_heap(function=function, max_events=max_events)
    evidence = report["heap_explanation"]
    row = next((item for item in report["functions"] if item["function"] == function), None)
    if errors or not evidence["function_found"] or row is None:
        status = "incomplete"
    elif evidence["truncated"] or row.get("limit_reasons"):
        status = "incomplete"
    elif row.get("return_types") is None:
        status = "unknown"
    else:
        status = "explained_within_model"
    result["heap"] = {**evidence, "result": row, "status": status, "errors": [asdict(x) for x in errors]}
    if status != "explained_within_model":
        result["complete"] = False
        result["gate"]["audit_status"] = result["gate"]["status"]
        result["gate"]["status"] = "incomplete"
        result["gate"]["exit_code"] = 2
        return 2
    return code


def main(argv=None):
    """Run native quality checks, preserving unknown/incomplete as a distinct status."""
    parser = argparse.ArgumentParser(
        prog="flowtrellis verify",
        description="Read-only, offline Python repository verification. Does not execute or edit the target.",
    )
    parser.add_argument("path", nargs="?", default=".", help="repository or source directory")
    parser.add_argument("--scope", choices=("all", "code"), default="all",
                        help="all native audit checks, or only code quality and architecture")
    parser.add_argument("--changed", metavar="BASE",
                        help="report findings touching changed Git paths (not proof a finding is new)")
    parser.add_argument("--baseline", metavar="FILE",
                        help="compare with an existing native audit baseline for the same checks")
    parser.add_argument("--fail-on", choices=SEVERITIES, default="medium",
                        help="minimum severity that blocks the gate; lower-severity findings remain visible")
    parser.add_argument("--heap", metavar="MODULE:FUNCTION",
                        help="include bounded native heap explanations for one function")
    parser.add_argument("--heap-events", type=int, default=128, metavar="1..512",
                        help="maximum retained explanatory events")
    parser.add_argument("--environment", default="auto", metavar="AUTO|ACTIVE|PATH",
                        help="offline environment metadata source for the broad audit")
    args = parser.parse_args(argv)
    try:
        # Calling the SDK directly deliberately bypasses CLI advisory refresh.
        from .quality_gate import quality_gate
        checks = CHECKS if args.scope == "all" else ("code", "architecture")
        analyzer = Analyzer(args.path, checks=checks, environment=args.environment)
        paths = changed_paths(analyzer.root, args.changed) if args.changed else None
        baseline = load_baseline(args.baseline) if args.baseline else None
        if args.baseline and baseline is None:
            raise ValueError("invalid native baseline: expected a JSON object")
        observed = set()
        report = analyzer.run(on_source=(lambda source: observed.add(source.path)) if paths is not None else None)
        if paths is not None:
            # Removed Python files need no AST; an existing excluded, symlinked
            # or unreadable Python file must not slip through a changed-file gate.
            observed.update(path for path in paths if not path.endswith(".py")
                            or not os.path.lexists(analyzer.root / path))
        code, result = quality_gate(report, baseline=baseline, paths=paths, fail_on=args.fail_on,
                                    analyzed_paths=observed if paths is not None else None)
        result["kind"] = "flowtrellis.verify"
        result["offline"] = True
        result["executed_target"] = False
        result["changed_base"] = args.changed
        result["baseline_used"] = baseline is not None
        if args.heap:
            if ":" not in args.heap:
                raise ValueError("use --heap MODULE:FUNCTION")
            code = _explain_heap(analyzer, result, code, args.heap, args.heap_events)
    except (ValueError, OSError, RecursionError, UnicodeError) as error:
        _output({"schema_version": 1, "kind": "flowtrellis.verify", "status": "incomplete",
                 "complete": False, "offline": True, "executed_target": False,
                 "gate": {"status": "incomplete", "exit_code": 2, "fail_on": args.fail_on},
                 "errors": [{"path": ".", "message": str(error)}], "findings": []})
        return 2
    _output(result)
    return code
