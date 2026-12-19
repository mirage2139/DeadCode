"""Argument parsing and CI status for the architecture preview."""
import argparse
import json
import sys

from .architecture import architecture_report


def main(args):
    parser = argparse.ArgumentParser(prog="flowtrellis architecture-preview",
                                     description="Inspect project-local Python import architecture")
    parser.add_argument("path", nargs="?", default=".")
    parser.add_argument("--layers", metavar="HIGH,...,LOW", help="ordered dotted module prefixes")
    parser.add_argument("--format", choices=("text", "json"), default="text")
    parser.add_argument("--fail-on-cycle", choices=("any", "module-scope"),
                        help="also fail CI on this kind of observed import cycle")
    opts = parser.parse_args(args)
    layers = () if opts.layers is None else tuple(x.strip() for x in opts.layers.split(","))
    try:
        report = architecture_report(opts.path, layers=layers)
    except (ValueError, OSError) as exc:
        # Never echo scanned source text.
        if opts.format == "json":
            print(json.dumps({"schema_version": 1, "preview": "architecture", "complete": False,
                              "errors": [{"path": ".", "message": str(exc)}]}))
        else:
            print("Architecture preview: " + json.dumps(str(exc)), file=sys.stderr)
        return 2
    if opts.format == "json":
        print(json.dumps(report, indent=2))
    else:
        print(f"Architecture preview: {len(report['modules'])} modules, {len(report['edges'])} import sites, "
              f"{len(report['cycles'])} cyclic components, {len(report['violations'])} layer violations")
        for cycle in report["cycles"]:
            phase = "module-scope" if cycle["contains_module_scope_cycle"] else "requires local import"
            print(f"  Cycle ({phase}): " + ", ".join(cycle["modules"]))
        for edge in report["violations"]:
            print(f"  Layer violation {json.dumps(edge['path'])}:{edge['line']}: "
                  f"{edge['source']} -> {edge['target']} ({edge['phase']})")
        for error in report["errors"]:
            print(f"  INCOMPLETE {json.dumps(error['path'])}: {json.dumps(error['message'])}")
        print(report["scope"])
    if not report["complete"]:
        return 2
    failed_cycle = opts.fail_on_cycle and any(
        opts.fail_on_cycle == "any" or c["contains_module_scope_cycle"] for c in report["cycles"])
    return int(bool(report["violations"] or failed_cycle))
