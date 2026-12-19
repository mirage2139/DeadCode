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
    parser.add_argument("--root", action="append", default=[], metavar="MODULE",
                        help="report modules not reached from these explicit roots (repeatable)")
    parser.add_argument("--max-fan-in", type=int, metavar="N",
                        help="fail CI if a module is imported by more than N distinct local modules")
    parser.add_argument("--max-fan-out", type=int, metavar="N",
                        help="fail CI if a module imports more than N distinct local modules")
    parser.add_argument("--policy", metavar="FILE",
                        help="evaluate an explicit versioned TOML file of forbidden import boundaries")
    parser.add_argument("--source-root", action="append", default=[], metavar="DIR",
                        help="repository-relative directory on the modeled import path (repeatable)")
    parser.add_argument("--exclude-type-checking-imports", action="store_true",
                        help="omit only recognized top-level typing.TYPE_CHECKING import arms")
    parser.add_argument("--import-evidence", action="store_true",
                        help="include statement provenance and distinguish candidate from-import children")
    opts = parser.parse_args(args)
    layers = () if opts.layers is None else tuple(x.strip() for x in opts.layers.split(","))
    try:
        report = architecture_report(opts.path, layers=layers, roots=opts.root,
                                     max_fan_in=opts.max_fan_in, max_fan_out=opts.max_fan_out,
                                     policy_file=opts.policy, source_roots=opts.source_root,
                                     exclude_type_checking_imports=opts.exclude_type_checking_imports,
                                     include_import_evidence=opts.import_evidence)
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
        if report["source_roots"]:
            print("  Source roots: " + ", ".join(json.dumps(path) for path in report["source_roots"]))
        for edge in report.get("excluded_type_checking_imports", ()):
            print(f"  Type-checking only {json.dumps(edge['path'])}:{edge['line']}: "
                  f"{edge['source']} -> {edge['target']} (guard at line {edge['guard_line']})")
        for field, resolutions in report.get("import_evidence", {}).items():
            for record in resolutions:
                edge = report[field][record["edge_index"]]
                context = " (type-checking only)" if field == "excluded_type_checking_imports" else ""
                for origin in record["origins"]:
                    print(f"  Import evidence {json.dumps(edge['path'])}:{edge['line']}"
                          f" byte column {origin['column_byte']}: {edge['source']} -> {edge['target']} "
                          f"({origin['kind']}){context}")
        for cycle, witness in zip(report["cycles"], report["cycle_witnesses"], strict=True):
            phase = "module-scope" if cycle["contains_module_scope_cycle"] else "requires local import"
            print(f"  Cycle ({phase}): " + ", ".join(cycle["modules"]))
            for edge in witness["edges"]:
                print(f"    {edge['source']} -> {edge['target']} at "
                      f"{json.dumps(edge['path'])}:{edge['line']} ({edge['phase']})")
        if "layer_graph" in report:
            layers = report["layer_graph"]
            print(f"  Unassigned modules: {layers['unassigned_modules']}")
            for layer in layers["layers"]:
                print(f"  Layer {layer['name']}: {layer['modules']} modules, "
                      f"fan-in {layer['fan_in']}, fan-out {layer['fan_out']}")
            for dependency in layers["dependencies"]:
                print(f"    {dependency['source']} -> {dependency['target']} "
                      f"({dependency['import_sites']} sites)")
            for cycle in layers["cycles"]:
                print("  Layer cycle (aggregated imports): " + ", ".join(cycle["layers"]))
                for edge in cycle["witness"]:
                    print(f"    {edge['source']} -> {edge['target']} at "
                          f"{json.dumps(edge['path'])}:{edge['line']}")
                corroboration = cycle["module_cycle"]
                if corroboration["status"] == "observed":
                    print(f"    Observed closed module chain ({corroboration['phase']}):")
                    for edge in corroboration["witness"]:
                        print(f"      {edge['source']} -> {edge['target']} at "
                              f"{json.dumps(edge['path'])}:{edge['line']} ({edge['phase']})")
                elif corroboration["status"] == "incomplete":
                    print("    Module corroboration is incomplete.")
                else:
                    print("    No closed module chain observed within these layers.")
        for edge in report["violations"]:
            print(f"  Layer violation {json.dumps(edge['path'])}:{edge['line']}: "
                  f"{edge['source']} -> {edge['target']} ({edge['phase']})")
        for rule in report["boundary_rules"]:
            via = "; allowed via: " + ", ".join(rule["allow_via"]) if "allow_via" in rule else ""
            if "allow_entry" in rule:
                via += "; public entries: " + ", ".join(rule["allow_entry"])
            print(f"  Boundary {rule['id']}: {rule['status']} ({rule['mode']}, {rule['phase']}{via})")
            for edge in rule["witness"]:
                print(f"    {edge['source']} -> {edge['target']} at "
                      f"{json.dumps(edge['path'])}:{edge['line']} ({edge['phase']})")
        for violation in report["coupling"]["violations"]:
            print(f"  Coupling violation {violation['module']} ({json.dumps(violation['path'])}): "
                  f"{violation['metric']} {violation['value']} > {violation['limit']}")
        reach = report["reachability"]
        if reach["evaluated"]:
            print("  Explicit roots: " + ", ".join(reach["roots"]))
            for module in reach["unreachable_candidates"]:
                print(f"  Not reached by modeled imports: {module['module']} ({json.dumps(module['path'])})")
        for error in report["errors"]:
            print(f"  INCOMPLETE {json.dumps(error['path'])}: {json.dumps(error['message'])}")
        print(report["scope"])
    if not report["complete"]:
        return 2
    failed_cycle = opts.fail_on_cycle and any(
        opts.fail_on_cycle == "any" or c["contains_module_scope_cycle"] for c in report["cycles"])
    failed_boundary = any(rule["status"] == "violation" for rule in report["boundary_rules"])
    return int(bool(failed_boundary or report["violations"] or report["coupling"]["violations"] or failed_cycle))
