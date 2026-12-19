"""Optional, isolated differential test against Grimp's public Python API."""
import argparse
from dataclasses import asdict
from importlib.machinery import PathFinder
from importlib.metadata import version
from importlib.util import find_spec
import json
from pathlib import Path
import subprocess
import sys
import tempfile
from types import ModuleType


GRIMP_VERSION = "3.21"
WORKER = "--internal-grimp-worker"


def _prepared_package_context(roots):
    package_parts = {name: tuple(name.split(".")) for name in sorted(roots)}
    if not package_parts or any(not 1 <= len(parts) <= 2 or not all(p.isidentifier() for p in parts)
                                for parts in package_parts.values()):
        raise ValueError("Grimp inputs must name top-level packages or one-level namespace portions")
    top_levels = {parts[0] for parts in package_parts.values()}
    if any(name.split(".")[0] in top_levels for name in sys.modules):
        raise ValueError("Grimp inputs must be unloaded packages")
    sys.path[:0] = [roots[name] for name in package_parts]
    namespace_parents = {}
    for parent in sorted(top_levels):
        portion_roots = sorted({roots[name] for name, parts in package_parts.items()
                                if len(parts) == 2 and parts[0] == parent})
        if not portion_roots:
            continue
        if parent in package_parts:
            raise ValueError("a namespace parent cannot also be a regular package input")
        spec = PathFinder.find_spec(parent, portion_roots)
        expected = {Path(anchor, parent).resolve() for anchor in portion_roots}
        if (spec is None or spec.origin is not None or spec.loader is not None
                or spec.submodule_search_locations is None
                or {Path(loc).resolve() for loc in spec.submodule_search_locations} != expected):
            raise ValueError("expected only prepared implicit namespace parents, not executable initializers")
        # A dotted find_spec imports its parent if absent. Install a metadata-
        # only namespace shell with precisely these prepared paths; no external
        # site-package portion or package initializer can supply this parent.
        namespace = ModuleType(parent)
        namespace.__path__ = tuple(sorted(str(path) for path in expected))
        spec.submodule_search_locations = list(namespace.__path__)
        namespace.__spec__ = spec
        sys.modules[parent] = namespace
        namespace_parents[parent] = namespace
    for name, parts in package_parts.items():
        expected = Path(roots[name], *parts, "__init__.py").resolve()
        spec = find_spec(name)
        if not spec or not spec.origin or Path(spec.origin).resolve() != expected:
            raise ValueError("Grimp must analyze the prepared source files, not installed targets")
    return top_levels, namespace_parents


def grimp_reference(job):
    """Run only in the isolated worker, with exact prepared package roots."""
    if version("grimp") != GRIMP_VERSION:
        raise ValueError(f"Grimp {GRIMP_VERSION} is required")
    import grimp

    roots = job["roots"]
    top_levels, namespace_parents = _prepared_package_context(roots)
    graph = grimp.build_graph(*sorted(roots), include_external_packages=False, cache_dir=None,
                              exclude_type_checking_imports=job.get("exclude_type_checking_imports", False))
    if any(name.split(".")[0] in top_levels
           and (name not in namespace_parents or module is not namespace_parents[name])
           for name, module in sys.modules.items()):
        raise ValueError("unexpected import of reference input code")
    modules = set(graph.modules)
    pairs = sorted((source, target) for source in modules
                   for target in graph.find_modules_directly_imported_by(source))
    sites = sorted({(source, target, row["line_number"]) for source, target in pairs
                    for row in graph.get_import_details(importer=source, imported=target)})

    # Reuse Grimp's traversal on its independently parsed graph. Construct a
    # filtered ImportGraph for exact gateway exclusions, not a local BFS.
    projections = {(): graph}
    lengths = {}
    for rule in job["rules"]:
        if rule["phase"] != "any":
            continue  # Grimp does not expose FlowTrellis' per-site import phase.
        gateways = tuple(rule["allow_via"]) + tuple(rule.get("allow_entry", ()))
        if set(gateways) - modules:
            raise ValueError("unknown Grimp gateway")
        if gateways not in projections:
            retained = modules - set(gateways)
            projected = grimp.ImportGraph()
            # Keep isolated package roots addressable for as_packages=True,
            # even when the initializer is itself a permitted entry.
            for name in sorted(modules):
                projected.add_module(name)
            for source, target in pairs:
                if source in retained and target in retained:
                    projected.add_import(importer=source, imported=target)
            projections[gateways] = projected
        chain = projections[gateways].find_shortest_chain(rule["source"], rule["target"], as_packages=True)
        length = len(chain) - 1 if chain else None
        lengths[rule["id"]] = length if rule["mode"] == "transitive" or length == 1 else None
    return {"modules": sorted(modules), "pairs": pairs, "sites": sites, "lengths": lengths}


def compare(native, reference):
    module_names = {m["name"] for m in native["modules"]}
    native_pairs = {(e["source"], e["target"]) for e in native["edges"]}
    native_sites = {(e["source"], e["target"], e["line"]) for e in native["edges"]}
    module_delta = _delta(module_names, set(reference["modules"]))
    pair_delta = _delta(native_pairs, set(map(tuple, reference["pairs"])))
    site_delta = _delta(native_sites, set(map(tuple, reference["sites"])))
    paths = []
    skipped = []
    actual_ids = set()
    for rule in native["boundary_rules"]:
        if rule["phase"] != "any":
            skipped.append(rule["id"])
            continue
        key = rule["id"]
        actual_ids.add(key)
        expected = len(rule["witness"]) if rule["status"] == "violation" else None
        observed = reference["lengths"].get(key)
        paths.append({"id": key, "flowtrellis_length": expected, "grimp_length": observed,
                      "match": key in reference["lengths"] and expected == observed
                      and rule["status"] in {"violation", "no-observed-path"}})
    passed = (native["complete"] and actual_ids == set(reference["lengths"]) and bool(paths)
              and all(c["match"] for c in paths)
              and not any(delta[k] for delta in (module_delta, pair_delta, site_delta)
                          for k in ("flowtrellis_only", "grimp_only")))
    return {"grimp_version": GRIMP_VERSION, "modules": module_delta, "import_pairs": pair_delta,
            "located_import_sites": site_delta, "boundary_paths": paths,
            "not_compared_phase_restricted": skipped, "passed": passed}


def _delta(native, reference):
    return {"shared": len(native & reference), "flowtrellis_only": sorted(native - reference),
            "grimp_only": sorted(reference - native)}


def run(root, *, exclude_type_checking_imports=False):
    # Load FlowTrellis in the parent only. Its core may already load a package
    # under test, which would otherwise let Grimp find the wrong import root.
    from architecture_external_sample import PACKAGES, POLICY, prepare
    from flowtrellis.architecture import architecture_report
    from flowtrellis.architecture_policy import read_boundaries

    for row in PACKAGES:
        prepare(root, *row)
    source_roots = tuple(row[3] for row in PACKAGES)
    native = architecture_report(root, policy_file=POLICY, source_roots=source_roots,
                                 exclude_type_checking_imports=exclude_type_checking_imports)
    job = {"roots": {name: str(root / prefix) for _, _, name, prefix in PACKAGES},
           "rules": [asdict(rule) for rule in read_boundaries(POLICY)],
           "exclude_type_checking_imports": exclude_type_checking_imports}
    result = compare(native, run_worker(job))
    if exclude_type_checking_imports:
        result["excluded_type_checking_imports"] = native["excluded_type_checking_imports"]
    return result


def run_worker(job):
    result = subprocess.run(
        [sys.executable, "-I", "-B", str(Path(__file__).resolve()), WORKER],
        input=json.dumps(job), capture_output=True, encoding="utf-8", timeout=45, check=False,
    )
    if result.returncode:
        raise ValueError(result.stderr.strip()[:500] or "Grimp reference worker failed")
    return json.loads(result.stdout)


def main(argv=None):
    args = list(sys.argv[1:] if argv is None else argv)
    if args == [WORKER]:
        try:
            print(json.dumps(grimp_reference(json.load(sys.stdin))))
        except (ImportError, OSError, ValueError) as exc:
            print(str(exc), file=sys.stderr)
            return 2
        return 0
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exclude-type-checking-imports", action="store_true",
                        help="also configure Grimp to exclude type-checking imports in the pinned sample")
    opts = parser.parse_args(args)
    try:
        with tempfile.TemporaryDirectory(prefix="flowtrellis-grimp-") as tmp:
            result = run(Path(tmp), exclude_type_checking_imports=opts.exclude_type_checking_imports)
    except (ImportError, OSError, ValueError, subprocess.TimeoutExpired) as exc:
        print(str(exc), file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2))
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
