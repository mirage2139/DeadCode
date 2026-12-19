"""Opt-in, offline architecture preview for explicit project-local Python imports."""
from __future__ import annotations

import ast
from collections import defaultdict, deque
from dataclasses import asdict, dataclass
from itertools import islice
from pathlib import Path, PurePosixPath

from .architecture_policy import check_boundaries, read_boundaries
from .architecture_typing import has_type_checking_mutation, type_checking_branches

from deadcode_suite.config import Config
from deadcode_suite.discovery import Source, discover
from deadcode_suite.model import ScanError


@dataclass(frozen=True, order=True)
class Edge:
    source: str
    target: str
    path: str
    line: int
    phase: str


def _module(path: str, anchor: tuple[str, ...] | None = None) -> str:
    parts = list(PurePosixPath(path).with_suffix("").parts)
    if anchor is not None:
        parts = parts[len(anchor):]
    elif parts[:1] == ["src"]:
        parts.pop(0)
    if parts[-1:] == ["__init__"]:
        parts.pop()
    return ".".join(parts) if all(part.isidentifier() for part in parts) else ""


def _source_roots(root, values):
    if isinstance(values, str):
        raise ValueError("source_roots must be a sequence of repository-relative directories")
    try:
        values = tuple(islice(values, 33))
    except TypeError as exc:
        raise ValueError("source_roots must be a sequence of repository-relative directories") from exc
    if len(values) > 32:
        raise ValueError("at most 32 source roots are supported")
    selected = {}
    for value in values:
        if (not isinstance(value, str) or not 1 <= len(value) <= 512
                or ":" in value or "\\" in value or any(ord(c) < 32 or ord(c) == 127 for c in value)):
            raise ValueError("source roots must be repository-relative slash-separated directories")
        parts = () if value == "." else tuple(value.split("/"))
        if any(part in {"", ".", ".."} for part in parts):
            raise ValueError("source roots must be canonical repository-relative directories")
        if parts in selected or any(parts[:len(other)] == other or other[:len(parts)] == parts for other in selected):
            raise ValueError("source roots cannot repeat or overlap")
        path = root
        for part in parts:
            path /= part
            if (path.is_symlink() or getattr(path, "is_junction", lambda: False)() or not path.is_dir()):
                raise ValueError("source root must pass through existing non-symlink directories")
        selected[parts] = value
    return selected


def _local_typing_at_import_roots(root, declared):
    # Discovery may exclude or fail to parse a local shadow; a successful
    # index is not necessary to know that stdlib binding is uncertain.
    import_roots = (root.joinpath(*parts) for parts in declared) if declared else (root, root / "src")
    return any(path.exists() or path.is_symlink() for anchor in import_roots
               for path in (anchor / "typing.py", anchor / "typing" / "__init__.py"))


def _masked_ancestor(name, anchor, indexed, anchors):
    parts = name.split(".")
    for end in range(1, len(parts)):
        parent = ".".join(parts[:end])
        candidates = indexed.get(parent, ())
        if len(candidates) > 1:
            return parent
        if candidates:
            (src,) = candidates
            # A regular package fixes its own directory; unlike namespace
            # packages, its descendants cannot be supplied by another root.
            if anchors[src.path] != anchor or not src.path.endswith("/__init__.py"):
                return parent
    return None


def _imports(source: Source, typing_branches):
    pending = [(source.tree, "module-scope", None)]
    while pending:
        node, phase, guard = pending.pop()
        guard = typing_branches.get(id(node), guard)
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            yield node, phase, guard
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            phase = "function-local"
        pending.extend((child, phase, guard) for child in ast.iter_child_nodes(node))


def _targets(node, package, names, source_name):
    if isinstance(node, ast.Import):
        return {alias.name for alias in node.names}
    base = node.module or ""
    if node.level:
        if node.level > len(package):
            return set()
        base = ".".join([*package[:len(package) + 1 - node.level], *([base] if base else [])])
    children = {f"{base}.{alias.name}" for alias in node.names}
    # Explicit base module + any identifiable child imported from it. For
    # "from . import x" the implicit anchor is not itself an import of self.
    matched = children & names
    include_base = node.module or (base != source_name and (children - matched))
    return matched | ({base} if include_base else set())


def _components(graph):
    """Iterative Kosaraju, including true self-loops, without recursion limits."""
    reverse = {name: set() for name in graph}
    for source, targets in graph.items():
        for target in targets:
            reverse[target].add(source)
    order, seen = [], set()
    for start in graph:
        if start in seen:
            continue
        pending = [(start, False)]
        while pending:
            name, finished = pending.pop()
            if finished:
                order.append(name)
            elif name not in seen:
                seen.add(name)
                pending.append((name, True))
                pending.extend((other, False) for other in graph[name] if other not in seen)
    seen.clear()
    result = []
    for start in reversed(order):
        if start in seen:
            continue
        members, pending = [], [start]
        seen.add(start)
        while pending:
            name = pending.pop()
            members.append(name)
            for other in reverse[name]:
                if other not in seen:
                    seen.add(other)
                    pending.append(other)
        if len(members) > 1 or start in graph[start]:
            result.append(tuple(sorted(members)))
    return sorted(result)


def _layers(layers):
    if isinstance(layers, str):
        raise ValueError("layers must be a sequence of dotted module prefixes")
    result = tuple(layers)
    if (not all(isinstance(prefix, str) and all(p.isidentifier() for p in prefix.split("."))
                for prefix in result) or len(set(result)) != len(result) or (result and len(result) < 2)):
        raise ValueError("layers must contain at least two distinct dotted module prefixes")
    return result


def _cycle_witness(component, graph, sites):
    """Choose one deterministic simple cycle made exclusively of observed edges."""
    start = component[0]
    members = set(component)
    if len(members) == 1:
        return [asdict(sites[start, start])]
    first = min((graph[start] & members) - {start})
    predecessors = {first: start}
    queue = deque([first])
    while queue:
        node = queue.popleft()
        if start in graph[node]:
            path = [(node, start)]
            while node != start:
                before = predecessors[node]
                path.append((before, node))
                node = before
            return [asdict(sites[pair]) for pair in reversed(path)]
        for candidate in sorted(graph[node] & members):
            if candidate not in predecessors:
                predecessors[candidate] = node
                queue.append(candidate)
    raise AssertionError("a strongly connected component must contain a cycle")


def _root_modules(roots):
    if isinstance(roots, str):
        raise ValueError("roots must be a sequence of dotted module names")
    candidates = tuple(roots)
    if not all(isinstance(name, str) and all(part.isidentifier() for part in name.split("."))
               for name in candidates):
        raise ValueError("roots must be a sequence of dotted module names")
    return sorted(set(candidates))


def _reachable_from(graph, modules, roots):
    # Possible reachability includes every direct edge (including lazy imports)
    # and known enclosing package initializers. The latter are deliberately
    # not explicit architecture edges, layer violations, or coupling inputs.
    reached = set(roots)
    pending = list(roots)
    while pending:
        source = pending.pop()
        targets = set(graph[source])
        parts = source.split(".")
        for end in range(1, len(parts)):
            parent = ".".join(parts[:end])
            if parent in modules and modules[parent].path.endswith("/__init__.py"):
                targets.add(parent)
        for target in targets - reached:
            reached.add(target)
            pending.append(target)
    return reached


def _coupling(graph, modules, max_fan_in, max_fan_out):
    incoming = dict.fromkeys(graph, 0)
    outgoing = {}
    for source, targets in graph.items():
        neighbors = targets - {source}
        outgoing[source] = len(neighbors)
        for target in neighbors:
            incoming[target] += 1
    counts, violations = [], []
    limits = {"fan_in": max_fan_in, "fan_out": max_fan_out}
    for name in sorted(graph):
        row = {"module": name, "path": modules[name].path,
               "fan_in": incoming[name], "fan_out": outgoing[name]}
        counts.append(row)
        for metric, maximum in limits.items():
            if maximum is not None and row[metric] > maximum:
                violations.append({"module": name, "path": row["path"], "metric": metric,
                                   "value": row[metric], "limit": maximum})
    return {"limits": limits, "modules": counts, "violations": violations}


def architecture_report(path: str | Path, *, layers=(), roots=(),
                        max_fan_in: int | None = None, max_fan_out: int | None = None,
                        policy_file: str | Path | None = None, source_roots=(),
                        exclude_type_checking_imports: bool = False) -> dict:
    """Return a versioned evidence report; never import or execute the project.

    Ordered layer prefixes run high to low. The longest matching prefix wins;
    edges from a lower layer to a higher layer violate the declared order.
    Opt into reachability by naming roots and coupling gates by setting maxima.
    Explicit source roots name disjoint import directories relative to the project.
    The optional type-checking filter preserves removed import sites separately.
    """
    if type(exclude_type_checking_imports) is not bool:
        raise ValueError("exclude_type_checking_imports must be a boolean")
    rules = read_boundaries(policy_file) if policy_file is not None else ()
    layers = _layers(layers)
    roots = _root_modules(roots)
    for name, value in (("max_fan_in", max_fan_in), ("max_fan_out", max_fan_out)):
        if value is not None and (type(value) is not int or value < 0):
            raise ValueError(f"{name} must be a non-negative integer")
    root = Path(path)
    if not root.is_dir():
        raise ValueError("architecture target must be an existing directory")
    declared = _source_roots(root, source_roots)
    sources, errors = discover(root, Config.from_root(root), scan_dirs=frozenset(declared) if declared else None)
    indexed = defaultdict(list)
    anchors = {}
    skipped = []
    for src in sources:
        parts = PurePosixPath(src.path).parts
        anchor = next((parts[:i] for i in range(len(parts)) if parts[:i] in declared), None)
        name = _module(src.path, anchor)
        if name:
            indexed[name].append(src)
            anchors[src.path] = anchor
        else:
            skipped.append(src.path)
    for anchor in declared.keys() - set(anchors.values()):
        errors.append(ScanError(declared[anchor], "source root has no indexed Python modules"))
    unique = {n: items[0] for n, items in indexed.items() if len(items) == 1}
    for name in sorted(indexed.keys() - unique.keys()):
        for src in indexed[name]:
            errors.append(ScanError(src.path, f"ambiguous local module: {name}"))
    if declared:
        for name, src in list(unique.items()):
            masked = _masked_ancestor(name, anchors[src.path], indexed, anchors)
            if masked:
                errors.append(ScanError(src.path, f"module may be masked by non-namespace ancestor: {masked}"))
                del unique[name]
    names = set(unique)
    edges, excluded = set(), set()
    # Local or ambiguous typing modules are not assumed to be the standard library.
    typing_skip_reason = None
    if exclude_type_checking_imports:
        if (_local_typing_at_import_roots(root, declared)
                or any(name == "typing" or name.startswith("typing.") for name in indexed)):
            typing_skip_reason = "typing is local or ambiguous"
        elif any(has_type_checking_mutation(src.tree) for src in sources):
            typing_skip_reason = "a source can explicitly mutate TYPE_CHECKING"
    detect_type_only = exclude_type_checking_imports and typing_skip_reason is None
    for name, src in unique.items():
        parts = name.split(".")
        package = parts if src.path.endswith("/__init__.py") else parts[:-1]
        typing_branches = type_checking_branches(name, src) if detect_type_only else {}
        for node, phase, guard in _imports(src, typing_branches):
            for target in _targets(node, package, names, name) & names:
                edge = Edge(name, target, src.path, node.lineno, phase)
                if guard is None:
                    edges.add(edge)
                else:
                    excluded.add((edge, guard))
    graph, module_scope = ({name: set() for name in names} for _ in range(2))
    owners = {}
    for name in names:
        parts = name.split(".")
        owners[name] = next((p for end in range(len(parts), 0, -1)
                             if (p := ".".join(parts[:end])) in layers), None)
    rank = {layer: index for index, layer in enumerate(layers)}
    for layer in sorted(set(layers) - set(owners.values())):
        errors.append(ScanError(".", f"no indexed modules assigned to layer: {layer}"))
    violations, sites, eager_sites = [], {}, {}
    ordered_edges = sorted(edges)
    for edge in ordered_edges:
        pair = edge.source, edge.target
        sites.setdefault(pair, edge)
        graph[edge.source].add(edge.target)
        if edge.phase == "module-scope":
            module_scope[edge.source].add(edge.target)
            eager_sites.setdefault(pair, edge)
        a, b = owners[edge.source], owners[edge.target]
        if a is not None and b is not None and rank[a] > rank[b]:
            violations.append({**asdict(edge), "source_layer": a, "target_layer": b})
    eager_components = {name: component for component in _components(module_scope)
                        for name in component}
    sites.update(eager_sites)  # Prefer module-scope evidence when both phases exist.
    boundary_rules, boundary_errors = check_boundaries(rules, graph, module_scope, sites, eager_sites)
    errors.extend(ScanError(".", message) for message in boundary_errors)
    cycles, witnesses = [], []
    for members in _components(graph):
        eager = next((eager_components[n] for n in members if n in eager_components), None)
        cycles.append({"modules": list(members), "contains_module_scope_cycle": eager is not None})
        witnesses.append({"component_index": len(cycles) - 1,
                          "edges": _cycle_witness(eager or members, module_scope if eager else graph,
                                                  eager_sites if eager else sites)})
    for name in sorted(set(roots) - names):
        errors.append(ScanError(".", f"root is not an unambiguous indexed module: {name}"))
    evaluated = bool(roots) and not errors
    reachable = _reachable_from(graph, unique, roots) if evaluated else set()
    reachability = {"roots": roots, "evaluated": evaluated, "reachable_modules": sorted(reachable),
                    "unreachable_candidates": [{"module": n, "path": unique[n].path}
                                               for n in sorted(names - reachable)] if evaluated else []}
    result = {
        "schema_version": 1, "preview": "architecture", "complete": not errors,
        "modules": [{"name": n, "path": unique[n].path, "layer": owners[n]} for n in sorted(names)],
        "edges": [asdict(edge) for edge in ordered_edges], "cycles": cycles,
        "cycle_witnesses": witnesses, "reachability": reachability,
        "coupling": _coupling(graph, unique, max_fan_in, max_fan_out),
        "source_roots": sorted(declared.values()), "boundary_rules": boundary_rules,
        "layers_high_to_low": list(layers), "violations": violations,
        "unmapped_paths": sorted(skipped),
        "errors": [asdict(e) for e in sorted(errors, key=lambda e: (e.path, e.message))],
        "scope": "Explicit local imports only; dynamic/external imports, runtime conditions and "
                 "implicit package initialization are not modeled. Cycles do not prove runtime failure.",
    }

    if exclude_type_checking_imports:
        result["excluded_type_checking_imports"] = [
            {**asdict(edge), "guard_line": guard} for edge, guard in sorted(excluded)]
        result["scope"] += (
            " Supported top-level typing.TYPE_CHECKING arms are omitted from this graph "
            "and listed separately; this is not full runtime resolution."
            if detect_type_only else f" Type-checking filtering was disabled because {typing_skip_reason}.")
    return result
