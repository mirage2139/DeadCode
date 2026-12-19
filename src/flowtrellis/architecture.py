"""Opt-in, offline architecture preview for explicit project-local Python imports."""
from __future__ import annotations

import ast
from collections import defaultdict
from dataclasses import asdict, dataclass
from pathlib import Path, PurePosixPath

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


def _module(path: str) -> str:
    parts = list(PurePosixPath(path).with_suffix("").parts)
    if parts[:1] == ["src"]:
        parts.pop(0)
    if parts[-1:] == ["__init__"]:
        parts.pop()
    return ".".join(parts) if all(part.isidentifier() for part in parts) else ""


def _imports(source: Source):
    pending = [(source.tree, "module-scope")]
    while pending:
        node, phase = pending.pop()
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            yield node, phase
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            phase = "function-local"
        pending.extend((child, phase) for child in ast.iter_child_nodes(node))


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


def architecture_report(path: str | Path, *, layers=()) -> dict:
    """Return a versioned evidence report; never import or execute the project.

    Ordered layer prefixes run high to low. The longest matching prefix wins;
    edges from a lower layer to a higher layer violate the declared order.
    """
    layers = _layers(layers)
    root = Path(path)
    if not root.is_dir():
        raise ValueError("architecture target must be an existing directory")
    sources, errors = discover(root, Config.from_root(root))
    indexed = defaultdict(list)
    skipped = []
    for src in sources:
        name = _module(src.path)
        if name:
            indexed[name].append(src)
        else:
            skipped.append(src.path)
    unique = {n: items[0] for n, items in indexed.items() if len(items) == 1}
    for name in sorted(indexed.keys() - unique.keys()):
        for src in indexed[name]:
            errors.append(ScanError(src.path, f"ambiguous local module: {name}"))
    names = set(unique)
    edges = set()
    for name, src in unique.items():
        parts = name.split(".")
        package = parts if src.path.endswith("/__init__.py") else parts[:-1]
        for node, phase in _imports(src):
            for target in _targets(node, package, names, name) & names:
                edges.add(Edge(name, target, src.path, node.lineno, phase))
    graph, module_scope = ({name: set() for name in names} for _ in range(2))
    owners = {}
    for name in names:
        parts = name.split(".")
        owners[name] = next((p for end in range(len(parts), 0, -1)
                             if (p := ".".join(parts[:end])) in layers), None)
    rank = {layer: index for index, layer in enumerate(layers)}
    for layer in sorted(set(layers) - set(owners.values())):
        errors.append(ScanError(".", f"no indexed modules assigned to layer: {layer}"))
    violations = []
    for edge in sorted(edges):
        graph[edge.source].add(edge.target)
        if edge.phase == "module-scope":
            module_scope[edge.source].add(edge.target)
        a, b = owners[edge.source], owners[edge.target]
        if a is not None and b is not None and rank[a] > rank[b]:
            violations.append({**asdict(edge), "source_layer": a, "target_layer": b})
    eager_members = {name for component in _components(module_scope) for name in component}
    cycles = [{"modules": list(members),
               "contains_module_scope_cycle": any(n in eager_members for n in members)}
              for members in _components(graph)]
    return {
        "schema_version": 1, "preview": "architecture", "complete": not errors,
        "modules": [{"name": n, "path": unique[n].path, "layer": owners[n]} for n in sorted(names)],
        "edges": [asdict(edge) for edge in sorted(edges)], "cycles": cycles,
        "layers_high_to_low": list(layers), "violations": violations,
        "unmapped_paths": sorted(skipped),
        "errors": [asdict(e) for e in sorted(errors, key=lambda e: (e.path, e.message))],
        "scope": "Explicit local imports only; dynamic/external imports, runtime conditions and "
                 "implicit package initialization are not modeled. Cycles do not prove runtime failure.",
    }
