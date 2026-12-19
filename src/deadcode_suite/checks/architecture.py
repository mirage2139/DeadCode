"""Detect cycles in a best-effort graph of project-local Python imports."""
import ast
from pathlib import PurePosixPath

from ..discovery import Source
from ..model import Finding, TraceStep
from .import_cycles import component_index, components, cycle_pairs


def analyze(sources: list[Source]):
    modules = {}
    for source in sources:
        parts = list(PurePosixPath(source.path).with_suffix("").parts)
        if parts[0] == "src":
            parts.pop(0)
        if parts and parts[-1] == "__init__":
            parts.pop()
        if parts and all(p.isidentifier() for p in parts):
            modules.setdefault(".".join(parts), []).append(source)
    unique = {name: items[0] for name, items in modules.items() if len(items) == 1}
    graph = {name: set() for name in unique}
    eager = {name: set() for name in unique}
    sites, eager_sites = {}, {}
    for name, source in unique.items():
        package = name.split(".") if source.path.endswith("/__init__.py") else name.split(".")[:-1]
        # Function-local imports need not run while importing a module.
        # Class bodies and conditional module bodies can execute at import time.
        pending = list(source.tree.body)
        startup = set()
        while pending:
            node = pending.pop()
            startup.add(id(node))
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
                pending.extend(ast.iter_child_nodes(node))
        for node in source.nodes:
            targets = []
            if isinstance(node, ast.Import):
                targets = [a.name for a in node.names]
            elif isinstance(node, ast.ImportFrom):
                if node.level:
                    if node.level > len(package):
                        continue
                    base = ".".join(package[:len(package) - node.level + 1])
                    if node.module:
                        base += "." + node.module
                else:
                    base = node.module or ""
                targets = [f"{base}.{a.name}" for a in node.names if f"{base}.{a.name}" in unique]
                if not targets or node.module:
                    targets.append(base)
            for target in targets:
                if target in unique and target != name:
                    pair = (name, target)
                    graph[name].add(target)
                    sites[pair] = min(sites.get(pair, node.lineno), node.lineno)
                    if id(node) in startup:
                        eager[name].add(target)
                        eager_sites[pair] = min(eager_sites.get(pair, node.lineno), node.lineno)

    eager_components = component_index(eager)
    for members in components(graph):
        # Keep the canonical finding path, classification and message stable.
        # The representative witness prefers an entirely module-scope cycle.
        eager_subset = next((eager_components[n] for n in members if n in eager_components), None)
        witness = cycle_pairs(eager_subset or members, eager if eager_subset else graph)
        trace = []
        for source, target in witness:
            pair = source, target
            phase = "Module-scope" if pair in eager_sites else "Function-local"
            trace.append(TraceStep(unique[source].path, eager_sites.get(pair, sites[pair]),
                                   f"{phase} import: {source} -> {target}"))
        anchor = members[0]
        if witness[0][0] == anchor:
            line = trace[0].line
        else:
            # The eager cycle can start elsewhere in the larger SCC. Locate
            # the stable primary module's first internal edge independently.
            linked = graph[anchor] & set(members)
            line = min(eager_sites.get((anchor, n), sites[anchor, n]) for n in linked)
        yield Finding("DC601", "architecture", "medium" if eager_subset else "low",
                      unique[anchor].path, line,
                      ("Potential import cycle among: " if eager_subset
                       else "Potential deferred import cycle among: ") + ", ".join(members),
                      "Review dependencies and extract shared interfaces if appropriate.", "medium", tuple(trace))
