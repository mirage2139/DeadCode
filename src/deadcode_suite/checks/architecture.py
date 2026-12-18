"""Detect cycles in a best-effort graph of project-local Python imports."""
import ast
from pathlib import PurePosixPath

from ..discovery import Source
from ..model import Finding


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
                    graph[name].add(target)
                    if id(node) in startup:
                        eager[name].add(target)

    # Iterative Kosaraju: one finding per strongly connected component.
    seen, order = set(), []
    for start in sorted(graph):
        if start in seen:
            continue
        stack = [(start, False)]
        while stack:
            name, finished = stack.pop()
            if finished:
                order.append(name)
            elif name not in seen:
                seen.add(name)
                stack.append((name, True))
                stack.extend((n, False) for n in sorted(graph[name], reverse=True) if n not in seen)
    reverse = {name: set() for name in graph}
    for name, targets in graph.items():
        for target in targets:
            reverse[target].add(name)
    seen.clear()
    for start in reversed(order):
        if start in seen:
            continue
        component, stack = [], [start]
        while stack:
            name = stack.pop()
            if name in seen:
                continue
            seen.add(name)
            component.append(name)
            stack.extend(reverse[name] - seen)
        if len(component) > 1:
            members = sorted(component)
            # Topological elimination on startup edges within this component.
            remaining = set(members)
            while remaining:
                leaves = {n for n in remaining if not eager[n] & remaining}
                if not leaves:
                    break
                remaining -= leaves
            yield Finding("DC601", "architecture", "medium" if remaining else "low", unique[members[0]].path, 1,
                          ("Potential import cycle among: " if remaining else "Potential deferred import cycle among: ") + ", ".join(members),
                          "Review dependencies and extract shared interfaces if appropriate.", "medium")
