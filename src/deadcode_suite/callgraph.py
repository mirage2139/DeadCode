"""Best-effort graph of project-local module-level functions, without importing code."""
import ast
from collections import Counter
from dataclasses import asdict, dataclass
from pathlib import PurePosixPath
import symtable

from .discovery import Source
from .model import Finding, ScanError


@dataclass(frozen=True)
class Function:
    id: str
    path: str
    line: int


@dataclass(frozen=True, order=True)
class Edge:
    caller: str
    callee: str
    kind: str


@dataclass(frozen=True)
class CallGraph:
    functions: tuple[Function, ...]
    edges: tuple[Edge, ...]
    roots: tuple[str, ...]
    reachable: tuple[str, ...]
    unreachable: tuple[str, ...]
    unresolved_calls: int
    coverage_notes: tuple[str, ...]
    errors: tuple[ScanError, ...] = ()

    def to_dict(self):
        return {
            "functions": [asdict(f) for f in self.functions],
            "edges": [asdict(e) for e in self.edges],
            "roots": list(self.roots),
            "reachable": list(self.reachable),
            "unreachable": list(self.unreachable),
            "unresolved_calls": self.unresolved_calls,
            "coverage_notes": list(self.coverage_notes),
            "errors": [asdict(error) for error in self.errors],
        }


def module_name(path: str) -> str:
    parts = list(PurePosixPath(path).with_suffix("").parts)
    if parts and parts[0] == "src":
        parts.pop(0)
    if parts and parts[-1] == "__init__":
        parts.pop()
    return ".".join(parts) if parts and all(p.isidentifier() for p in parts) else ""


def lexical_nodes(body):
    """Walk current lexical body, not nested function/class bodies."""
    pending = list(reversed(body))
    while pending:
        node = pending.pop()
        yield node
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            # Annotations, defaults, decorators and class bases can execute now.
            fields = [child for key, value in ast.iter_fields(node) if key != "body"
                      for child in (value if isinstance(value, list) else [value])
                      if isinstance(child, ast.AST)]
            pending.extend(reversed(fields))
        elif not isinstance(node, (ast.Lambda, ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)):
            pending.extend(reversed(list(ast.iter_child_nodes(node))))


def import_base(name, source, node):
    if not node.level:
        return node.module or ""
    package = name.split(".") if PurePosixPath(source.path).name == "__init__.py" else name.split(".")[:-1]
    if node.level > len(package):
        return ""
    return ".".join(package[:len(package) - node.level + 1] + ([node.module] if node.module else []))


def global_bindings(name, source, functions):
    """Resolve unambiguous direct definitions and imports only."""
    candidates = {}
    counts = Counter()
    direct = {id(node) for node in source.tree.body}
    wildcard = False
    for node in lexical_nodes(source.tree.body):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            counts[node.name] += 1
            if id(node) in direct and f"{name}:{node.name}" in functions:
                candidates[node.name] = f"{name}.{node.name}"
        elif isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)):
            counts[node.id] += 1
        elif isinstance(node, (ast.ExceptHandler, ast.MatchAs, ast.MatchStar)) and node.name:
            counts[node.name] += 1
        elif isinstance(node, ast.MatchMapping) and node.rest:
            counts[node.rest] += 1
        elif isinstance(node, ast.Import):
            for item in node.names:
                key = item.asname or item.name.split(".")[0]
                counts[key] += 1
                if id(node) in direct:
                    candidates[key] = item.name if item.asname else key
        elif isinstance(node, ast.ImportFrom):
            base = import_base(name, source, node)
            for item in node.names:
                if item.name == "*":
                    wildcard = True
                    continue
                key = item.asname or item.name
                counts[key] += 1
                if base and id(node) in direct:
                    candidates[key] = f"{base}.{item.name}"
    return {} if wildcard else {k: v for k, v in candidates.items() if counts[k] == 1}


def resolve(node, bindings, scope, known):
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if not isinstance(node, ast.Name) or node.id not in bindings:
        return None
    if scope is not None:
        try:
            symbol = scope.lookup(node.id)
        except KeyError:
            return None
        if not symbol.is_global() or symbol.is_assigned():
            return None
    dotted = ".".join([bindings[node.id], *reversed(parts)])
    module, _, function = dotted.rpartition(".")
    target = f"{module}:{function}"
    return target if target in known else None


def build_graph(sources: list[Source], entry_points=()) -> CallGraph:
    grouped = {}
    notes = set()
    errors = []
    for source in sources:
        name = module_name(source.path)
        if name:
            grouped.setdefault(name, []).append(source)
        else:
            notes.add("Some paths could not be mapped to Python module names.")
    modules = {name: items[0] for name, items in grouped.items() if len(items) == 1}
    if len(modules) != len(grouped):
        notes.add("Ambiguous module names were skipped.")
    functions = {}
    for name, source in modules.items():
        definitions = [n for n in source.tree.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]
        duplicates = Counter(n.name for n in definitions)
        for node in definitions:
            if duplicates[node.name] != 1:
                notes.add("Repeated function definitions were skipped.")
                continue
            key = f"{name}:{node.name}"
            functions[key] = Function(key, source.path, node.lineno)

    roots = set(entry_points)
    unknown = roots - functions.keys()
    if unknown:
        raise ValueError(f"unknown graph entry points: {', '.join(sorted(unknown))}")
    edges = set()
    unresolved = 0

    def inspect(body, caller, bindings, scope):
        nonlocal unresolved
        items = list(lexical_nodes(body))
        direct_callees = {id(item.func) for item in items if isinstance(item, ast.Call)}
        for item in items:
            if isinstance(item, ast.Call):
                target = resolve(item.func, bindings, scope, functions)
                if target is None:
                    unresolved += 1
                    continue
                edges.add(Edge(caller, target, "call"))
                if caller.endswith(":<module>"):
                    roots.add(target)
            elif isinstance(item, (ast.Name, ast.Attribute)) and isinstance(item.ctx, ast.Load) and id(item) not in direct_callees:
                target = resolve(item, bindings, scope, functions)
                if target:
                    # Passing/storing a function can transfer control indirectly.
                    edges.add(Edge(caller, target, "reference"))
                    if caller.endswith(":<module>"):
                        roots.add(target)

    for name, source in modules.items():
        bindings = global_bindings(name, source, functions)
        try:
            table = symtable.symtable(source.text, source.path, "exec")
        except (SyntaxError, ValueError, RecursionError) as exc:
            notes.add("Some lexical scopes could not be resolved.")
            errors.append(ScanError(source.path, f"cannot build symbol table ({type(exc).__name__})"))
            continue
        scopes = {(child.get_name(), child.get_lineno()): child
                  for child in table.get_children() if child.get_type() == "function"}
        inspect(source.tree.body, f"{name}:<module>", bindings, None)
        for node in source.tree.body:
            if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == "__all__" for t in node.targets):
                if isinstance(node.value, (ast.List, ast.Tuple)):
                    roots.update(f"{name}:{v.value}" for v in node.value.elts
                                 if isinstance(v, ast.Constant) and isinstance(v.value, str)
                                 and f"{name}:{v.value}" in functions)
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            key = f"{name}:{node.name}"
            scope = scopes.get((node.name, node.lineno))
            if key not in functions or scope is None:
                continue
            if node.decorator_list:
                roots.add(key)
            inspect(node.body, key, bindings, scope)

    adjacency = {name: set() for name in functions}
    for edge in edges:
        if edge.caller in adjacency:
            adjacency[edge.caller].add(edge.callee)
    reachable = set()
    pending = sorted(roots)
    while pending:
        key = pending.pop()
        if key not in reachable:
            reachable.add(key)
            pending.extend(adjacency[key] - reachable)
    notes.add("Only module-level functions and simple global bindings are modeled; "
              "nested scopes, methods, dynamic dispatch and local imports can hide edges.")
    notes.add("Unresolved calls include external libraries and builtins; unreachable is relative to observed roots, not proof of dead code.")
    return CallGraph(tuple(functions[k] for k in sorted(functions)), tuple(sorted(edges)),
                     tuple(sorted(roots)), tuple(sorted(reachable)),
                     tuple(sorted(functions.keys() - reachable)), unresolved, tuple(sorted(notes)), tuple(errors))


def unreachable_findings(graph: CallGraph):
    unreachable = set(graph.unreachable)
    for function in graph.functions:
        if function.id in unreachable:
            yield Finding("DC108", "code", "low", function.path, function.line,
                          f"No modeled path from graph roots to {function.id}.",
                          "Verify entry points, callbacks and indirect calls before removing code.", "low")
