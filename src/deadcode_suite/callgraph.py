"""Best-effort graph of project-local module-level functions, without importing code."""
import ast
import builtins
from collections import Counter
from dataclasses import asdict, dataclass

from .discovery import Source
from .resolution import module_name, lexical_nodes, import_base, global_bindings, resolve, dotted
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
    builtin_calls: int = 0
    external_calls: int = 0
    dynamic_calls: int = 0
    constructor_calls: int = 0

    def to_dict(self):
        return {
            "functions": [asdict(f) for f in self.functions],
            "edges": [asdict(e) for e in self.edges],
            "roots": list(self.roots),
            "reachable": list(self.reachable),
            "unreachable": list(self.unreachable),
            "unresolved_calls": self.unresolved_calls,
            "call_classification": {"builtin": self.builtin_calls, "external": self.external_calls, "dynamic": self.dynamic_calls, "constructor_without_modeled_init": self.constructor_calls},
            "coverage_notes": list(self.coverage_notes),
            "errors": [asdict(error) for error in self.errors],
        }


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

    from .points import index_classes
    class_index = index_classes(sources)
    class_keys = {c.rsplit(".", 1)[0] + ":" + c.rsplit(".", 1)[1]: None for c in class_index.classes}
    for key, (source, method, _) in class_index.methods.items():
        functions[key] = Function(key, source.path, method.lineno)

    roots = set(entry_points)
    unknown = roots - functions.keys()
    if unknown:
        raise ValueError(f"unknown graph entry points: {', '.join(sorted(unknown))}")
    edges = set()
    unresolved = 0
    classifications = Counter()

    def inspect(body, caller, bindings, scope, method_owner=None):
        nonlocal unresolved
        from .flow import Builder, definitions, expressions, forward, join_sets
        from .points import site_type, site
        items = list(lexical_nodes(body))
        # A dedicated may-points-to pass annotates call sites with receiver types.
        # Direct/reference edges from the previous lexical pass remain intact.
        owner = method_owner[0] if method_owner else None
        class_id = method_owner[1] if method_owner else None
        if owner is None:
            owner = ast.Module(body=body, type_ignores=[])
        path = functions[caller].path if caller in functions else caller
        try:
            graph = Builder(path, caller, owner).build()
        except (ValueError, RecursionError):
            errors.append(ScanError(path, "call graph CFG budget exceeded"))
            return
        modeled = {}
        local_names = {}
        def names_of(node, state):
            parts = []
            while isinstance(node, ast.Attribute):
                parts.append(node.attr)
                node = node.value
            if isinstance(node, ast.Name):
                names = state.get("@import:" + node.id, frozenset())
                return {".".join([name, *reversed(parts)]) for name in names}
            return set()

        def call_refs(node, state):
            if isinstance(node, ast.Name):
                aliases = state.get("@function:" + node.id, frozenset())
            else:
                aliases = frozenset()
            direct = resolve(node, bindings, scope, functions)
            names = names_of(node, state)
            targets = {f"{n.rpartition('.')[0]}:{n.rpartition('.')[2]}" for n in names}
            return (targets | set(aliases) | ({direct} if direct else set())) & functions.keys()

        def refs(node, state):
            if isinstance(node, ast.Name):
                return state.get(node.id, frozenset())
            if isinstance(node, ast.Call):
                cls = dotted(node.func, bindings, scope, table)
                if cls in class_index.classes:
                    return frozenset({site(graph.path, node, cls)})
            return frozenset()

        def transfer(block, state):
            result = dict(state)
            stmt = block.ast_node
            for expr in expressions(block):
                for call in lexical_nodes([expr]):
                    if not isinstance(call, ast.Call):
                        continue
                    targets = call_refs(call.func, state)
                    local_names.setdefault(id(call), set()).update(names_of(call.func, state))
                    cls = dotted(call.func, bindings, scope, table)
                    if cls in class_index.classes:
                        target = class_index.method(cls, "__init__")
                        if target:
                            targets.add(target)
                    if isinstance(call.func, ast.Attribute):
                        for ref in refs(call.func.value, state):
                            target = class_index.method(site_type(ref), call.func.attr)
                            if target:
                                targets.add(target)
                    modeled.setdefault(id(call), set()).update(targets)
            for name in definitions(block):
                result.pop("@import:" + name, None)
                result.pop("@function:" + name, None)
                if isinstance(stmt, (ast.Assign, ast.AnnAssign)) and stmt.value is not None:
                    result[name] = refs(stmt.value, state)
                    aliases = call_refs(stmt.value, state)
                    if aliases:
                        result["@function:" + name] = frozenset(aliases)
                else:
                    result[name] = frozenset()
            if isinstance(stmt, (ast.Import, ast.ImportFrom)):
                base = import_base(module_name(source.path), source, stmt) if isinstance(stmt, ast.ImportFrom) else ""
                for item in stmt.names:
                    name = item.asname or (item.name.split(".")[0] if isinstance(stmt, ast.Import) else item.name)
                    qualified = base + "." + item.name if base else item.name if item.asname else name
                    if item.name != "*" and (isinstance(stmt, ast.Import) or base):
                        result["@import:" + name] = frozenset({qualified})
            if isinstance(stmt, ast.Delete):
                from .flow import target_names
                for target in stmt.targets:
                    for name in target_names(target):
                        result[name] = frozenset()
                        result.pop("@import:" + name, None)
                        result.pop("@function:" + name, None)
            return result
        initial = {}
        if class_id:
            receiver = (owner.args.posonlyargs + owner.args.args)[0].arg
            initial[receiver] = frozenset({class_id + "|receiver"})
        try:
            forward(graph, initial, transfer, join_sets)
        except (ValueError, RecursionError):
            errors.append(ScanError(graph.path, "call graph points-to budget exceeded"))
        direct_callees = {id(item.func) for item in items if isinstance(item, ast.Call)}
        for item in items:
            if isinstance(item, ast.Call):
                target = resolve(item.func, bindings, scope, functions)
                targets = modeled.get(id(item), set()) | ({target} if target else set())
                if not targets:
                    unresolved += 1
                    qualified_name = dotted(item.func, bindings, scope, table)
                    if qualified_name in class_index.classes:
                        classifications["constructor"] += 1
                    elif (qualified_name.startswith("builtins.") and hasattr(builtins, qualified_name.split(".")[-1])) or ("." not in qualified_name and hasattr(builtins, qualified_name)):
                        classifications["builtin"] += 1
                    elif local_names.get(id(item)) and all(not any(n == m or n.startswith(m + ".") for m in grouped) for n in local_names[id(item)]):
                        classifications["external"] += 1
                    elif qualified_name and any(v == qualified_name or qualified_name.startswith(v + ".") for v in bindings.values()) and not any(qualified_name == m or qualified_name.startswith(m + ".") for m in grouped):
                        classifications["external"] += 1
                    else:
                        classifications["dynamic"] += 1
                    continue
                for target in targets:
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
        bindings = global_bindings(name, source, {**functions, **class_keys})
        try:
            table = source.lexical_table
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
            inspect(node.body, key, bindings, scope, (node, None))
        class_scopes = {(child.get_name(), child.get_lineno()): child for child in table.get_children() if child.get_type() == "class"}
        for cls, (class_source, class_node) in class_index.classes.items():
            if class_source.path != source.path:
                continue
            cls_scope = class_scopes.get((class_node.name, class_node.lineno))
            if cls_scope is None:
                continue
            method_scopes = {(child.get_name(), child.get_lineno()): child for child in cls_scope.get_children()}
            for key, (_method_source, method, owner) in class_index.methods.items():
                if owner != cls:
                    continue
                scope = method_scopes.get((method.name, method.lineno))
                if scope is not None:
                    inspect(method.body, key, bindings, scope, (method, cls))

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
    notes.add("Module-level functions and selected instance methods use simple global bindings and local allocation-site aliases; "
              "selected local imports and callable aliases are modeled; nested scopes, higher-order dispatch and dynamic imports can hide edges.")
    notes.add("Legacy unresolved count includes builtins, imported external targets, constructors without modeled init and dynamic/unresolved calls; classifications are heuristic. Unreachable is relative to observed roots.")
    return CallGraph(tuple(functions[k] for k in sorted(functions)), tuple(sorted(edges)),
                     tuple(sorted(roots)), tuple(sorted(reachable)),
                     tuple(sorted(functions.keys() - reachable)), unresolved, tuple(sorted(notes)), tuple(errors),
                     classifications["builtin"], classifications["external"], classifications["dynamic"], classifications["constructor"])


def unreachable_findings(graph: CallGraph):
    unreachable = set(graph.unreachable)
    for function in graph.functions:
        if function.id in unreachable:
            yield Finding("DC108", "code", "low", function.path, function.line,
                          f"No modeled path from graph roots to {function.id}.",
                          "Verify entry points, callbacks and indirect calls before removing code.", "low")
