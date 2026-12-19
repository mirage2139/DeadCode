"""Best-effort graph of project-local module-level functions, without importing code."""
import ast
import builtins
from collections import Counter, defaultdict, deque
from dataclasses import asdict, dataclass

from .discovery import Source
from .resolution import module_name, lexical_nodes, import_base, global_bindings, resolve, dotted, scope_tables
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

    # Bounded context-insensitive may-type summaries. Local assignments still
    # kill previous bindings; fields are joined across instances of each class.
    incoming, returned, fields = defaultdict(set), defaultdict(set), defaultdict(set)
    owners = {}
    class_declarations = {id(node): cls for cls, (_, node) in class_index.classes.items()}
    tasks = []
    cfg_cache = {}
    item_cache = {}
    source_cfgs = {}
    readers = defaultdict(set)
    observed = {}
    changed = set()
    active = None

    def read(index, key):
        readers[index, key].add(active)
        return facts[index].get(key, ())

    def grow(index, key, values):
        if not values:
            return
        target = facts[index][key]
        before = len(target)
        target.update(values)
        if len(target) != before:
            changed.add((index, key))

    facts = {"incoming": incoming, "returned": returned, "fields": fields}

    roots = set(entry_points)
    edges = set()
    unresolved = 0
    classifications = Counter()

    def inspect(body, caller, bindings, scope, method_owner=None):
        nonlocal unresolved
        from .flow import Builder, definitions, expressions, forward, join_sets
        from .points import site_type, site, annotation_classes
        from .flow import parameters
        if caller not in item_cache:
            item_cache[caller] = list(lexical_nodes(body))
        items = item_cache[caller]
        # A dedicated may-points-to pass annotates call sites with receiver types.
        # Direct/reference edges from the previous lexical pass remain intact.
        owner = method_owner[0] if method_owner else None
        class_id = method_owner[1] if method_owner else None
        if owner is None:
            owner = source.tree
        path = functions[caller].path if caller in functions else caller
        try:
            if caller not in cfg_cache:
                if source.path not in source_cfgs:
                    try:
                        source_cfgs[source.path] = {id(g.owner): g for g in source.cfgs}
                    except (ValueError, RecursionError):
                        source_cfgs[source.path] = {}
                existing = source_cfgs[source.path].get(id(owner))
                cfg_cache[caller] = existing if existing is not None else Builder(path, caller, owner).build()
            graph = cfg_cache[caller]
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

        def class_name(node, state):
            local = names_of(node, state) & class_index.classes.keys()
            direct = dotted(node, bindings, scope, table)
            return local | ({direct} if direct in class_index.classes else set())

        def targets_of(call, state):
            targets = call_refs(call.func, state)
            classes = class_name(call.func, state)
            methods = set()
            if isinstance(call.func, ast.Attribute):
                methods = {class_index.method(site_type(ref), call.func.attr)
                           for ref in refs(call.func.value, state)} - {None}
            constructors = {class_index.method(cls, "__init__") for cls in classes} - {None}
            return targets | methods | constructors, methods, constructors, classes

        def refs(node, state):
            if isinstance(node, ast.Name):
                return state.get(node.id, frozenset())
            if isinstance(node, ast.Await):
                return refs(node.value, state)
            if isinstance(node, ast.Attribute):
                return frozenset(r for base in refs(node.value, state)
                                 for r in read("fields", (site_type(base), node.attr)))
            if isinstance(node, ast.IfExp):
                return refs(node.body, state) | refs(node.orelse, state)
            if isinstance(node, ast.Call):
                targets, _, _, classes = targets_of(node, state)
                return frozenset({site(graph.path, node, cls) for cls in classes} |
                                 {r for t in targets for r in read("returned", t)})
            return frozenset()

        def propagate(call, state, targets, methods, constructors, classes):
            for target in targets:
                callee = owners.get(target)
                if callee is None:
                    continue
                params = [a.arg for a in (*callee.args.posonlyargs, *callee.args.args)]
                actual = [refs(a, state) for a in call.args]
                if target in methods:
                    actual.insert(0, refs(call.func.value, state))
                elif target in constructors:
                    actual.insert(0, frozenset(site(graph.path, call, cls) for cls in classes))
                for param, values in zip(params, actual):
                    grow("incoming", (target, param), values)
                for keyword in call.keywords:
                    if keyword.arg:
                        grow("incoming", (target, keyword.arg), refs(keyword.value, state))

        def context_key(stmt):
            return "@context:" + str(id(stmt.items[0]))

        def record_context(caller, target):
            edges.add(Edge(caller, target, "call"))
            if caller.endswith(":<module>"):
                roots.add(target)

        def context_refs(stmt, state):
            value = stmt.items[0].context_expr
            if (isinstance(value, ast.Call) and len(value.args) == 1
                    and dotted(value.func, bindings, scope, table) in {"contextlib.closing", "contextlib.aclosing"}):
                return refs(value.args[0], state)
            method = "__aenter__" if isinstance(stmt, ast.AsyncWith) else "__enter__"
            targets = {class_index.method(site_type(ref), method) for ref in refs(value, state)} - {None}
            for target in targets:
                params = parameters(owners[target])
                if params:
                    grow("incoming", (target, params[0]), refs(value, state))
                record_context(caller, target)
            return frozenset(r for target in targets for r in read("returned", target))

        def transfer(block, state):
            result = dict(state)
            stmt = block.ast_node
            for expr in expressions(block):
                for call in lexical_nodes([expr]):
                    if not isinstance(call, ast.Call):
                        continue
                    targets, methods, constructors, classes = targets_of(call, state)
                    local_names.setdefault(id(call), set()).update(names_of(call.func, state))
                    propagate(call, state, targets, methods, constructors, classes)
                    modeled.setdefault(id(call), set()).update(targets)
            if block.kind == "with-enter":
                result[context_key(stmt)] = refs(stmt.items[0].context_expr, state)
            elif block.kind == "with-exit":
                method = "__aexit__" if isinstance(stmt, ast.AsyncWith) else "__exit__"
                for ref in state.get(context_key(stmt), ()):
                    target = class_index.method(site_type(ref), method)
                    if target:
                        record_context(caller, target)
            if isinstance(stmt, ast.Return):
                grow("returned", caller, refs(stmt.value, state))
            if isinstance(stmt, (ast.Assign, ast.AnnAssign)) and stmt.value is not None:
                for target in stmt.targets if isinstance(stmt, ast.Assign) else [stmt.target]:
                    if isinstance(target, ast.Attribute):
                        for ref in refs(target.value, state):
                            grow("fields", (site_type(ref), target.attr), refs(stmt.value, state))
            for name in definitions(block):
                result.pop("@import:" + name, None)
                result.pop("@function:" + name, None)
                if isinstance(stmt, (ast.Assign, ast.AnnAssign)) and stmt.value is not None:
                    result[name] = refs(stmt.value, state)
                    aliases = call_refs(stmt.value, state)
                    if aliases:
                        result["@function:" + name] = frozenset(aliases)
                elif block.kind == "with-enter":
                    result[name] = context_refs(stmt, state)
                elif isinstance(stmt, ast.ClassDef) and id(stmt) in class_declarations:
                    result[name] = frozenset()
                    result["@import:" + name] = frozenset({class_declarations[id(stmt)]})
                elif isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    result[name] = frozenset()
                    key = caller + "." + stmt.name
                    if key in functions:
                        result["@function:" + name] = frozenset({key})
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
        initial = {name: frozenset(read("incoming", (caller, name))) for name in parameters(owner)}
        if isinstance(owner, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for arg in (*owner.args.posonlyargs, *owner.args.args, *owner.args.kwonlyargs):
                initial[arg.arg] |= frozenset(c + "|annotation" for c in annotation_classes(arg.annotation, bindings, class_index))
        if class_id:
            receiver = (owner.args.posonlyargs + owner.args.args)[0].arg
            initial[receiver] |= frozenset({class_id + "|receiver"})
        def narrow(block, edge, state):
            stmt = block.ast_node
            if edge not in {"true", "false"} or not isinstance(stmt, (ast.If, ast.While)):
                return state
            test = stmt.test
            if not (isinstance(test, ast.Call) and len(test.args) == 2 and not test.keywords
                    and isinstance(test.args[0], ast.Name)
                    and dotted(test.func, bindings, scope, table) in {"isinstance", "builtins.isinstance"}):
                return state
            wanted = class_name(test.args[1], state)
            name = test.args[0].id
            if not wanted or not state.get(name):
                return state
            known = state[name]
            narrowed = frozenset(ref for ref in known if
                                 bool(wanted.intersection(class_index.mro.get(site_type(ref), ()))) == (edge == "true"))
            return dict(state, **{name: narrowed})

        try:
            forward(graph, initial, transfer, join_sets, edge_transfer=narrow)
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
        tasks.append((source, table, source.tree.body, f"{name}:<module>", bindings, None, None))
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
            owners[key] = node
            tasks.append((source, table, node.body, key, bindings, scope, (node, None)))
        class_scopes = scope_tables(table)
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
                    owners[key] = method
                    tasks.append((source, table, method.body, key, bindings, scope, (method, cls)))

    # Register directly nested, uniquely named functions using lexical identity.
    # Closure contents and arbitrary rebinding are not inferred.
    for source, table, body, caller, bindings, scope, method_owner in tasks:
        if scope is None:
            continue
        direct = [n for n in body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]
        counts = Counter(n.name for n in direct)
        children = {(c.get_name(), c.get_lineno()): c for c in scope.get_children()}
        for node in direct:
            child = children.get((node.name, node.lineno))
            if counts[node.name] != 1 or child is None or node.decorator_list:
                continue
            key = caller + "." + node.name
            functions[key] = Function(key, source.path, node.lineno)
            owners[key] = node
            tasks.append((source, table, node.body, key, bindings, child, (node, None)))
    unknown = roots - functions.keys()
    if unknown:
        raise ValueError(f"unknown graph entry points: {', '.join(sorted(unknown))}")
    # Revisit only consumers of changed facts, including readers of empty
    # summaries. Each task contributes a replaceable edge/classification result.
    # Facts themselves grow monotonically for this scan.
    task_index = {task[3]: task for task in tasks}
    pending = deque(task_index)
    queued = set(task_index)
    base_roots = set(roots)
    budget = 32 * max(1, len(tasks))
    while pending and budget:
        active = pending.popleft()
        queued.remove(active)
        budget -= 1
        source, table, body, caller, bindings, scope, method_owner = task_index[active]
        edges = set()
        roots = set()
        unresolved = 0
        classifications = Counter()
        changed.clear()
        inspect(body, caller, bindings, scope, method_owner)
        observed[active] = (edges, roots, unresolved, classifications)
        dirty = set().union(*(readers[k] for k in changed)) if changed else set()
        for key in sorted(dirty - queued):
            if key in task_index:
                queued.add(key)
                pending.append(key)
    if pending:
        errors.append(ScanError(".", "call graph interprocedural type budget exceeded"))
    edges, roots, unresolved, classifications = set(), base_roots, 0, Counter()
    for task_edges, task_roots, count, counts in observed.values():
        edges.update(task_edges)
        roots.update(task_roots)
        unresolved += count
        classifications.update(counts)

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
    notes.add("Bounded interprocedural may-types use local aliases, parameters, returns, annotation hints and class-wide field joins; "
              "direct nested functions are indexed; closures, dynamic dispatch and arbitrary imports can hide edges.")
    notes.add("Legacy unresolved count includes builtins, imported external targets, constructors without modeled init and dynamic/unresolved calls; classifications are heuristic. Unreachable is relative to observed roots.")
    return CallGraph(tuple(functions[k] for k in sorted(functions)), tuple(sorted(edges)),
                     tuple(sorted(roots)), tuple(sorted(reachable)),
                     tuple(sorted(functions.keys() - reachable)), unresolved, tuple(sorted(notes)), tuple(dict.fromkeys(errors)),
                     classifications["builtin"], classifications["external"], classifications["dynamic"], classifications["constructor"])


def unreachable_findings(graph: CallGraph):
    unreachable = set(graph.unreachable)
    for function in graph.functions:
        if function.id in unreachable:
            yield Finding("DC108", "code", "low", function.path, function.line,
                          f"No modeled path from graph roots to {function.id}.",
                          "Verify entry points, callbacks and indirect calls before removing code.", "low")
