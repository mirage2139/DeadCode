"""Bounded may-taint summaries over CFGs; source-to-sink evidence, not proof."""
import ast
from dataclasses import dataclass, field
import symtable
from collections import Counter

from .callgraph import global_bindings, lexical_nodes, module_name, resolve
from .flow import CFG, build_cfgs, definitions, expressions, forward, parameters, target_names
from .model import Finding, ScanError, TraceStep
from .points import index_classes, site, site_type, slot

MAX_STEPS = 32
MAX_ORIGINS = 32
MAX_ROUNDS = 48


def merge_values(*values):
    nonempty = [v for v in values if v]
    if not nonempty:
        return {}
    if len(nonempty) == 1 and len(nonempty[0]) <= MAX_ORIGINS:
        return nonempty[0]
    if len(nonempty) == 2 and nonempty[0] == nonempty[1]:
        return nonempty[0]
    result = {}
    for value in nonempty:
        for origin, trace in value.items():
            previous = result.get(origin)
            if previous is None or (len(trace), trace) < (len(previous), previous):
                result[origin] = trace
    return dict(sorted(result.items())[:MAX_ORIGINS])


def append(value, step):
    return {origin: trace + (step,) if len(trace) < MAX_STEPS else trace[:-1] + (step,)
            for origin, trace in value.items()}


def merge_states(a, b):
    if a == b:
        return a
    result = dict(a)
    for k, v in b.items():
        if k in a:
            result[k] = merge_values(a[k], v)
        else:
            result[k] = merge_values({"?": ()} if k.startswith("@truth:") else {}, v)
    for k in a.keys() - b.keys():
        if k.startswith("@truth:"):
            result[k] = merge_values(a[k], {"?": ()})
    return result


def field_name(node):
    if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
        return f"{node.value.id}.{node.attr}"
    return None


def source_kind(name):
    if name in {"input", "builtins.input"}:
        return "input()"
    if name in {"os.getenv", "os.environ.get", "os.environ", "sys.argv"}:
        return name
    if name.startswith("flask.request."):
        if name.split(".")[2:3] and name.split(".")[2] in {"args", "form", "values", "json", "get_json", "data", "get_data", "cookies", "headers", "files"}:
            return name
    return None


def numeric(value):
    return {"numeric|" + origin.removeprefix("numeric|").removeprefix("raw|"): trace for origin, trace in value.items()}


def unconstrain(value):
    result = []
    for origin, trace in value.items():
        base = origin.removeprefix("numeric|").removeprefix("raw|")
        result.append({("raw|" + base) if base.startswith("param:") else base: trace})
    return merge_values(*result)



@dataclass
class Summary:
    returned: dict
    sinks: dict
    fields: dict = field(default_factory=dict)
    returned_refs: frozenset = frozenset()
    heap: dict = field(default_factory=dict)


def dotted(node, bindings, scope, module_table):
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if not isinstance(node, ast.Name):
        return ""
    if scope is not None:
        try:
            symbol = scope.lookup(node.id)
        except KeyError:
            return ""
        if not symbol.is_global() or symbol.is_assigned():
            return ""
    if node.id in bindings:
        return ".".join([bindings[node.id], *reversed(parts)])
    try:
        symbol = module_table.lookup(node.id)
        if symbol.is_assigned() or symbol.is_imported() or symbol.is_namespace():
            return ""
    except KeyError:
        pass
    return ".".join([node.id, *reversed(parts)])


class Evaluation:
    def __init__(self, graph, bindings, scope, table, functions, summaries, classes, method_class):
        self.graph, self.bindings, self.scope, self.table = graph, bindings, scope, table
        self.functions, self.summaries = functions, summaries
        self.sinks, self.returned = {}, {}
        self.dependencies = set()
        self.returned_refs = set()
        self.returned_heap = {}
        self.classes, self.method_class = classes, method_class

    def step(self, node, label):
        return TraceStep(self.graph.path, node.lineno, label)

    def record(self, key, value):
        self.sinks[key] = merge_values(self.sinks.get(key, {}), value)

    def substitute(self, value, actual, call, receiver=None):
        result = {}
        for origin, trace in value.items():
            constrained = origin.startswith("numeric|")
            raw = origin.startswith("raw|")
            base = origin.removeprefix("numeric|").removeprefix("raw|")
            if base.startswith("param:"):
                incoming = actual.get(base[6:], {})
                if constrained:
                    incoming = numeric(incoming)
                elif raw:
                    incoming = unconstrain(incoming)
                for source, chain in incoming.items():
                    label = "receiver binding" if receiver and base.startswith("param:" + receiver + ".") else "call argument"
                    combined = append({source: chain}, self.step(call, label))[source] + trace
                    result = merge_values(result, {source: combined[:MAX_STEPS-1] + combined[-1:] if len(combined)>MAX_STEPS else combined})
            else:
                result = merge_values(result, {origin: trace})
        return result

    def source(self, node, kind):
        step = self.step(node, "source: " + kind)
        category = "stdin" if kind == "input()" else "environment" if kind.startswith("os.") else "argv" if kind == "sys.argv" else "http"
        return {f"source:{category}:{step.path}:{step.line}:{node.col_offset}": (step,)}

    def refs(self, node, state):
        if isinstance(node, ast.Name):
            return set(state.get("@ref:" + node.id, {}))
        if isinstance(node, ast.Call):
            name = dotted(node.func, self.bindings, self.scope, self.table)
            if name in self.classes.classes:
                return {site(self.graph.path, node, name)}
            return set(state.get("@callref:" + str(id(node)), {}))
        if isinstance(node, (ast.List, ast.Tuple, ast.Dict)):
            return {site(self.graph.path, node, type(node).__name__.lower())}
        if isinstance(node, (ast.Attribute, ast.Subscript)):
            result = set()
            for ref in self.refs(node.value, state):
                prefix = "@ref:@heap:" + ref
                suffix = slot(node)
                if suffix == "[*]":
                    for key, value in state.items():
                        if key.startswith(prefix + "["):
                            result.update(value)
                else:
                    result.update(state.get(prefix + suffix, {}))
                    if suffix.startswith("["):
                        result.update(state.get(prefix + "[*]", {}))
            return result
        return set()

    def locations(self, node, state):
        suffix = slot(node)
        if suffix is None:
            return []
        return ["@heap:" + ref + suffix for ref in sorted(self.refs(node.value, state))]

    def read_slot(self, node, state):
        result = []
        for ref in self.refs(node.value, state):
            prefix = "@heap:" + ref
            suffix = slot(node)
            if suffix == "[*]":
                result.extend(v for k, v in state.items() if k.startswith(prefix + "["))
            else:
                result.append(state.get(prefix + suffix, {}))
                if ref.startswith("@parameter|") and prefix + suffix not in state:
                    param = ref.split("|", 1)[1]
                    result.append({"param:" + param + suffix: (self.step(node, "parameter field: " + param + suffix),)})
                    result.append(state.get(param, {}))
                if suffix.startswith("["):
                    result.append(state.get(prefix + "[*]", {}))
        if isinstance(node.value, ast.Name):
            alias_steps = state.get("@ref:" + node.value.id, {})
            if len(alias_steps) == 1:
                for step in next(iter(alias_steps.values())):
                    result = [append(value, step) for value in result]
        return result

    def write_slot(self, key, value, refs, state):
        # Allocation sites summarize possibly repeated allocations, so heap updates
        # are weak; never erase earlier taint on other instances of the same site.
        if value:
            state[key] = merge_values(state.get(key, {}), value)
        if refs:
            state["@ref:" + key] = merge_values(state.get("@ref:" + key, {}), {r: () for r in refs})

    @staticmethod
    def map_refs(refs, actual_refs, receiver=None):
        result = set()
        for ref in refs:
            if ref.startswith("@parameter|"):
                result.update(actual_refs.get(ref.split("|", 1)[1], ()))
            elif receiver and "|receiver:" in ref:
                result.update(actual_refs.get(receiver, ()))
            else:
                result.add(ref)
        return result

    def heap_snapshot(self, state, refs):
        result = {}
        for ref in refs:
            prefix = "@heap:" + ref
            for key, value in state.items():
                if key.startswith(prefix + ".") or key.startswith(prefix + "["):
                    suffix = key[len(prefix):]
                    result[(ref, suffix)] = (value, frozenset(state.get("@ref:" + key, {})))
            for key, value in state.items():
                if key.startswith("@ref:" + prefix + ".") or key.startswith("@ref:" + prefix + "["):
                    suffix = key[len("@ref:" + prefix):]
                    result.setdefault((ref, suffix), ({}, frozenset(value)))
        return result

    def truth(self, node, state):
        if isinstance(node, ast.Constant) and type(node.value) is bool:
            return {"T" if node.value else "F": ()}
        if isinstance(node, ast.Name):
            return state.get("@truth:" + node.id, {"?": ()})
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
            return {{"T": "F", "F": "T", "?": "?"}[k]: () for k in self.truth(node.operand, state)}
        return {"?": ()}

    def refine(self, block, edge, state):
        if edge not in {"true", "false"} or not isinstance(block.ast_node, (ast.If, ast.While)):
            return state
        test = block.ast_node.test
        wanted = "T" if edge == "true" else "F"
        known = self.truth(test, state)
        if wanted not in known and "?" not in known:
            return None
        # Track only established Boolean facts; don't infer types from truthiness.
        if isinstance(test, ast.Name) and "?" not in known:
            return dict(state, **{"@truth:" + test.id: {wanted: ()}})
        return state

    def expr(self, node, state):
        if node is None or isinstance(node, ast.Constant):
            return {}
        if isinstance(node, ast.Name):
            return state.get(node.id, {})
        if isinstance(node, (ast.List, ast.Tuple, ast.Dict)):
            ref, = self.refs(node, state)
            values = []
            pairs = zip(node.keys, node.values) if isinstance(node, ast.Dict) else ((ast.Constant(i), v) for i, v in enumerate(node.elts))
            for key, child in pairs:
                value = self.expr(child, state)
                loc = "[" + repr(key.value) + "]" if isinstance(key, ast.Constant) and type(key.value) in (str, int) else "[*]"
                self.write_slot("@heap:" + ref + loc, value, self.refs(child, state), state)
                values.append(value)
            return merge_values(*values)
        if isinstance(node, ast.Subscript) and self.refs(node.value, state):
            self.expr(node.slice, state)
            return merge_values(*self.read_slot(node, state))
        if isinstance(node, ast.Attribute):
            kind = source_kind(dotted(node, self.bindings, self.scope, self.table))
            if kind:
                return self.source(node, kind)
            if self.refs(node.value, state):
                return merge_values(*self.read_slot(node, state))
            key = field_name(node)
            if key and key in state:
                return state[key]
            if key and self.method_class and key.split(".")[0] == parameters(self.graph.owner)[0]:
                return {"param:" + key: (self.step(node, "receiver field: " + key),)}
        if isinstance(node, ast.Call):
            receiver_node = node.func.value if isinstance(node.func, ast.Attribute) else None
            receiver_value = self.expr(receiver_node, state) if receiver_node is not None else {}
            args = [self.expr(a, state) for a in node.args]
            kwargs = {k.arg: self.expr(k.value, state) for k in node.keywords}
            name = dotted(node.func, self.bindings, self.scope, self.table)
            kind = source_kind(name)
            if kind:
                return self.source(node, kind)
            if name in {"int", "builtins.int"}:
                return append(numeric(merge_values(*args, *kwargs.values())), self.step(node, "numeric conversion"))
            if name in {"str", "builtins.str"}:
                return append(merge_values(*args, *kwargs.values()), self.step(node, "string conversion"))
            target = resolve(node.func, self.bindings, self.scope, self.functions)
            receiver_types = {site_type(ref) for ref in self.refs(receiver_node, state)} & self.classes.classes.keys()
            method_targets = {self.classes.method(cls, node.func.attr) for cls in receiver_types} if isinstance(node.func, ast.Attribute) else set()
            method_targets.discard(None)
            constructor = self.classes.method(name, "__init__") if name in self.classes.classes else None
            targets = method_targets | ({constructor} if constructor else set()) | ({target} if target else set())
            targets &= self.summaries.keys()
            self.dependencies.update(targets)
            if targets and not any(isinstance(a, ast.Starred) for a in node.args) and None not in kwargs:
                returned = {}
                for target in sorted(targets):
                    callee = self.functions[target].owner
                    positional = [a.arg for a in (*callee.args.posonlyargs, *callee.args.args)]
                    method = target in method_targets or target == constructor
                    actual = dict(zip(positional, ([receiver_value] + args) if method else args))
                    actual.update(kwargs)
                    actual_refs = dict(zip(positional, ([self.refs(receiver_node, state)] + [self.refs(a, state) for a in node.args]) if method else [self.refs(a, state) for a in node.args]))
                    actual_refs.update({k.arg: self.refs(k.value, state) for k in node.keywords})
                    receiver_parameter = positional[0] if method and positional else None
                    if target == constructor and receiver_parameter:
                        actual_refs[receiver_parameter] = self.refs(node, state)
                    for parameter, objects in actual_refs.items():
                        for (ref, suffix), (value, _) in self.heap_snapshot(state, objects).items():
                            key = parameter + suffix
                            actual[key] = merge_values(actual.get(key, {}), value)
                    refs = self.refs(receiver_node, state)
                    if method and positional:
                        for ref in refs:
                            prefix = "@heap:" + ref + "."
                            for key, value in state.items():
                                if key.startswith(prefix):
                                    alias = positional[0] + "." + key[len(prefix):]
                                    if isinstance(receiver_node, ast.Name):
                                        for step in state.get("@ref:" + receiver_node.id, {}).get(ref, ()):
                                            value = append(value, step)
                                    actual[alias] = merge_values(actual.get(alias, {}), value)
                        if self.method_class and isinstance(receiver_node, ast.Name) and receiver_node.id == parameters(self.graph.owner)[0]:
                            for value in [self.summaries[target].returned, *self.summaries[target].sinks.values(), *self.summaries[target].fields.values()]:
                                for origin in value:
                                    base = origin.removeprefix("numeric|").removeprefix("raw|").removeprefix("param:")
                                    if base.startswith(positional[0] + ".") and base not in actual:
                                        field = receiver_node.id + "." + base.split(".", 1)[1]
                                        actual[base] = {"param:" + field: (self.step(node, "receiver field: " + field),)}
                    summary = self.summaries[target]
                    for key, value in summary.sinks.items():
                        self.record(key, self.substitute(value, actual, node, positional[0] if method and positional else None))
                    if method:
                        if target == constructor:
                            refs = self.refs(node, state)
                        for ref in refs:
                            for field, value in summary.fields.items():
                                self.write_slot("@heap:" + ref + "." + field, self.substitute(value, actual, node), (), state)
                    mapped = self.map_refs(summary.returned_refs, actual_refs, receiver_parameter)
                    call_key = "@callref:" + str(id(node))
                    if mapped:
                        state[call_key] = merge_values(state.get(call_key, {}), {r: () for r in mapped})
                    for (ref, suffix), (value, field_refs) in summary.heap.items():
                        for dest in self.map_refs({ref}, actual_refs, receiver_parameter):
                            self.write_slot("@heap:" + dest + suffix, self.substitute(value, actual, node),
                                            self.map_refs(field_refs, actual_refs, receiver_parameter), state)
                    returned = merge_values(returned, append(self.substitute(summary.returned, actual, node, positional[0] if method and positional else None), self.step(node, f"return from {target}")))
                return returned
            if name in self.classes.classes:
                return {}
            if isinstance(node.func, ast.Attribute) and self.refs(receiver_node, state):
                refs = self.refs(receiver_node, state)
                if all(site_type(r) in {"list", "dict", "tuple"} for r in refs):
                    if node.func.attr == "append" and args:
                        for ref in refs:
                            self.write_slot("@heap:" + ref + "[*]", args[0], self.refs(node.args[0], state), state)
                        return {}
                    if node.func.attr == "get" and node.args:
                        probe = ast.Subscript(value=receiver_node, slice=node.args[0], ctx=ast.Load())
                        return merge_values(*self.read_slot(probe, state), *(args[1:]))
            sink = None
            if name in {"eval", "exec", "builtins.eval", "builtins.exec"}:
                sink = "dynamic execution"
            elif name == "os.system":
                sink = "shell execution"
            elif name.startswith("subprocess.") and any(k.arg == "shell" and isinstance(k.value, ast.Constant) and k.value.value is True for k in node.keywords):
                sink = "shell execution"
            elif name in {"pickle.loads", "dill.loads"}:
                sink = "unsafe deserialization"
            elif isinstance(node.func, ast.Attribute) and node.func.attr in {"execute", "executemany", "executescript"} and not receiver_types:
                sink = "possible SQL execution"
            elif name in {"open", "builtins.open", "os.open", "os.remove", "os.unlink"}:
                sink = "filesystem path use"
            if sink:
                keys = ("query", "sql", "operation") if sink == "possible SQL execution" else ("file", "path") if sink == "filesystem path use" else ("source", "command", "args", "data")
                value = merge_values(args[0] if args else {}, *(kwargs.get(k, {}) for k in keys))
                if sink == "possible SQL execution":
                    # Parameters are separate from SQL text; numeric-only values are
                    # constrained, not globally trusted. Other sinks retain taint.
                    value = {origin: trace for origin, trace in value.items() if not origin.startswith("numeric|")}
                self.record((self.graph.path, node.lineno, node.col_offset, sink),
                            append(value, self.step(node, "sink: " + sink)))
            # Unknown functions are not sanitizers. Receiver propagation handles text methods.
            return append(unconstrain(merge_values(receiver_value, *args, *kwargs.values())), self.step(node, "call result"))
        if isinstance(node, (ast.Lambda, ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)):
            return {}  # separate lexical scope not modeled
        value = merge_values(*(self.expr(child, state) for child in ast.iter_child_nodes(node)))
        if isinstance(node, (ast.JoinedStr, ast.FormattedValue)) and (not isinstance(node, ast.FormattedValue) or node.format_spec is None):
            return value
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            return value
        return unconstrain(value)

    def transfer(self, block, state):
        stmt = block.ast_node
        result = dict(state)
        if stmt is None:
            return result
        if isinstance(stmt, ast.Return):
            self.returned = merge_values(self.returned, append(self.expr(stmt.value, result), self.step(stmt, "return value")))
            refs = self.refs(stmt.value, result)
            self.returned_refs.update(refs)
            for key, (value, targets) in self.heap_snapshot(result, refs).items():
                prev, old_refs = self.returned_heap.get(key, ({}, frozenset()))
                self.returned_heap[key] = (merge_values(prev, value), old_refs | targets)
        elif isinstance(stmt, (ast.Assign, ast.AnnAssign, ast.AugAssign)):
            if stmt.value is not None:
                value = self.expr(stmt.value, result)
                targets = stmt.targets if isinstance(stmt, ast.Assign) else [stmt.target]
                refs = self.refs(stmt.value, result) if not isinstance(stmt, ast.AugAssign) else set()
                for target in targets:
                    for name in target_names(target):
                        assigned = merge_values(value, state.get(name, {})) if isinstance(stmt, ast.AugAssign) else value
                        result[name] = append(assigned, self.step(stmt, "assignment: " + name))
                        previous_refs = result.get("@ref:" + stmt.value.id, {}) if isinstance(stmt.value, ast.Name) else {}
                        result["@ref:" + name] = {r: previous_refs.get(r, ()) + (self.step(stmt, f"alias binding: {name} = {stmt.value.id}"),)
                                                if isinstance(stmt.value, ast.Name) and name != stmt.value.id else previous_refs.get(r, ())
                                                for r in refs}
                        # Keep reference evidence bounded even in aliasing loops.
                        result["@ref:" + name] = {r: chain[:MAX_STEPS] for r, chain in result["@ref:" + name].items()}
                        result["@truth:" + name] = self.truth(stmt.value, state) if not isinstance(stmt, ast.AugAssign) else {"?": ()}
                    for key in self.locations(target, result):
                        label = field_name(target) or "container element"
                        evidence = value
                        if isinstance(target, (ast.Attribute, ast.Subscript)) and isinstance(target.value, ast.Name):
                            alias = result.get("@ref:" + target.value.id, {})
                            for r, chain in alias.items():
                                if key.startswith("@heap:" + r + ".") or key.startswith("@heap:" + r + "["):
                                    for step in chain:
                                        evidence = append(evidence, step)
                        self.write_slot(key, append(evidence, self.step(stmt, "assignment: " + label)), refs, result)
        elif block.kind == "loop-bind":
            value = self.expr(stmt.iter, result)
            for name in definitions(block):
                result[name] = append(value, self.step(stmt, "loop binding: " + name))
                result["@ref:" + name] = {}
                result["@truth:" + name] = {"?": ()}
        elif isinstance(stmt, ast.Delete):
            for target in stmt.targets:
                for name in target_names(target):
                    result.pop(name, None)
                    result["@ref:" + name] = {}
                    result["@truth:" + name] = {"?": ()}
        else:
            for expr in expressions(block):
                self.expr(expr, result)
            for name in definitions(block):
                result[name] = {}
                result["@ref:" + name] = {}
                result["@truth:" + name] = {"?": ()}
        return result

    def run(self):
        initial = {name: {"param:" + name: (TraceStep(self.graph.path, self.graph.blocks[0].line,
                                                     "parameter: " + name),)}
                   for name in parameters(self.graph.owner)}
        for name in parameters(self.graph.owner):
            initial["@ref:" + name] = {"@parameter|" + name: ()}
        receiver_ref = None
        if self.method_class and parameters(self.graph.owner):
            receiver = parameters(self.graph.owner)[0]
            receiver_ref = self.method_class + "|receiver:" + self.graph.scope
            initial["@ref:" + receiver] = {receiver_ref: ()}
            for node in lexical_nodes(self.graph.owner.body):
                key = field_name(node)
                if key and key.startswith(receiver + "."):
                    initial["@heap:" + receiver_ref + "." + key.split(".", 1)[1]] = {"param:" + key: (self.step(node, "receiver field: " + key),)}
        states = forward(self.graph, initial, self.transfer, merge_states, edge_transfer=self.refine)
        fields = {}
        if receiver_ref:
            prefix = "@heap:" + receiver_ref + "."
            fields = {k[len(prefix):]: v for k, v in states.get(1, {}).items() if k.startswith(prefix)}
        parameter_refs = {"@parameter|" + n for n in parameters(self.graph.owner)}
        heap = dict(self.returned_heap)
        for key, (value, refs) in self.heap_snapshot(states.get(1, {}), parameter_refs).items():
            old, old_refs = heap.get(key, ({}, frozenset()))
            heap[key] = (merge_values(old, value), old_refs | refs)
        return Summary(self.returned, self.sinks, fields, frozenset(self.returned_refs), heap)


def analyze(sources, cfgs=None):
    if cfgs is None:
        cfgs = [g for s in sources for g in build_cfgs(s)]
    grouped = Counter(module_name(s.path) for s in sources)
    source_index = {s.path: s for s in sources}
    functions, environments, modules, errors = {}, {}, [], []
    classes, method_classes = index_classes(sources), {}
    methods_by_path = {}
    for key, (source, method, class_id) in classes.methods.items():
        methods_by_path.setdefault(source.path, []).append((key, method, class_id))
    graphs_by_path = {}
    for graph in cfgs:
        graphs_by_path.setdefault(graph.path, []).append(graph)
    for path, graphs in graphs_by_path.items():
        source = source_index[path]
        name = module_name(path)
        if not name or grouped[name] != 1:
            continue
        direct = {id(n) for n in source.tree.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))}
        counts = Counter(n.name for n in source.tree.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)))
        for graph in graphs:
            if id(graph.owner) in direct and counts[graph.owner.name] == 1 and not graph.owner.decorator_list:
                functions[f"{name}:{graph.owner.name}"] = graph
        by_owner = {id(g.owner): g for g in graphs}
        for key, method, class_id in methods_by_path.get(path, []):
            if id(method) in by_owner:
                functions[key] = by_owner[id(method)]
                method_classes[id(method)] = class_id
        try:
            table = source.lexical_table
        except (ValueError, SyntaxError, RecursionError):
            errors.append(ScanError(path, "cannot build lexical table for taint analysis"))
            continue
        scopes = {(c.get_name(), c.get_lineno()): c for c in table.get_children() if c.get_type() == "function"}
        for cls_table in table.get_children():
            if cls_table.get_type() == "class":
                scopes.update({(c.get_name(), c.get_lineno()): c for c in cls_table.get_children() if c.get_type() == "function"})
        environments[path] = (name, table, scopes)
        modules.extend(g for g in graphs if isinstance(g.owner, ast.Module))
    known = {**functions, **{c.rsplit(".", 1)[0] + ":" + c.rsplit(".", 1)[1]: None for c in classes.classes}}
    bindings = {path: global_bindings(name, source_index[path], known)
                for path, (name, _, _) in environments.items()}
    summaries = {key: Summary({}, {}) for key in functions}

    def evaluate(graph, current):
        _, table, scopes = environments[graph.path]
        scope = None if isinstance(graph.owner, ast.Module) else scopes.get((graph.owner.name, graph.owner.lineno))
        if scope is None and not isinstance(graph.owner, ast.Module):
            return Summary({}, {}), set()
        evaluation = Evaluation(graph, bindings[graph.path], scope, table, functions, current, classes, method_classes.get(id(graph.owner)))
        result = evaluation.run()
        return result, evaluation.dependencies

    # Synchronous dirty worklist: unchanged summaries and their unrelated callers
    # are reused. Every consulted summary (even empty) records a dependency.
    from collections import defaultdict
    callers = defaultdict(set)
    dependencies = {}
    dirty = set(functions)
    for _ in range(MAX_ROUNDS):
        updates = {}
        for key in sorted(dirty):
            graph = functions[key]
            if graph.path not in environments:
                continue
            try:
                result, used = evaluate(graph, summaries)
            except (ValueError, RecursionError):
                errors.append(ScanError(graph.path, "taint analysis scope budget exceeded"))
                result, used = Summary({}, {}), set()
            for dep in dependencies.get(key, set()) - used:
                callers[dep].discard(key)
            for dep in used:
                callers[dep].add(key)
            dependencies[key] = used
            if result != summaries[key]:
                updates[key] = result
        if not updates:
            break
        summaries.update(updates)
        dirty = set().union(*(callers[key] for key in updates))
        if not dirty:
            break
    else:
        errors.append(ScanError(".", "taint summary iteration bound reached; analysis incomplete"))
    sinks = {}
    def collect(summary):
        for key, value in summary.sinks.items():
            sinks[key] = merge_values(sinks.get(key, {}), value)
    for summary in summaries.values():
        collect(summary)
    for graph in modules:
        try:
            collect(evaluate(graph, summaries)[0])
        except (ValueError, RecursionError):
            errors.append(ScanError(graph.path, "taint analysis module budget exceeded"))
    findings = []
    for (path, line, _, kind), origins in sorted(sinks.items()):
        concrete = [trace for origin, trace in origins.items() if origin.removeprefix("numeric|").startswith("source:")
                    and not (kind == "possible SQL execution" and origin.startswith("numeric|"))]
        if concrete:
            trace = min(concrete, key=lambda x: (len(x), x))
            categories = tuple(sorted({origin.removeprefix("numeric|").split(":", 2)[1] for origin in origins if origin.removeprefix("numeric|").startswith("source:") and not (kind == "possible SQL execution" and origin.startswith("numeric|"))}))
            rule, severity = ("DC212", "high") if kind == "possible SQL execution" else ("DC213", "medium") if kind == "filesystem path use" else ("DC211", "high")
            findings.append(Finding(rule, "security", severity, path, line,
                                    f"Potential untrusted input flow to {kind}.",
                                    "Validate data at the trust boundary and avoid dangerous sinks.", "medium", trace, categories))
    return findings, errors
