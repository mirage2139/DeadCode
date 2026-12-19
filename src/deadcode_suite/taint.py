"""Bounded may-taint summaries over CFGs; source-to-sink evidence, not proof."""
import ast
from dataclasses import dataclass, field
from collections import Counter

from .resolution import global_bindings, lexical_nodes, module_name, dotted, import_base, scope_tables
from .flow import build_cfgs, definitions, expressions, forward, parameters, target_names
from .model import Finding, ScanError, TraceStep
from .points import index_classes, site, site_type, slot

MAX_STEPS = 32
MAX_ORIGINS = 32
MAX_ROUNDS = 48
MAX_CALLBACK_CONTEXTS = 64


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
    return {origin: trace if step in trace else trace + (step,) if len(trace) < MAX_STEPS else trace[:-1] + (step,)
            for origin, trace in value.items()}


def merge_states(a, b):
    if a == b:
        return a
    result = dict(a)
    for k, v in b.items():
        if k in a:
            previous = a[k]
            if previous == v:
                continue
            result[k] = merge_values(previous, v)
        elif not k.startswith(("@truth:", "@import:", "@callable:")) and len(v) <= MAX_ORIGINS:
            result[k] = v
        else:
            result[k] = merge_values({"?": ()} if k.startswith(("@truth:", "@import:", "@callable:")) else {}, v)
    for k in a.keys() - b.keys():
        if k.startswith(("@truth:", "@import:", "@callable:")):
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
    captures: dict = field(default_factory=dict)


class Evaluation:
    def __init__(self, graph, bindings, scope, table, functions, summaries, classes, method_class, callback_context=None, scope_index=None, framework_inputs=None, type_context=None, declarations=None):
        self.framework_inputs = framework_inputs or {}
        self.type_context = type_context or {}
        self.local_functions, self.local_classes = declarations or ({}, {})
        self.callback_context = callback_context or {}
        self.callback_summaries = {}
        self.scope_index = scope_index or {}
        self.graph, self.bindings, self.scope, self.table = graph, bindings, scope, table
        self.functions, self.summaries = functions, summaries
        self.sinks, self.returned = {}, {}
        self.dependencies = set()
        self.returned_refs = set()
        self.returned_heap = {}
        self.classes, self.method_class = classes, method_class
        self.capture_names = {sym.get_name() for sym in scope.get_symbols() if sym.is_free()} if scope is not None else set()
        self.nonlocals = {sym.get_name() for sym in scope.get_symbols() if sym.is_nonlocal()} if scope is not None else set()
        self.context_calls = {}
        self.function_id = self.local_functions.get(id(graph.owner), "")


    def qualified(self, node, state):
        parts = []
        root = node
        while isinstance(root, ast.Attribute):
            parts.append(root.attr)
            root = root.value
        if isinstance(root, ast.Name):
            names = state.get("@import:" + root.id, {})
            if len(names) == 1 and "?" not in names:
                return ".".join([next(iter(names)), *reversed(parts)])
        return dotted(node, self.bindings, self.scope, self.table)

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
        if isinstance(node, ast.IfExp):
            return set(state.get("@choice:" + str(id(node)), {}))
        if isinstance(node, ast.Name):
            return set(state.get("@ref:" + node.id, {}))
        if isinstance(node, ast.Await):
            return self.refs(node.value, state)
        if isinstance(node, ast.Call):
            name = self.qualified(node.func, state)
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
                if (ref.startswith("@parameter|") or "|parameter:" in ref) and prefix + suffix not in state:
                    param = ref.split("|", 1)[1].removeprefix("parameter:")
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
    def map_refs(refs, actual_refs, receiver=None, context=None):
        result = set()
        for ref in refs:
            if ref.startswith("@parameter|"):
                result.update(actual_refs.get(ref.split("|", 1)[1], ()))
            elif "|parameter:" in ref:
                result.update(actual_refs.get(ref.split("|parameter:", 1)[1], ()))
            elif receiver and "|receiver:" in ref:
                result.update(actual_refs.get(receiver, ()))
            else:
                result.add(ref.split("|context:", 1)[0] + "|context:" + context if context else ref)
        return result

    def heap_snapshot(self, state, refs):
        result = {}
        if not refs:
            return result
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
            known = self.truth(node.operand, state)
            return {"T": (), "F": ()} if "?" in known else {{"T": "F", "F": "T"}[k]: () for k in known}
        if isinstance(node, ast.Call) and self.qualified(node.func, state) in {"bool", "builtins.bool"}:
            if len(node.args) == 1 and isinstance(node.args[0], ast.Constant):
                return {"T" if node.args[0].value else "F": ()}
            return {"T": (), "F": ()}
        if isinstance(node, ast.Compare) and len(node.ops) == 1 and isinstance(node.left, ast.Constant) and isinstance(node.comparators[0], ast.Constant):
            if isinstance(node.ops[0], (ast.Eq, ast.NotEq)):
                equal = node.left.value == node.comparators[0].value
                return {"T" if equal != isinstance(node.ops[0], ast.NotEq) else "F": ()}
        return {"?": ()}

    def refine(self, block, edge, state):
        if edge not in {"true", "false"} or not isinstance(block.ast_node, (ast.If, ast.While)):
            return state
        test = block.ast_node.test
        wanted = "T" if edge == "true" else "F"
        known = self.truth(test, state)
        if wanted not in known and "?" not in known:
            return None
        if (isinstance(test, ast.Compare) and len(test.ops) == 1
                and isinstance(test.ops[0], (ast.Is, ast.IsNot))
                and isinstance(test.left, ast.Name) and isinstance(test.comparators[0], ast.Name)
                and (wanted == "T") == isinstance(test.ops[0], ast.Is)):
            # A positive identity guard relates the same live allocation.
            # Keep both paths for opaque parameters and summarized call sites.
            left, right = ("@ref:" + n.id for n in (test.left, test.comparators[0]))
            a, b = state.get(left, {}), state.get(right, {})
            if (a and b and max(len(a), len(b)) < MAX_ORIGINS
                    and all(site_type(r) in {"list", "dict"} and "|context:" not in r
                            for r in a.keys() | b.keys())):
                common = a.keys() & b.keys()
                if common:
                    return {**state, left: {r: a[r] for r in common}, right: {r: b[r] for r in common}}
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
        if isinstance(node, ast.Subscript):
            base = self.expr(node.value, state)
            index = self.expr(node.slice, state)
            if self.refs(node.value, state):
                return merge_values(*self.read_slot(node, state))
            return unconstrain(merge_values(base, index))
        if isinstance(node, ast.Attribute):
            kind = source_kind(self.qualified(node, state))
            if kind:
                return self.source(node, kind)
            base = self.expr(node.value, state)
            if self.refs(node.value, state):
                return merge_values(*self.read_slot(node, state))
            key = field_name(node)
            if key and key in state:
                return state[key]
            if key and self.method_class and key.split(".")[0] == parameters(self.graph.owner)[0]:
                return {"param:" + key: (self.step(node, "receiver field: " + key),)}
            return unconstrain(base)
        if isinstance(node, ast.IfExp):
            self.expr(node.test, state)
            known = self.truth(node.test, state)
            branches, values, possible = [], [], set()
            for truth, branch in (("T", node.body), ("F", node.orelse)):
                if truth in known or "?" in known:
                    branch_state = state.copy()
                    values.append(self.expr(branch, branch_state))
                    possible.update(self.refs(branch, branch_state))
                    branches.append(branch_state)
            for branch_state in branches:
                state.update(merge_states(state, branch_state))
            if len(possible) > MAX_ORIGINS:
                raise ValueError("conditional alias budget exceeded")
            state["@choice:" + str(id(node))] = dict.fromkeys(sorted(possible), ())
            return merge_values(*values)
        if isinstance(node, ast.BoolOp):
            values = []
            for child in node.values:
                values.append(self.expr(child, state))
                known = self.truth(child, state)
                if known == ({"F": ()} if isinstance(node.op, ast.And) else {"T": ()}):
                    break
            return merge_values(*values)
        if isinstance(node, ast.Call):
            return self.call(node, state)
        if isinstance(node, (ast.Lambda, ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)):
            return {}  # separate lexical scope not modeled
        value = merge_values(*(self.expr(child, state) for child in ast.iter_child_nodes(node)))
        if isinstance(node, (ast.JoinedStr, ast.FormattedValue)) and (not isinstance(node, ast.FormattedValue) or node.format_spec is None):
            return value
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            return value
        return unconstrain(value)

    def callable_refs(self, node, state):
        if not isinstance(node, (ast.Name, ast.Attribute)):
            return {}
        if isinstance(node, ast.Name):
            refs = state.get("@callable:" + node.id, {})
            if refs and "?" not in refs:
                return {k: () for k in refs}
        name = self.qualified(node, state)
        module, _, function = name.rpartition(".")
        target = f"{module}:{function}"
        return {target: ()} if target in self.functions else {}

    def call(self, node, state):
        receiver_node = node.func.value if isinstance(node.func, ast.Attribute) else None
        receiver_value = self.expr(receiver_node, state) if receiver_node is not None else {}
        args = [self.expr(a, state) for a in node.args]
        kwargs = {k.arg: self.expr(k.value, state) for k in node.keywords}
        name = self.qualified(node.func, state)
        kind = source_kind(name)
        if kind:
            return self.source(node, kind)
        if name in {"int", "builtins.int"}:
            return append(numeric(merge_values(*args, *kwargs.values())), self.step(node, "numeric conversion"))
        if name in {"str", "builtins.str"}:
            return append(merge_values(*args, *kwargs.values()), self.step(node, "string conversion"))
        module, _, function = name.rpartition(".")
        target = f"{module}:{function}"
        if target not in self.functions:
            target = None
        receiver_types = {site_type(ref) for ref in self.refs(receiver_node, state)} & self.classes.classes.keys()
        method_targets = {self.classes.method(cls, node.func.attr) for cls in receiver_types} if isinstance(node.func, ast.Attribute) else set()
        method_targets.discard(None)
        constructor = self.classes.method(name, "__init__") if name in self.classes.classes else None
        targets = method_targets | ({constructor} if constructor else set()) | ({target} if target else set()) | set(self.callable_refs(node.func, state))
        targets &= self.summaries.keys()
        self.dependencies.update(targets)
        if targets and not any(isinstance(a, ast.Starred) for a in node.args) and None not in kwargs:
            return self.apply_calls(node, state, receiver_node, receiver_value, args, kwargs, targets, method_targets, constructor)
        if name in self.classes.classes:
            return {}
        if isinstance(node.func, ast.Attribute) and self.refs(receiver_node, state):
            refs = self.refs(receiver_node, state)
            kinds = {site_type(r) for r in refs}
            if (kinds <= {"list", "@parameter"} and node.func.attr in {"append", "extend"}
                    and len(args) == 1 and not kwargs):
                value = args[0]
                elements = self.refs(node.args[0], state)
                if node.func.attr == "extend":
                    snapshot = self.heap_snapshot(state, elements)
                    elements = set()
                    for (_, suffix), (item, children) in snapshot.items():
                        if suffix.startswith("["):
                            value = merge_values(value, item)
                            elements.update(children)
                for ref in refs:
                    self.write_slot("@heap:" + ref + "[*]", append(value, self.step(node, node.func.attr)),
                                    elements, state)
                if "@parameter" not in kinds:
                    return {}
                # Unknown receivers may implement arbitrary methods. Retain
                # the ordinary conservative call result as well as the write.
            if kinds <= {"list", "dict", "tuple"}:
                if node.func.attr == "pop" and not kwargs and kinds == {"list"} and len(args) <= 1:
                    snapshot = self.heap_snapshot(state, refs)
                    values, elements = [], set()
                    for (_, suffix), (item, children) in snapshot.items():
                        if suffix.startswith("["):
                            values.append(item)
                            elements.update(children)
                    if len(elements) > MAX_ORIGINS:
                        raise ValueError("element alias budget exceeded")
                    state["@callref:" + str(id(node))] = dict.fromkeys(sorted(elements), ())
                    return merge_values(*values)
                if node.func.attr == "get" and node.args:
                    probe = ast.Subscript(value=receiver_node, slice=node.args[0], ctx=ast.Load())
                    return merge_values(*self.read_slot(probe, state), *(args[1:]))
        self.check_sink(node, name, args, kwargs, receiver_types)
        # Unknown functions are not sanitizers. Receiver propagation handles text methods.
        return append(unconstrain(merge_values(receiver_value, *args, *kwargs.values())), self.step(node, "call result"))

    def check_sink(self, node, name, args, kwargs, receiver_types):
        sink = None
        if name in {"eval", "exec", "builtins.eval", "builtins.exec"}:
            sink = "dynamic execution"
        elif name == "os.system":
            sink = "shell execution"
        elif name.startswith("subprocess.") and any(k.arg == "shell" and isinstance(k.value, ast.Constant) and k.value.value is True for k in node.keywords):
            sink = "shell execution"
        elif name in {"pickle.loads", "pickle.load", "dill.loads", "yaml.unsafe_load"}:
            sink = "unsafe deserialization"
        elif name == "django.db.models.expressions.RawSQL" or (isinstance(node.func, ast.Attribute) and node.func.attr in {"execute", "executemany", "executescript"} and not receiver_types):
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

    def apply_calls(self, node, state, receiver_node, receiver_value, args, kwargs, targets, method_targets, constructor):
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
                    if suffix == "[*]":
                        actual[parameter] = merge_values(actual.get(parameter, {}), value)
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
            parent = target.rpartition(".")[0] if "." in target.split(":", 1)[-1] else ""
            lexical_call = bool(parent and (self.function_id == parent or self.function_id.startswith(parent + ".")))
            if lexical_call and target in self.scope_index:
                child_scope = self.scope_index[target][2]
                if child_scope is not None:
                    for symbol in child_scope.get_symbols():
                        if symbol.is_free():
                            actual["@capture:" + symbol.get_name()] = state.get(symbol.get_name(), {})
            callbacks = {param: self.callable_refs(arg, state) for param, arg in
                         zip(positional[1:] if method else positional, node.args)}
            callbacks.update({k.arg: self.callable_refs(k.value, state) for k in node.keywords})
            callbacks = {k: v for k, v in callbacks.items() if v}
            types = {param: tuple(sorted({site_type(ref) for ref in objects} & self.classes.classes.keys()))
                     for param, objects in actual_refs.items() if param != receiver_parameter}
            types = {k: v for k, v in types.items() if v}
            if (callbacks or types) and not self.callback_context and not self.type_context and target in self.scope_index:
                callback_key = (target, tuple(sorted((k, tuple(sorted(v))) for k, v in callbacks.items())), tuple(sorted(types.items())))
                if callback_key not in self.callback_summaries:
                    if len(self.callback_summaries) >= MAX_CALLBACK_CONTEXTS:
                        raise ValueError("callback context budget exceeded")
                    graph, bindings, scope, table, method_class = self.scope_index[target]
                    nested = Evaluation(graph, bindings, scope, table, self.functions, self.summaries,
                                        self.classes, method_class, callbacks, self.scope_index, type_context=types, declarations=(self.local_functions, self.local_classes))
                    self.callback_summaries[callback_key] = nested.run()
                    self.dependencies.update(nested.dependencies)
                summary = self.callback_summaries[callback_key]
            if lexical_call:
                for name, value in summary.captures.items():
                    state[name] = merge_values(state.get(name, {}), self.substitute(value, actual, node))
            for key, value in summary.sinks.items():
                self.record(key, self.substitute(value, actual, node, positional[0] if method and positional else None))
            if method:
                if target == constructor:
                    refs = self.refs(node, state)
                for ref in refs:
                    for field, value in summary.fields.items():
                        self.write_slot("@heap:" + ref + "." + field, self.substitute(value, actual, node), (), state)
            context = f"{self.graph.path}:{node.lineno}:{node.col_offset}"
            mapped = self.map_refs(summary.returned_refs, actual_refs, receiver_parameter, context)
            call_key = "@callref:" + str(id(node))
            if mapped:
                state[call_key] = merge_values(state.get(call_key, {}), {r: () for r in mapped})
            for (ref, suffix), (value, field_refs) in summary.heap.items():
                for dest in self.map_refs({ref}, actual_refs, receiver_parameter, context):
                    self.write_slot("@heap:" + dest + suffix, self.substitute(value, actual, node),
                                    self.map_refs(field_refs, actual_refs, receiver_parameter, context), state)
            returned = merge_values(returned, append(self.substitute(summary.returned, actual, node, positional[0] if method and positional else None), self.step(node, f"return from {target}")))
        return returned

    @staticmethod
    def clear_bindings(state, name):
        for prefix in ("@import:", "@callable:"):
            if prefix + name in state:
                state[prefix + name] = {"?": ()}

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
                        self.clear_bindings(result, name)
                        if isinstance(stmt.value, (ast.Name, ast.Attribute)) and not isinstance(stmt, ast.AugAssign):
                            callbacks = self.callable_refs(stmt.value, state)
                            if callbacks:
                                result["@callable:" + name] = callbacks
                        previous_refs = result.get("@ref:" + stmt.value.id, {}) if isinstance(stmt.value, ast.Name) else {}
                        result["@ref:" + name] = {r: previous_refs.get(r, ()) + (self.step(stmt, f"alias binding: {name} = {stmt.value.id} (object identity)"),)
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
        elif block.kind in {"with-enter", "with-exit"}:
            item = stmt.items[0]
            context = item.context_expr
            hidden = "@manager:" + str(id(item))
            async_manager = isinstance(stmt, ast.AsyncWith)
            entering = block.kind == "with-enter"
            method = ("__aenter__" if async_manager else "__enter__") if entering else ("__aexit__" if async_manager else "__exit__")
            if entering:
                value = self.expr(context, result)
                result[hidden] = value
                result["@ref:" + hidden] = {r: () for r in self.refs(context, result)}
            manager_refs = set(result.get("@ref:" + hidden, {}))
            known = any(self.classes.method(site_type(ref), method) for ref in manager_refs)
            if known:
                call_key = (id(item), method)
                if call_key not in self.context_calls:
                    receiver = ast.copy_location(ast.Name(id=hidden, ctx=ast.Load()), context)
                    func = ast.copy_location(ast.Attribute(value=receiver, attr=method, ctx=ast.Load()), context)
                    args = [] if entering else [ast.copy_location(ast.Constant(None), context) for _ in range(3)]
                    self.context_calls[call_key] = ast.copy_location(ast.Call(func=func, args=args, keywords=[]), context)
                call = self.context_calls[call_key]
                value = self.expr(call, result)
                refs = self.refs(call, result)
            elif entering:
                wrapper = isinstance(context, ast.Call) and self.qualified(context.func, result) in {
                    "contextlib.closing", "contextlib.aclosing"} and len(context.args) == 1
                refs = self.refs(context.args[0], result) if wrapper else set()
            if entering:
                for name in definitions(block):
                    result[name] = append(value, self.step(stmt, "context binding: " + name))
                    result["@ref:" + name] = {r: () for r in refs}
                    result["@truth:" + name] = {"?": ()}
                    self.clear_bindings(result, name)
        elif block.kind == "loop-bind":
            value = self.expr(stmt.iter, result)
            for name in definitions(block):
                result[name] = append(value, self.step(stmt, "loop binding: " + name))
                result["@ref:" + name] = {}
                result["@truth:" + name] = {"?": ()}
                self.clear_bindings(result, name)
        elif isinstance(stmt, (ast.Import, ast.ImportFrom)):
            base = import_base(module_name(self.graph.path), self.graph, stmt) if isinstance(stmt, ast.ImportFrom) else ""
            for item in stmt.names:
                name = item.asname or (item.name.split(".")[0] if isinstance(stmt, ast.Import) else item.name)
                qualified = (base + "." + item.name) if base else item.name if isinstance(stmt, ast.Import) and item.asname else name
                if item.name != "*" and (isinstance(stmt, ast.Import) or base):
                    result["@import:" + name] = {qualified: ()}
                    result[name] = {}
                    result["@ref:" + name] = {}
                    if "@callable:" + name in result:
                        result["@callable:" + name] = {"?": ()}
        elif isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            name = stmt.name
            result[name] = {}
            result["@ref:" + name] = {}
            result["@truth:" + name] = {"?": ()}
            self.clear_bindings(result, name)
            if id(stmt) in self.local_functions:
                result["@callable:" + name] = {self.local_functions[id(stmt)]: ()}
            if id(stmt) in self.local_classes:
                result["@import:" + name] = {self.local_classes[id(stmt)]: ()}
        elif isinstance(stmt, ast.Delete):
            for target in stmt.targets:
                for name in target_names(target):
                    result.pop(name, None)
                    result["@ref:" + name] = {}
                    result["@truth:" + name] = {"?": ()}
                    self.clear_bindings(result, name)
        else:
            for expr in expressions(block):
                self.expr(expr, result)
            for name in definitions(block):
                result[name] = {}
                result["@ref:" + name] = {}
                result["@truth:" + name] = {"?": ()}
                self.clear_bindings(result, name)
        return result

    def run(self):
        initial = {name: {"param:" + name: (TraceStep(self.graph.path, self.graph.blocks[0].line,
                                                     "parameter: " + name),)}
                   for name in parameters(self.graph.owner)}
        for name in self.capture_names:
            initial[name] = {"param:@capture:" + name: (TraceStep(self.graph.path, self.graph.blocks[0].line,
                                                                "closure capture: " + name),)}
        for name in parameters(self.graph.owner):
            initial["@ref:" + name] = {"@parameter|" + name: ()}
        for name, types in self.type_context.items():
            initial["@ref:" + name] = {cls + "|parameter:" + name: () for cls in types}
        for name, (node, fields) in self.framework_inputs.items():
            value = self.source(node, "HTTP parameter: " + name)
            if fields:
                for attr in fields:
                    initial["@heap:@parameter|" + name + "." + attr] = value
            else:
                initial[name] = value
        for name, callbacks in self.callback_context.items():
            initial["@callable:" + name] = callbacks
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
        parameter_refs = {r for n in parameters(self.graph.owner) for r in initial.get("@ref:" + n, {})}
        heap = dict(self.returned_heap)
        for key, (value, refs) in self.heap_snapshot(states.get(1, {}), parameter_refs | ({receiver_ref} if receiver_ref else set())).items():
            old, old_refs = heap.get(key, ({}, frozenset()))
            heap[key] = (merge_values(old, value), old_refs | refs)
        return Summary(self.returned, self.sinks, fields, frozenset(self.returned_refs), heap,
                       {name: states.get(1, {}).get(name, {}) for name in self.nonlocals})


def solve_summaries(functions, environments, summaries, evaluate, errors, cached=(), dependencies=None):
    # Synchronous dirty worklist: unchanged summaries and their unrelated callers
    # are reused. Every consulted summary (even empty) records a dependency.
    from collections import defaultdict
    callers = defaultdict(set)
    dependencies = {} if dependencies is None else dependencies
    dirty = set(functions) - set(cached)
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
    return summaries


def findings_from_sinks(sinks):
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
    return findings


def analyze(sources, cfgs=None, memo=None):
    if cfgs is None:
        cfgs = [g for s in sources for g in build_cfgs(s)]
    grouped = Counter(module_name(s.path) for s in sources)
    source_index = {s.path: s for s in sources}
    functions, environments, modules, errors = {}, {}, [], []
    classes, method_classes = index_classes(sources), {}
    from .frameworks import inputs, route_receivers
    framework_inputs = {}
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
        imported = global_bindings(name, source, {}) if any(n in source.text for n in ("fastapi", "django", "starlette")) else {}
        receivers = route_receivers(source, imported) if imported else set()
        for graph in graphs:
            if id(graph.owner) in direct and counts[graph.owner.name] == 1:
                modeled = inputs(graph.owner, imported, receivers)
                if modeled:
                    framework_inputs[id(graph.owner)] = modeled
                if not graph.owner.decorator_list or modeled:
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
        scopes = scope_tables(table)
        for key, graph in list(functions.items()):
            if graph.path != path:
                continue
            def nested(parent, prefix):
                direct = [n for n in parent.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]
                counts = Counter(n.name for n in direct)
                for child in direct:
                    if counts[child.name] != 1 or child.decorator_list or id(child) not in by_owner:
                        continue
                    child_key = prefix + "." + child.name
                    functions[child_key] = by_owner[id(child)]
                    nested(child, child_key)
            nested(graph.owner, key)
        environments[path] = (name, table, scopes)
        modules.extend(g for g in graphs if isinstance(g.owner, ast.Module))
    known = {**functions, **{c.rsplit(".", 1)[0] + ":" + c.rsplit(".", 1)[1]: None for c in classes.classes}}
    bindings = {path: global_bindings(name, source_index[path], known)
                for path, (name, _, _) in environments.items()}
    summaries = {key: Summary({}, {}) for key in functions}

    scope_index = {key: (g, bindings[g.path], environments[g.path][2].get((g.owner.name, g.owner.lineno)),
                         environments[g.path][1], method_classes.get(id(g.owner)))
                   for key, g in functions.items() if g.path in environments}

    declarations = ({id(g.owner): key for key, g in functions.items()},
                    {id(n): cls for cls, (_, n) in classes.classes.items()})

    def evaluate(graph, current):
        _, table, scopes = environments[graph.path]
        scope = None if isinstance(graph.owner, ast.Module) else scopes.get((graph.owner.name, graph.owner.lineno))
        if scope is None and not isinstance(graph.owner, ast.Module):
            return Summary({}, {}), set()
        evaluation = Evaluation(graph, bindings[graph.path], scope, table, functions, current, classes, method_classes.get(id(graph.owner)), scope_index=scope_index, framework_inputs=framework_inputs.get(id(graph.owner)), declarations=declarations)
        result = evaluation.run()
        return result, evaluation.dependencies

    cached, dependencies = {}, {}
    partitions = None
    if memo is not None and not errors:
        from .cache import components
        partitions = components(sources)
        cached = memo.load(functions, partitions)
        summaries.update(cached)
    summaries = solve_summaries(functions, environments, summaries, evaluate, errors, cached, dependencies)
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
    if memo is not None and partitions is not None and not errors:
        # Keep dependencies of cached components intact by leaving the original
        # entry untouched; only newly solved components are written.
        fresh = {k: g for k, g in functions.items() if k not in cached}
        memo.save(fresh, partitions, summaries, dependencies)
    return findings_from_sinks(sinks), errors
