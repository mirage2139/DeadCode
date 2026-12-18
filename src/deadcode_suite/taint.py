"""Bounded may-taint summaries over CFGs; source-to-sink evidence, not proof."""
import ast
from dataclasses import dataclass
import symtable
from collections import Counter

from .callgraph import global_bindings, module_name, resolve
from .flow import CFG, build_cfgs, definitions, expressions, forward, parameters, target_names
from .model import Finding, ScanError, TraceStep

MAX_STEPS = 32
MAX_ORIGINS = 32
MAX_ROUNDS = 16


def merge_values(*values):
    result = {}
    for value in values:
        for origin, trace in value.items():
            previous = result.get(origin)
            if previous is None or (len(trace), trace) < (len(previous), previous):
                result[origin] = trace
    return dict(sorted(result.items())[:MAX_ORIGINS])


def append(value, step):
    return {origin: trace + (step,) if len(trace) < MAX_STEPS else trace[:-1] + (step,)
            for origin, trace in value.items()}


def merge_states(a, b):
    return {k: merge_values(a.get(k, {}), b.get(k, {})) for k in a.keys() | b.keys()}


@dataclass
class Summary:
    returned: dict
    sinks: dict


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
    def __init__(self, graph, bindings, scope, table, functions, summaries):
        self.graph, self.bindings, self.scope, self.table = graph, bindings, scope, table
        self.functions, self.summaries = functions, summaries
        self.sinks, self.returned = {}, {}

    def step(self, node, label):
        return TraceStep(self.graph.path, node.lineno, label)

    def record(self, key, value):
        self.sinks[key] = merge_values(self.sinks.get(key, {}), value)

    def substitute(self, value, actual, call):
        result = {}
        for origin, trace in value.items():
            if origin.startswith("param:"):
                incoming = actual.get(origin[6:], {})
                for source, chain in incoming.items():
                    combined = append({source: chain}, self.step(call, "call argument"))[source] + trace
                    result = merge_values(result, {source: combined[:MAX_STEPS-1] + combined[-1:] if len(combined)>MAX_STEPS else combined})
            else:
                result = merge_values(result, {origin: trace})
        return result

    def expr(self, node, state):
        if node is None or isinstance(node, ast.Constant):
            return {}
        if isinstance(node, ast.Name):
            return state.get(node.id, {})
        if isinstance(node, ast.Call):
            args = [self.expr(a, state) for a in node.args]
            kwargs = {k.arg: self.expr(k.value, state) for k in node.keywords}
            name = dotted(node.func, self.bindings, self.scope, self.table)
            if name in {"input", "builtins.input"}:
                step = self.step(node, "source: input()")
                return {f"source:{step.path}:{step.line}:{node.col_offset}": (step,)}
            target = resolve(node.func, self.bindings, self.scope, self.functions)
            if target and target in self.summaries and not any(isinstance(a, ast.Starred) for a in node.args) and None not in kwargs:
                callee = self.functions[target].owner
                positional = [a.arg for a in (*callee.args.posonlyargs, *callee.args.args)]
                actual = dict(zip(positional, args))
                actual.update(kwargs)
                summary = self.summaries[target]
                for key, value in summary.sinks.items():
                    self.record(key, self.substitute(value, actual, node))
                return append(self.substitute(summary.returned, actual, node), self.step(node, f"return from {target}"))
            sink = None
            if name in {"eval", "exec", "builtins.eval", "builtins.exec"}:
                sink = "dynamic execution"
            elif name == "os.system":
                sink = "shell execution"
            elif name.startswith("subprocess.") and any(k.arg == "shell" and isinstance(k.value, ast.Constant) and k.value.value is True for k in node.keywords):
                sink = "shell execution"
            elif name in {"pickle.loads", "dill.loads"}:
                sink = "unsafe deserialization"
            if sink:
                value = merge_values(args[0] if args else {}, kwargs.get("source", {}),
                                     kwargs.get("command", {}), kwargs.get("args", {}), kwargs.get("data", {}))
                self.record((self.graph.path, node.lineno, node.col_offset, sink),
                            append(value, self.step(node, "sink: " + sink)))
            # Unknown functions are not sanitizers. Receiver propagation handles text methods.
            receiver = self.expr(node.func.value, state) if isinstance(node.func, ast.Attribute) else {}
            return append(merge_values(receiver, *args, *kwargs.values()), self.step(node, "call result"))
        if isinstance(node, (ast.Lambda, ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)):
            return {}  # separate lexical scope not modeled
        return merge_values(*(self.expr(child, state) for child in ast.iter_child_nodes(node)))

    def transfer(self, block, state):
        stmt = block.ast_node
        result = dict(state)
        if stmt is None:
            return result
        if isinstance(stmt, ast.Return):
            self.returned = merge_values(self.returned, append(self.expr(stmt.value, state), self.step(stmt, "return value")))
        elif isinstance(stmt, (ast.Assign, ast.AnnAssign, ast.AugAssign)):
            if stmt.value is not None:
                value = self.expr(stmt.value, state)
                for name in definitions(block):
                    assigned = merge_values(value, state.get(name, {})) if isinstance(stmt, ast.AugAssign) else value
                    result[name] = append(assigned, self.step(stmt, "assignment: " + name))
        elif block.kind == "loop-bind":
            value = self.expr(stmt.iter, state)
            for name in definitions(block):
                result[name] = append(value, self.step(stmt, "loop binding: " + name))
        elif isinstance(stmt, ast.Delete):
            for target in stmt.targets:
                for name in target_names(target):
                    result.pop(name, None)
        else:
            for expr in expressions(block):
                self.expr(expr, state)
            for name in definitions(block):
                result[name] = {}
        return result

    def run(self):
        initial = {name: {"param:" + name: (TraceStep(self.graph.path, self.graph.blocks[0].line,
                                                     "parameter: " + name),)}
                   for name in parameters(self.graph.owner)}
        forward(self.graph, initial, self.transfer, merge_states)
        return Summary(self.returned, self.sinks)


def analyze(sources, cfgs=None):
    if cfgs is None:
        cfgs = [g for s in sources for g in build_cfgs(s)]
    grouped = Counter(module_name(s.path) for s in sources)
    source_index = {s.path: s for s in sources}
    functions, environments, modules, errors = {}, {}, [], []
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
        try:
            table = symtable.symtable(source.text, path, "exec")
        except (ValueError, SyntaxError, RecursionError):
            errors.append(ScanError(path, "cannot build lexical table for taint analysis"))
            continue
        environments[path] = (name, table, {(c.get_name(), c.get_lineno()): c for c in table.get_children()
                                           if c.get_type() == "function"})
        modules.extend(g for g in graphs if isinstance(g.owner, ast.Module))
    bindings = {path: global_bindings(name, source_index[path], functions)
                for path, (name, _, _) in environments.items()}
    summaries = {key: Summary({}, {}) for key in functions}

    def evaluate(graph, current):
        _, table, scopes = environments[graph.path]
        scope = None if isinstance(graph.owner, ast.Module) else scopes.get((graph.owner.name, graph.owner.lineno))
        if scope is None and not isinstance(graph.owner, ast.Module):
            return Summary({}, {})
        return Evaluation(graph, bindings[graph.path], scope, table, functions, current).run()

    for _ in range(MAX_ROUNDS):
        updated = {}
        for key, graph in functions.items():
            if graph.path not in environments:
                continue
            try:
                updated[key] = evaluate(graph, summaries)
            except (ValueError, RecursionError):
                errors.append(ScanError(graph.path, "taint analysis scope budget exceeded"))
                updated[key] = Summary({}, {})
        if updated == summaries:
            break
        summaries = updated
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
            collect(evaluate(graph, summaries))
        except (ValueError, RecursionError):
            errors.append(ScanError(graph.path, "taint analysis module budget exceeded"))
    findings = []
    for (path, line, _, kind), origins in sorted(sinks.items()):
        concrete = [trace for origin, trace in origins.items() if origin.startswith("source:")]
        if concrete:
            trace = min(concrete, key=lambda x: (len(x), x))
            findings.append(Finding("DC211", "security", "high", path, line,
                                    f"Potential untrusted input flow to {kind}.",
                                    "Validate data at the trust boundary and avoid dangerous sinks.", "medium", trace))
    return findings, errors
